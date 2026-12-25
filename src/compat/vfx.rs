//! Offline VFX definition library (format version 1) kept as plain JSON inside one project.
//!
//! Definitions live in `roblox/<project>/.pcbridge-vfx/definitions/<name>.json` below an allowed
//! workspace root. This module only validates, stores, lists, edits and deletes that JSON. It never
//! generates or runs Luau, never talks to Studio, Rojo or the network, and never plays an effect.
//! Every change is backed up in the change history first (`undo_change` restores it) and a
//! deletion needs the owner's local approval.
mod export;

use super::{
    Args, Ctx, Effect, Group, Outcome, Output, Tool, approval, history,
    shelf::{self, Shelf},
};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

const DEFAULT_PROJECT: &str = "VFXStudio";
const LIB_DIR: &str = ".pcbridge-vfx/definitions";
const MAX_FILE: u64 = 128 * 1024;
const MAX_LISTED: usize = 200;
const MAX_DURATION: f64 = 30.0;
const MAX_BIRTHS: u64 = 200;
const EPS: f64 = 1e-9;

static CHANGING: Mutex<()> = Mutex::new(());
static NULL: Value = Value::Null;

fn changing() -> MutexGuard<'static, ()> {
    CHANGING.lock().unwrap_or_else(|e| e.into_inner())
}

// ------------------------------------------------------------ format ----

#[derive(Clone, Copy)]
enum Ty {
    Num(f64, f64),
    Int(i64, i64),
    Bool,
    Vec3(f64, f64),
    Vec2(f64, f64),
    Color,
    Range(f64, f64),
    NumSeq(f64, f64),
    ColSeq,
    Asset,
    Pick(&'static [&'static str]),
}

const UNIT: Ty = Ty::Num(0.0, 1.0);
const FACES: &[&str] = &["Top", "Bottom", "Left", "Right", "Front", "Back"];
const STYLES: &[&str] = &[
    "Linear",
    "Sine",
    "Back",
    "Quad",
    "Quart",
    "Quint",
    "Bounce",
    "Elastic",
    "Exponential",
    "Circular",
    "Cubic",
];
const DIRECTIONS: &[&str] = &["In", "Out", "InOut"];
const SHAPES: &[&str] = &["Block", "Ball", "Cylinder"];
const MATERIALS: &[&str] = &["Plastic", "SmoothPlastic", "Neon", "Glass", "ForceField"];

const EMITTER: &[(&str, Ty)] = &[
    ("Rate", Ty::Num(0.0, 60.0)),
    ("Lifetime", Ty::Range(0.0, 5.0)),
    ("Speed", Ty::Range(-200.0, 200.0)),
    ("Size", Ty::NumSeq(0.0, 50.0)),
    ("Color", Ty::ColSeq),
    ("Transparency", Ty::NumSeq(0.0, 1.0)),
    ("SpreadAngle", Ty::Vec2(0.0, 180.0)),
    ("Texture", Ty::Asset),
    ("Acceleration", Ty::Vec3(-100.0, 100.0)),
    ("Drag", Ty::Num(0.0, 100.0)),
    ("LightEmission", UNIT),
    ("Rotation", Ty::Range(-360.0, 360.0)),
    ("RotSpeed", Ty::Range(-720.0, 720.0)),
    ("Enabled", Ty::Bool),
];
const BEAM: &[(&str, Ty)] = &[
    ("Color", Ty::ColSeq),
    ("Transparency", Ty::NumSeq(0.0, 1.0)),
    ("Width0", Ty::Num(0.0, 16.0)),
    ("Width1", Ty::Num(0.0, 16.0)),
    ("Segments", Ty::Int(1, 20)),
    ("LightEmission", UNIT),
    ("FaceCamera", Ty::Bool),
    ("CurveSize0", Ty::Num(-16.0, 16.0)),
    ("CurveSize1", Ty::Num(-16.0, 16.0)),
    ("Texture", Ty::Asset),
    ("Enabled", Ty::Bool),
];
const TRAIL: &[(&str, Ty)] = &[
    ("Color", Ty::ColSeq),
    ("Transparency", Ty::NumSeq(0.0, 1.0)),
    ("WidthScale", Ty::NumSeq(0.0, 16.0)),
    ("Lifetime", Ty::Num(0.0, 5.0)),
    ("MinLength", Ty::Num(0.0, 16.0)),
    ("LightEmission", UNIT),
    ("FaceCamera", Ty::Bool),
    ("Texture", Ty::Asset),
    ("Enabled", Ty::Bool),
];
const POINT: &[(&str, Ty)] = &[
    ("Color", Ty::Color),
    ("Brightness", Ty::Num(0.0, 10.0)),
    ("Range", Ty::Num(0.0, 32.0)),
    ("Shadows", Ty::Bool),
];
const SPOT: &[(&str, Ty)] = &[
    ("Color", Ty::Color),
    ("Brightness", Ty::Num(0.0, 10.0)),
    ("Range", Ty::Num(0.0, 32.0)),
    ("Shadows", Ty::Bool),
    ("Angle", Ty::Num(0.0, 180.0)),
    ("Face", Ty::Pick(FACES)),
];
const PART: &[(&str, Ty)] = &[
    ("Size", Ty::Vec3(0.0, 100.0)),
    ("Color", Ty::Color),
    ("Transparency", UNIT),
    ("Position", Ty::Vec3(-100.0, 100.0)),
    ("Shape", Ty::Pick(SHAPES)),
    ("Material", Ty::Pick(MATERIALS)),
    ("CastShadow", Ty::Bool),
];
const SOUND: &[(&str, Ty)] = &[
    ("SoundId", Ty::Asset),
    ("Volume", UNIT),
    ("PlaybackSpeed", Ty::Num(0.25, 3.0)),
    ("RollOffMinDistance", Ty::Num(0.0, 128.0)),
    ("RollOffMaxDistance", Ty::Num(0.0, 128.0)),
    ("Looped", Ty::Bool),
];

fn props_of(kind: &str) -> Option<&'static [(&'static str, Ty)]> {
    Some(match kind {
        "ParticleEmitter" => EMITTER,
        "Beam" => BEAM,
        "Trail" => TRAIL,
        "PointLight" => POINT,
        "SpotLight" | "SurfaceLight" => SPOT,
        "Part" => PART,
        "Sound" => SOUND,
        _ => return None,
    })
}

fn tweenable(kind: &str) -> &'static [&'static str] {
    match kind {
        "Part" => &["Size", "Color", "Transparency", "Position"],
        "PointLight" => &["Color", "Brightness", "Range"],
        "SpotLight" | "SurfaceLight" => &["Color", "Brightness", "Range", "Angle"],
        "Beam" => &[
            "Width0",
            "Width1",
            "CurveSize0",
            "CurveSize1",
            "LightEmission",
        ],
        "Trail" => &["MinLength", "LightEmission"],
        "ParticleEmitter" => &["Acceleration", "Drag", "LightEmission"],
        "Sound" => &["Volume", "PlaybackSpeed"],
        _ => &[],
    }
}

fn is_light(kind: &str) -> bool {
    matches!(kind, "PointLight" | "SpotLight" | "SurfaceLight")
}

fn spec(kind: &str, key: &str) -> Option<Ty> {
    props_of(kind)?.iter().find(|s| s.0 == key).map(|s| s.1)
}

// -------------------------------------------------------- validation ----

type Res = Result<(), String>;

fn num(v: &Value) -> Option<f64> {
    v.as_f64().filter(|n| n.is_finite())
}

fn bounded(v: &Value, lo: f64, hi: f64, what: &str) -> Result<f64, String> {
    num(v)
        .filter(|n| (lo..=hi).contains(n))
        .ok_or_else(|| format!("{what} must be a number from {lo} to {hi}."))
}

fn numbers(v: &Value, n: usize, lo: f64, hi: f64, what: &str) -> Result<Vec<f64>, String> {
    v.as_array()
        .filter(|a| a.len() == n)
        .and_then(|a| {
            a.iter()
                .map(|x| num(x).filter(|x| (lo..=hi).contains(x)))
                .collect::<Option<Vec<_>>>()
        })
        .ok_or_else(|| format!("{what} must be {n} numbers from {lo} to {hi}."))
}

fn keypoints(v: &Value, what: &str, value: &dyn Fn(&Value) -> Res) -> Res {
    let list = v
        .as_array()
        .filter(|a| (2..=8).contains(&a.len()))
        .ok_or_else(|| format!("{what} must be a constant or 2-8 keypoints."))?;
    let mut last = -1.0;
    for (i, point) in list.iter().enumerate() {
        let o = point
            .as_object()
            .filter(|o| o.len() == 2 && o.contains_key("time") && o.contains_key("value"))
            .ok_or_else(|| format!("{what}[{i}] must have exactly the fields time and value."))?;
        let t = bounded(field(o, "time"), 0.0, 1.0, &format!("{what}[{i}].time"))?;
        if t <= last {
            return Err(format!("{what} keypoint times must strictly increase."));
        }
        if (i == 0 && t != 0.0) || (i == list.len() - 1 && t != 1.0) {
            return Err(format!("{what} must start at time 0 and end at time 1."));
        }
        value(field(o, "value"))?;
        last = t;
    }
    Ok(())
}

fn asset(v: &Value, what: &str) -> Res {
    let ok = match v.as_str() {
        Some("") => true,
        Some(s) => s
            .strip_prefix("rbxassetid://")
            .filter(|d| !d.is_empty() && d.len() <= 18 && d.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|d| d.parse::<i64>().ok())
            .is_some_and(|n| n > 0),
        None => false,
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{what} must be \"\" or \"rbxassetid://<positive asset id>\"."
        ))
    }
}

fn check(ty: Ty, v: &Value, what: &str) -> Res {
    match ty {
        Ty::Num(lo, hi) => bounded(v, lo, hi, what).map(drop),
        Ty::Int(lo, hi) => v
            .as_i64()
            .filter(|n| (lo..=hi).contains(n))
            .map(drop)
            .ok_or_else(|| format!("{what} must be an integer from {lo} to {hi}.")),
        Ty::Bool => {
            if v.is_boolean() {
                Ok(())
            } else {
                Err(format!("{what} must be true or false."))
            }
        }
        Ty::Vec3(lo, hi) => numbers(v, 3, lo, hi, what).map(drop),
        Ty::Vec2(lo, hi) => numbers(v, 2, lo, hi, what).map(drop),
        Ty::Color => numbers(v, 3, 0.0, 1.0, what).map(drop),
        Ty::Range(lo, hi) => {
            let r = numbers(v, 2, lo, hi, what)?;
            if r[0] <= r[1] {
                Ok(())
            } else {
                Err(format!("{what} minimum is above its maximum."))
            }
        }
        Ty::NumSeq(lo, hi) => {
            if v.is_number() {
                bounded(v, lo, hi, what).map(drop)
            } else {
                keypoints(v, what, &|x| bounded(x, lo, hi, what).map(drop))
            }
        }
        Ty::ColSeq => {
            if v.as_array()
                .is_some_and(|a| a.first().is_some_and(Value::is_number))
            {
                numbers(v, 3, 0.0, 1.0, what).map(drop)
            } else {
                keypoints(v, what, &|x| numbers(x, 3, 0.0, 1.0, what).map(drop))
            }
        }
        Ty::Asset => asset(v, what),
        Ty::Pick(options) => v
            .as_str()
            .filter(|s| options.contains(s))
            .map(drop)
            .ok_or_else(|| format!("{what} must be one of: {}.", options.join(", "))),
    }
}

fn snake(text: &str) -> bool {
    let mut chars = text.chars();
    text.len() <= 48
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn project_ok(text: &str) -> bool {
    let mut chars = text.chars();
    text.len() <= 64
        && chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn field<'a>(o: &'a Map<String, Value>, key: &str) -> &'a Value {
    o.get(key).unwrap_or(&NULL)
}

fn clip(text: &str) -> String {
    text.chars().take(40).collect()
}

/// Exactly the required keys plus any of the optional ones.
fn keys(o: &Map<String, Value>, required: &[&str], optional: &[&str], what: &str) -> Res {
    if let Some(k) = o
        .keys()
        .find(|k| !required.contains(&k.as_str()) && !optional.contains(&k.as_str()))
    {
        return Err(format!("{what} has an unknown field {:?}.", clip(k)));
    }
    match required.iter().find(|k| !o.contains_key(**k)) {
        Some(k) => Err(format!("{what} is missing '{k}'.")),
        None => Ok(()),
    }
}

struct Layer<'a> {
    kind: &'a str,
    props: &'a Map<String, Value>,
}

type Layers<'a> = (Vec<&'a str>, BTreeMap<&'a str, Layer<'a>>);

fn validate_layers(list: &[Value]) -> Result<Layers<'_>, String> {
    let mut order = Vec::new();
    let mut layers = BTreeMap::new();
    for (i, l) in list.iter().enumerate() {
        let at = format!("layers[{i}]");
        let o = l
            .as_object()
            .ok_or_else(|| format!("{at} must be an object."))?;
        keys(
            o,
            &["id", "kind", "properties"],
            &["offset", "attachments"],
            &at,
        )?;
        let id = field(o, "id")
            .as_str()
            .filter(|s| snake(s))
            .ok_or_else(|| {
                format!("{at}.id must be snake_case (a-z, 0-9, _; starts with a letter; max 48).")
            })?;
        if layers.contains_key(id) {
            return Err(format!("Layer id '{id}' is used twice."));
        }
        let kind = field(o, "kind").as_str().unwrap_or("");
        let specs = props_of(kind).ok_or_else(|| {
            format!("{at}.kind must be ParticleEmitter, Beam, Trail, PointLight, SpotLight, SurfaceLight, Part or Sound.")
        })?;
        let props = field(o, "properties")
            .as_object()
            .ok_or_else(|| format!("{at}.properties must be an object."))?;
        for (k, v) in props {
            let ty = specs
                .iter()
                .find(|s| s.0 == k.as_str())
                .map(|s| s.1)
                .ok_or_else(|| format!("{kind} layer '{id}' has no property {:?}.", clip(k)))?;
            check(ty, v, &format!("{at}.properties.{}", clip(k)))?;
        }
        if kind == "ParticleEmitter" && !props.contains_key("Rate") {
            return Err(format!(
                "{at}.properties must set Rate for a ParticleEmitter."
            ));
        }
        if let Some(v) = o.get("offset") {
            numbers(v, 3, -100.0, 100.0, &format!("{at}.offset"))?;
        }
        if let Some(v) = o.get("attachments") {
            if !matches!(kind, "Beam" | "Trail") {
                return Err(format!(
                    "{at}.attachments is only for Beam and Trail layers."
                ));
            }
            let two = v
                .as_array()
                .filter(|a| a.len() == 2)
                .ok_or_else(|| format!("{at}.attachments must be two [x,y,z] offsets."))?;
            for p in two {
                numbers(p, 3, -100.0, 100.0, &format!("{at}.attachments"))?;
            }
        }
        order.push(id);
        layers.insert(id, Layer { kind, props });
    }
    Ok((order, layers))
}

/// Strict check of one definition. Nothing is ignored or repaired.
fn validate(def: &Value) -> Res {
    let top = def
        .as_object()
        .ok_or("The definition must be a JSON object.")?;
    keys(
        top,
        &["version", "name", "duration", "layers", "timeline"],
        &[],
        "The definition",
    )?;
    if field(top, "version").as_i64() != Some(1) {
        return Err("version must be 1.".into());
    }
    if !field(top, "name").as_str().is_some_and(snake) {
        return Err("name must be snake_case (a-z, 0-9, _; starts with a letter; max 48).".into());
    }
    let total = bounded(field(top, "duration"), 0.0, MAX_DURATION, "duration")?;
    if total <= 0.0 {
        return Err("duration must be above 0 and at most 30 seconds.".into());
    }
    let list = field(top, "layers")
        .as_array()
        .filter(|l| (1..=16).contains(&l.len()))
        .ok_or("layers must be a list of 1-16 layers.")?;
    let (order, layers) = validate_layers(list)?;
    let timeline = field(top, "timeline")
        .as_array()
        .filter(|t| (1..=32).contains(&t.len()))
        .ok_or("timeline must be a list of 1-32 stages.")?;

    let mut names = BTreeSet::new();
    let mut spans: BTreeMap<&str, Vec<(f64, f64)>> = BTreeMap::new();
    let mut births: u64 = 0;
    for (i, s) in timeline.iter().enumerate() {
        let at = format!("timeline[{i}]");
        let o = s
            .as_object()
            .ok_or_else(|| format!("{at} must be an object."))?;
        keys(
            o,
            &["name", "start", "duration", "layers"],
            &["emit", "tweens"],
            &at,
        )?;
        let name = field(o, "name")
            .as_str()
            .filter(|n| snake(n))
            .ok_or_else(|| format!("{at}.name must be snake_case."))?;
        if !names.insert(name) {
            return Err(format!("Stage name '{name}' is used twice."));
        }
        let start = bounded(field(o, "start"), 0.0, MAX_DURATION, &format!("{at}.start"))?;
        let dur = bounded(
            field(o, "duration"),
            0.0,
            MAX_DURATION,
            &format!("{at}.duration"),
        )?;
        if dur <= 0.0 || start + dur > total + EPS {
            return Err(format!(
                "{at} must have a duration above 0 and end within the effect duration."
            ));
        }
        let ids: Vec<&str> = field(o, "layers")
            .as_array()
            .filter(|a| !a.is_empty() && a.len() <= 16)
            .and_then(|a| a.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
            .ok_or_else(|| format!("{at}.layers must be a nonempty list of layer ids."))?;
        let mut seen = BTreeSet::new();
        for id in &ids {
            if !order.contains(id) {
                return Err(format!("{at} uses unknown layer {:?}.", clip(id)));
            }
            if !seen.insert(*id) {
                return Err(format!("{at} lists layer '{id}' twice."));
            }
            spans.entry(*id).or_default().push((start, start + dur));
        }
        let emitters: Vec<&Layer> = ids
            .iter()
            .map(|id| &layers[*id])
            .filter(|l| l.kind == "ParticleEmitter")
            .collect();
        let emit = match o.get("emit") {
            None => 0,
            Some(v) => {
                if emitters.is_empty() {
                    return Err(format!(
                        "{at}.emit needs a ParticleEmitter layer in the stage."
                    ));
                }
                v.as_i64()
                    .filter(|n| (0..=100).contains(n))
                    .ok_or_else(|| format!("{at}.emit must be an integer from 0 to 100."))?
                    as u64
            }
        };
        for e in &emitters {
            let rate = if e.props.get("Enabled") == Some(&Value::Bool(false)) {
                0.0
            } else {
                e.props.get("Rate").and_then(num).unwrap_or(0.0)
            };
            births += (rate * dur - EPS).ceil().max(0.0) as u64 + emit;
        }
        if ids.iter().filter(|id| is_light(layers[**id].kind)).count() > 2 {
            return Err(format!("{at} activates more than 2 lights."));
        }
        let tweens = match o.get("tweens") {
            None => &[][..],
            Some(t) => t
                .as_array()
                .filter(|t| t.len() <= 32)
                .ok_or_else(|| format!("{at}.tweens must be a list of at most 32 tweens."))?
                .as_slice(),
        };
        for (j, t) in tweens.iter().enumerate() {
            let at = format!("{at}.tweens[{j}]");
            let t = t
                .as_object()
                .ok_or_else(|| format!("{at} must be an object."))?;
            keys(
                t,
                &["layer", "duration", "properties"],
                &["delay", "easingStyle", "easingDirection"],
                &at,
            )?;
            let lid = field(t, "layer")
                .as_str()
                .filter(|l| ids.contains(l))
                .ok_or_else(|| format!("{at}.layer must be one of the stage's layers."))?;
            let td = bounded(
                field(t, "duration"),
                0.0,
                MAX_DURATION,
                &format!("{at}.duration"),
            )?;
            let delay = match t.get("delay") {
                None => 0.0,
                Some(d) => bounded(d, 0.0, MAX_DURATION, &format!("{at}.delay"))?,
            };
            if td <= 0.0 || delay + td > dur + EPS {
                return Err(format!(
                    "{at} must have a duration above 0 and fit inside its stage."
                ));
            }
            if let Some(v) = t.get("easingStyle") {
                check(Ty::Pick(STYLES), v, &format!("{at}.easingStyle"))?;
            }
            if let Some(v) = t.get("easingDirection") {
                check(Ty::Pick(DIRECTIONS), v, &format!("{at}.easingDirection"))?;
            }
            let props = field(t, "properties")
                .as_object()
                .filter(|p| !p.is_empty())
                .ok_or_else(|| format!("{at}.properties must be a nonempty object."))?;
            let kind = layers[lid].kind;
            for (k, v) in props {
                let ty = tweenable(kind)
                    .contains(&k.as_str())
                    .then(|| spec(kind, k))
                    .flatten()
                    .ok_or_else(|| {
                        format!(
                            "{kind} layers cannot tween {:?} (allowed: {}).",
                            clip(k),
                            tweenable(kind).join(", ")
                        )
                    })?;
                check(ty, v, &format!("{at}.properties.{}", clip(k)))?;
            }
        }
    }
    for (id, list) in &spans {
        for (a, x) in list.iter().enumerate() {
            if list
                .iter()
                .skip(a + 1)
                .any(|y| x.0 < y.1 - EPS && y.0 < x.1 - EPS)
            {
                return Err(format!("Stages controlling layer '{id}' must not overlap."));
            }
        }
    }
    if births > MAX_BIRTHS {
        return Err(format!(
            "The effect needs {births} particle births (continuous Rate x stage time, plus bursts); the limit is {MAX_BIRTHS}."
        ));
    }
    Ok(())
}

// ----------------------------------------------------------- storage ----

struct Lib {
    shelf: Shelf,
    project: String,
    exists: bool,
}

/// `write` lets the default sandbox project be created; every other project must already exist.
fn open(ctx: &Ctx, args: &Args, write: bool) -> Result<Lib, String> {
    let project = args.str("project", DEFAULT_PROJECT);
    if !project_ok(project) {
        return Err(
            "project must start with a letter and use only letters, digits, _ and - (max 64)."
                .into(),
        );
    }
    let shelf = ctx.shelf()?;
    let root = shelf.resolve(&format!("roblox/{project}"))?;
    let exists = root.is_dir();
    if !exists && !(project == DEFAULT_PROJECT && (write || !root.exists())) {
        return Err(format!(
            "There is no project folder roblox/{project} in the workspace."
        ));
    }
    shelf.resolve(&format!("roblox/{project}/{LIB_DIR}"))?;
    Ok(Lib {
        shelf,
        project: project.to_owned(),
        exists,
    })
}

impl Lib {
    fn dir(&self) -> Result<PathBuf, String> {
        self.shelf
            .resolve(&format!("roblox/{}/{LIB_DIR}", self.project))
    }
    fn file(&self, name: &str) -> Result<PathBuf, String> {
        if !snake(name) {
            return Err(
                "name must be snake_case (a-z, 0-9, _; starts with a letter; max 48).".into(),
            );
        }
        if !shelf::name_ok(&format!("{name}.json")) {
            return Err(
                "That effect name is not allowed (it looks like a credential file name).".into(),
            );
        }
        self.shelf
            .resolve(&format!("roblox/{}/{LIB_DIR}/{name}.json", self.project))
    }
}

fn load(path: &Path) -> Result<Option<Value>, String> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(None);
    };
    if !meta.is_file() || shelf::is_link(path) || meta.len() > MAX_FILE {
        return Err(
            "That library entry is not a plain JSON file within the size limit.".to_owned(),
        );
    }
    let bytes =
        fs::read(path).map_err(|e| format!("Could not read the library entry ({}).", e.kind()))?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| "That library entry is not valid JSON.".to_owned())
}

#[derive(PartialEq)]
enum Mode {
    Create,
    Update,
}

fn save(ctx: &Ctx, lib: &Lib, op: &str, def: &Value, mode: Mode) -> Outcome {
    validate(def)?;
    let name = def["name"].as_str().unwrap_or_default();
    let mut text = serde_json::to_string_pretty(def)
        .map_err(|_| "Could not encode the definition.".to_owned())?;
    text.push('\n');
    if text.len() as u64 > MAX_FILE {
        return Err("The definition is larger than 128 KiB.".into());
    }
    let path = lib.file(name)?;
    let _one = changing();
    let present = load(&path)?.is_some();
    if mode == Mode::Create && present {
        return Err(format!(
            "Effect '{name}' already exists. Use vfx_update to replace it."
        ));
    }
    if mode == Mode::Update && !present {
        return Err(format!(
            "Effect '{name}' does not exist. Use vfx_create first."
        ));
    }
    let id = history::record(ctx, op, std::slice::from_ref(&path))?;
    let done = path
        .parent()
        .map_or(Ok(()), fs::create_dir_all)
        .map_err(|e| format!("Could not create the library folder ({}).", e.kind()))
        .and_then(|()| shelf::write_atomic(&path, text.as_bytes()));
    if let Err(e) = done {
        history::forget(ctx, &id);
        return Err(e);
    }
    let status = if mode == Mode::Create {
        "created"
    } else {
        "updated"
    };
    Ok(Output::Json(json!({
        "status": status,
        "project": lib.project,
        "name": name,
        "file": lib.shelf.rel(&path),
        "change_id": id,
        "note": "Only the JSON definition was saved. Nothing was played, exported or synced to Studio."
    })))
}

fn definition(args: &Args) -> Result<&Value, String> {
    let def = args.raw("definition").ok_or("definition is required.")?;
    if def.to_string().len() as u64 > MAX_FILE {
        return Err("The definition is larger than 128 KiB.".into());
    }
    Ok(def)
}

// ------------------------------------------------------------- tools ----

fn guide(_: &Ctx, _: &Args) -> Outcome {
    Ok(Output::Text(GUIDE.to_owned()))
}

fn create(ctx: &Ctx, args: &Args) -> Outcome {
    let def = definition(args)?;
    validate(def)?;
    save(
        ctx,
        &open(ctx, args, true)?,
        "vfx_create",
        def,
        Mode::Create,
    )
}

fn update(ctx: &Ctx, args: &Args) -> Outcome {
    let def = definition(args)?;
    validate(def)?;
    save(
        ctx,
        &open(ctx, args, false)?,
        "vfx_update",
        def,
        Mode::Update,
    )
}

fn list(ctx: &Ctx, args: &Args) -> Outcome {
    let lib = open(ctx, args, false)?;
    let wanted = args.str("name", "");
    if !wanted.is_empty() {
        let path = lib.file(wanted)?;
        let def = load(&path)?
            .ok_or_else(|| format!("No effect named '{wanted}' in project {}.", lib.project))?;
        return Ok(Output::Json(match validate(&def) {
            Ok(()) => json!({"project":lib.project,"name":wanted,"valid":true,"definition":def}),
            Err(e) => {
                json!({"project":lib.project,"name":wanted,"valid":false,"problem":e,"definition":def})
            }
        }));
    }
    let dir = lib.dir()?;
    let mut effects = Vec::new();
    let mut ignored = 0;
    let mut cut = false;
    if lib.exists && dir.is_dir() {
        let mut files: Vec<String> = fs::read_dir(&dir)
            .map_err(|e| format!("Could not list the library ({}).", e.kind()))?
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_owned))
            .collect();
        files.sort();
        for file in files {
            let Some(stem) = file.strip_suffix(".json").filter(|s| snake(s)) else {
                ignored += 1;
                continue;
            };
            if effects.len() >= MAX_LISTED {
                cut = true;
                break;
            }
            let row = match lib.file(stem).and_then(|p| load(&p)) {
                Ok(Some(def)) => match validate(&def) {
                    Ok(()) => {
                        let count = |k: &str| def[k].as_array().map_or(0, Vec::len);
                        json!({"name":stem,"valid":true,"duration":def["duration"],
                            "layers":count("layers"),"stages":count("timeline")})
                    }
                    Err(e) => json!({"name":stem,"valid":false,"problem":e}),
                },
                Ok(None) => continue,
                Err(e) => json!({"name":stem,"valid":false,"problem":e}),
            };
            effects.push(row);
        }
    }
    Ok(Output::Json(
        json!({"project":lib.project,"effects":effects,"ignored_files":ignored,"truncated":cut}),
    ))
}

fn tweak(ctx: &Ctx, args: &Args) -> Outcome {
    let lib = open(ctx, args, false)?;
    let name = args.str("name", "");
    let layer = args.str("layer", "");
    let path_arg = args.str("property_path", "");
    let word =
        |s: &str| !s.is_empty() && s.len() <= 32 && s.chars().all(|c| c.is_ascii_alphanumeric());
    if !snake(layer) {
        return Err("layer must be a snake_case layer id.".into());
    }
    let value: Value = serde_json::from_str(args.str("value", ""))
        .map_err(|_| "value must be JSON text, e.g. 0.5, [1,0.5,0] or \"Neon\".".to_owned())?;
    let mut def = load(&lib.file(name)?)?
        .ok_or_else(|| format!("No effect named '{name}' in project {}.", lib.project))?;
    validate(&def)
        .map_err(|e| format!("The stored definition is not valid, so it was not edited: {e}"))?;
    let at = def["layers"]
        .as_array()
        .and_then(|l| l.iter().position(|x| x["id"] == layer))
        .ok_or_else(|| format!("The effect has no layer '{layer}'."))?;
    let parts: Vec<&str> = path_arg.split('.').collect();
    match parts.as_slice() {
        ["offset"] => def["layers"][at]["offset"] = value,
        [prop] if word(prop) => def["layers"][at]["properties"][*prop] = value,
        ["tween", stage, prop] if snake(stage) && word(prop) => {
            let hits: Vec<(usize, usize)> = def["timeline"]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
                .filter(|(_, s)| s["name"] == *stage)
                .flat_map(move |(si, s)| {
                    s["tweens"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .enumerate()
                        .filter(move |(_, t)| t["layer"] == layer)
                        .map(move |(ti, _)| (si, ti))
                })
                .collect();
            let [(si, ti)] = hits.as_slice() else {
                return Err(format!(
                    "Expected exactly one tween of layer '{layer}' in stage '{stage}', found {}.",
                    hits.len()
                ));
            };
            def["timeline"][*si]["tweens"][*ti]["properties"][*prop] = value;
        }
        _ => {
            return Err(
                "property_path must be 'offset', a layer property name such as 'Brightness', or 'tween.<stage>.<Property>'."
                    .into(),
            );
        }
    }
    save(ctx, &lib, "vfx_tweak", &def, Mode::Update)
}

fn delete(ctx: &Ctx, args: &Args) -> Outcome {
    let lib = open(ctx, args, false)?;
    let name = args.str("name", "");
    let path = lib.file(name)?;
    if load(&path)?.is_none() {
        return Err(format!(
            "No effect named '{name}' in project {}.",
            lib.project
        ));
    }
    approval::ask(
        "Delete this VFX library definition (the change history keeps a backup):",
        &format!("project roblox/{}, effect {name}", lib.project),
    )?;
    let _one = changing();
    if load(&path)?.is_none() {
        return Err(format!(
            "No effect named '{name}' in project {}.",
            lib.project
        ));
    }
    let (id, backed) = history::record_delete(ctx, "vfx_delete", &path)?;
    if let Err(e) = fs::remove_file(&path) {
        history::forget(ctx, &id);
        return Err(format!("Could not delete the definition ({}).", e.kind()));
    }
    Ok(Output::Json(
        json!({"deleted":name,"project":lib.project,"undo_possible":backed,"change_id":id}),
    ))
}

// ------------------------------------------------------------- table ----

fn project_prop() -> Value {
    json!({"type":"string","maxLength":64,"description":"Project folder under roblox/. Default VFXStudio (created on first create); other projects must already exist."})
}
fn name_prop() -> Value {
    json!({"type":"string","maxLength":48,"description":"snake_case effect name."})
}
fn no_args() -> Value {
    json!({})
}
fn definition_schema() -> Value {
    json!({"definition":{"type":"object","description":"Complete version 1 definition: exactly version, name, duration, layers, timeline. See vfx_guide."},
        "project":project_prop()})
}
fn list_schema() -> Value {
    json!({"project":project_prop(),"name":name_prop()})
}
fn tweak_schema() -> Value {
    json!({"name":name_prop(),
        "layer":{"type":"string","maxLength":48,"description":"Layer id."},
        "property_path":{"type":"string","maxLength":100,"description":"'offset', a layer property such as 'Brightness', or 'tween.<stage>.<Property>'."},
        "value":{"type":"string","maxLength":4096,"description":"JSON text of the new value, e.g. 0.5 or [1,0.5,0]."},
        "project":project_prop()})
}
fn delete_schema() -> Value {
    json!({"name":name_prop(),"project":project_prop()})
}

const fn tool(
    name: &'static str,
    effect: Effect,
    description: &'static str,
    required: &'static [&'static str],
    schema: fn() -> Value,
    run: fn(&Ctx, &Args) -> Outcome,
) -> Tool {
    Tool {
        name,
        description,
        effect,
        group: Some(Group::Rojo),
        open_world: false,
        schema,
        required,
        run,
    }
}

pub(super) const TOOLS: &[Tool] = &[
    tool(
        "vfx_guide",
        Effect::Read,
        "Describe the offline VFX definition format (version 1), its limits and what these vfx_* tools do and do not do. Call first.",
        &[],
        no_args,
        guide,
    ),
    tool(
        "vfx_create",
        Effect::Write,
        "Validate strictly and save a new VFX effect definition as JSON in roblox/<project>/.pcbridge-vfx/definitions. Fails if it exists. Saves data only: nothing is played, generated or synced. Changes are undoable with undo_change.",
        &["definition"],
        definition_schema,
        create,
    ),
    tool(
        "vfx_update",
        Effect::Write,
        "Replace an existing effect definition (matched by its unchanged name) after the same strict validation. Data only; undoable with undo_change.",
        &["definition"],
        definition_schema,
        update,
    ),
    tool(
        "vfx_list",
        Effect::Read,
        "List the effects in a project's library, or return one complete definition when name is given.",
        &[],
        list_schema,
        list,
    ),
    tool(
        "vfx_tweak",
        Effect::Write,
        "Change one value of a saved effect (a layer property, its offset, or one tween property of a layer in a stage), then re-validate the whole definition before saving. Undoable with undo_change.",
        &["name", "layer", "property_path", "value"],
        tweak_schema,
        tweak,
    ),
    tool(
        "vfx_delete",
        Effect::Write,
        "Delete one saved effect definition. The owner must approve on the PC; the change history keeps a backup.",
        &["name"],
        delete_schema,
        delete,
    ),
];

pub(super) const EXPORT: &[Tool] = &[tool(
    "vfx_export",
    Effect::Read,
    "Export saved, validated effects (one by name, or every effect in the project) as one standalone Luau ModuleScript source with Play/Names playback. Refuses any effect the exported runtime cannot play (Trail layers, Beams without attachments, emitters without Lifetime, tweened Part Position). Returns text only: writes no file and does not touch Studio or Rojo.",
    &[],
    list_schema,
    export::run,
)];

const GUIDE: &str = r#"PC Bridge 4 VFX library (offline subset; fixed text).

What these tools do: validate, store, list, edit and delete effect definitions as JSON files in
roblox/<project>/.pcbridge-vfx/definitions/<name>.json (default project VFXStudio, created on first
vfx_create; any other project folder must already exist). Every change is saved in the change history first
(undo_change restores it). vfx_delete needs the owner's approval on the PC.

Use vfx_export(name?, project?) for standalone Luau source from validated effects. Unsupported effects are rejected.
No preview, execution, Studio or Rojo sync, asset verification or starter effects. Saving only means the JSON passed
validation. Unknown fields or properties and out-of-range values are errors, never ignored.

Names: effect, layer and stage names are snake_case (a-z, 0-9, _; start with a letter; max 48). Project names
start with a letter and use letters, digits, _ and - (max 64). A definition file may be at most 128 KiB.

Definition (version 1): exactly the keys version (1), name, duration (0-30 s), layers (1-16), timeline (1-32).
Layer: id, kind, properties, optional offset [x,y,z] (-100..100), and for Beam/Trail optional attachments
[[x,y,z],[x,y,z]]. Stage: name, start, duration, layers (layer ids), optional emit (0-100 per ParticleEmitter in
the stage) and tweens. A stage must fit in the effect duration. Stages using the same layer must not overlap.
Tween: layer (in the stage), duration, optional delay, easingStyle (Linear Sine Back Quad Quart Quint Bounce
Elastic Exponential Circular Cubic), easingDirection (In Out InOut), properties; delay+duration must fit the stage.

Value types: Vector3 [x,y,z]; Vector2 [x,y]; Color3 [r,g,b] 0-1; NumberRange [min,max]; NumberSequence a number or
2-8 keypoints [{"time":0,"value":..},...,{"time":1,"value":..}]; ColorSequence an RGB triplet or keypoints with RGB
values; Texture/SoundId "" or "rbxassetid://<positive id>".

Kinds and properties:
- ParticleEmitter (Rate required, 0-60): Rate Lifetime Speed Size Color Transparency SpreadAngle Texture
  Acceleration Drag LightEmission Rotation RotSpeed Enabled
- Beam: Color Transparency Width0 Width1 (0-16) Segments (1-20) LightEmission FaceCamera CurveSize0 CurveSize1 Texture Enabled
- Trail: Color Transparency WidthScale Lifetime MinLength LightEmission FaceCamera Texture Enabled
- PointLight: Color Brightness (0-10) Range (0-32) Shadows
- SpotLight / SurfaceLight: the same plus Angle (0-180) and Face (Top Bottom Left Right Front Back)
- Part: Size Color Transparency Position Shape (Block Ball Cylinder) Material (Plastic SmoothPlastic Neon Glass ForceField) CastShadow
- Sound: SoundId Volume (0-1) PlaybackSpeed (0.25-3) RollOffMinDistance RollOffMaxDistance (0-128) Looped
Tweenable: Part Size Color Transparency Position; lights Color Brightness Range (Angle on Spot/Surface);
Beam Width0 Width1 CurveSize0 CurveSize1 LightEmission; Trail MinLength LightEmission;
ParticleEmitter Acceleration Drag LightEmission; Sound Volume PlaybackSpeed.

Budgets checked on save: at most 200 particle births per effect (ceil(Rate x stage seconds) per emitter and stage,
plus emit bursts; a disabled emitter adds no continuous births) and at most 2 lights active in one stage.

Example: {"version":1,"name":"blue_flash","duration":0.6,
 "layers":[{"id":"core","kind":"Part","offset":[0,0.5,0],"properties":{"Shape":"Ball","Material":"Neon","Size":[0.4,0.4,0.4],"Color":[0.2,0.6,1],"Transparency":0}},
           {"id":"glow","kind":"PointLight","properties":{"Color":[0.2,0.6,1],"Brightness":2,"Range":8}}],
 "timeline":[{"name":"impact","start":0,"duration":0.6,"layers":["core","glow"],
   "tweens":[{"layer":"core","duration":0.5,"easingStyle":"Quad","easingDirection":"Out","properties":{"Size":[3,3,3],"Transparency":1}},
             {"layer":"glow","duration":0.5,"properties":{"Brightness":0}}]}]}

vfx_tweak property_path: "offset", a layer property such as "Brightness", or "tween.<stage>.<Property>" (the layer
must have exactly one tween in that stage). value is JSON text, e.g. "0.5", "[1,0.5,0]" or "\"Neon\"".
"#;

// ------------------------------------------------------------- tests ----

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::{call, caps, check_args, testkit::Fixture};

    fn run(f: &Fixture, name: &str, args: Value) -> Outcome {
        let tool = TOOLS.iter().find(|t| t.name == name).expect("vfx tool");
        call(tool, &f.ctx, &check_args(tool, Some(&args))?)
    }
    fn ok(o: Outcome) -> Value {
        match o {
            Ok(Output::Json(v)) => v,
            Ok(Output::Text(t)) => Value::String(t),
            Ok(_) => panic!("unexpected image"),
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    fn err(o: Outcome) -> String {
        o.err().expect("an error")
    }
    fn enabled() -> Fixture {
        let f = Fixture::new();
        caps::set(&f.ctx.app_root, Group::Rojo, true).unwrap();
        f
    }
    fn sample(name: &str) -> Value {
        json!({"version":1,"name":name,"duration":0.6,
            "layers":[
              {"id":"core","kind":"Part","offset":[0,0.5,0],
               "properties":{"Shape":"Ball","Material":"Neon","Size":[0.4,0.4,0.4],"Color":[0.2,0.6,1],"Transparency":0}},
              {"id":"glow","kind":"PointLight","properties":{"Color":[0.2,0.6,1],"Brightness":2,"Range":8}},
              {"id":"sparks","kind":"ParticleEmitter","properties":{"Rate":0,"Lifetime":[0.2,0.5],
                "Size":[{"time":0,"value":0.2},{"time":1,"value":0}],"Texture":"rbxassetid://123"}}],
            "timeline":[{"name":"impact","start":0,"duration":0.6,"layers":["core","glow","sparks"],"emit":20,
              "tweens":[{"layer":"core","duration":0.5,"easingStyle":"Quad","easingDirection":"Out",
                         "properties":{"Size":[3,3,3],"Transparency":1}},
                        {"layer":"glow","duration":0.5,"properties":{"Brightness":0}}]}]})
    }

    #[test]
    fn table_has_the_six_rojo_tools_and_is_gated() {
        let names: Vec<_> = TOOLS.iter().map(|t| t.name).collect();
        assert_eq!(
            names,
            [
                "vfx_guide",
                "vfx_create",
                "vfx_update",
                "vfx_list",
                "vfx_tweak",
                "vfx_delete"
            ]
        );
        assert!(TOOLS.iter().all(|t| t.group == Some(Group::Rojo)));
        let f = Fixture::new();
        assert!(err(run(&f, "vfx_list", json!({}))).contains("turned off"));
        let guide = ok(run(&enabled(), "vfx_guide", json!({})));
        let text = guide.as_str().unwrap();
        assert!(text.contains("vfx_export(name?, project?)"));
        assert!(text.contains("No preview, execution, Studio or Rojo sync"));
        assert_eq!(EXPORT[0].name, "vfx_export");
        assert_eq!(EXPORT[0].group, Some(Group::Rojo));
    }

    #[test]
    fn create_list_update_tweak_and_delete_round_trip() {
        let f = enabled();
        let made = ok(run(
            &f,
            "vfx_create",
            json!({"definition":sample("blue_flash")}),
        ));
        assert_eq!(made["status"], "created");
        assert_eq!(made["project"], DEFAULT_PROJECT);
        let file = f.path("roblox/VFXStudio/.pcbridge-vfx/definitions/blue_flash.json");
        assert!(file.is_file());
        assert!(!made["change_id"].as_str().unwrap().is_empty());

        let listed = ok(run(&f, "vfx_list", json!({})));
        assert_eq!(listed["effects"][0]["name"], "blue_flash");
        assert_eq!(listed["effects"][0]["layers"], 3);
        let one = ok(run(&f, "vfx_list", json!({"name":"blue_flash"})));
        assert_eq!(one["valid"], true);
        assert_eq!(one["definition"]["name"], "blue_flash");

        let mut changed = sample("blue_flash");
        changed["duration"] = json!(0.8);
        let up = ok(run(&f, "vfx_update", json!({"definition":changed})));
        assert_eq!(up["status"], "updated");
        assert_eq!(
            ok(run(&f, "vfx_list", json!({"name":"blue_flash"})))["definition"]["duration"],
            0.8
        );

        ok(run(
            &f,
            "vfx_tweak",
            json!({"name":"blue_flash","layer":"glow","property_path":"Brightness","value":"4"}),
        ));
        ok(run(
            &f,
            "vfx_tweak",
            json!({"name":"blue_flash","layer":"core","property_path":"offset","value":"[0,1,0]"}),
        ));
        ok(run(
            &f,
            "vfx_tweak",
            json!({"name":"blue_flash","layer":"glow","property_path":"tween.impact.Brightness","value":"0.5"}),
        ));
        let def = ok(run(&f, "vfx_list", json!({"name":"blue_flash"})))["definition"].clone();
        assert_eq!(def["layers"][1]["properties"]["Brightness"], 4);
        assert_eq!(def["layers"][0]["offset"], json!([0, 1, 0]));
        assert_eq!(
            def["timeline"][0]["tweens"][1]["properties"]["Brightness"],
            0.5
        );

        approval::test_answer(false);
        assert!(
            err(run(&f, "vfx_delete", json!({"name":"blue_flash"}))).contains("did not approve")
        );
        assert!(file.is_file());
        approval::test_answer(true);
        let gone = ok(run(&f, "vfx_delete", json!({"name":"blue_flash"})));
        approval::test_answer(false);
        assert_eq!(gone["deleted"], "blue_flash");
        assert!(!file.exists());
        assert_eq!(ok(run(&f, "vfx_list", json!({})))["effects"], json!([]));
    }

    #[test]
    fn named_projects_must_exist_and_stay_separate() {
        let f = enabled();
        let def = json!({"definition":sample("flash"),"project":"Demo"});
        assert!(err(run(&f, "vfx_create", def.clone())).contains("no project folder"));
        f.write("roblox/Demo/default.project.json", b"{}");
        ok(run(&f, "vfx_create", def));
        assert!(
            f.path("roblox/Demo/.pcbridge-vfx/definitions/flash.json")
                .is_file()
        );
        assert_eq!(ok(run(&f, "vfx_list", json!({})))["effects"], json!([]));
        assert_eq!(
            ok(run(&f, "vfx_list", json!({"project":"Demo"})))["effects"][0]["name"],
            "flash"
        );
    }

    #[test]
    fn invalid_requests_are_refused_and_change_nothing() {
        let f = enabled();
        ok(run(
            &f,
            "vfx_create",
            json!({"definition":sample("good_one")}),
        ));
        let bad = |edit: &dyn Fn(&mut Value)| {
            let mut d = sample("bad_one");
            edit(&mut d);
            err(run(&f, "vfx_create", json!({"definition":d})))
        };
        assert!(bad(&|d| d["extra"] = json!(1)).contains("unknown field"));
        assert!(bad(&|d| d["version"] = json!(2)).contains("version"));
        assert!(bad(&|d| d["name"] = json!("Bad-Name")).contains("snake_case"));
        assert!(bad(&|d| d["duration"] = json!(31)).contains("duration"));
        assert!(bad(&|d| d["layers"][1]["kind"] = json!("Script")).contains("kind"));
        assert!(
            bad(&|d| d["layers"][1]["properties"]["Source"] = json!("print(1)"))
                .contains("no property")
        );
        assert!(
            bad(&|d| d["layers"][1]["properties"]["Brightness"] = json!(11)).contains("Brightness")
        );
        assert!(
            bad(&|d| d["layers"][2]["properties"]["Texture"] = json!("https://x.test/a.png"))
                .contains("rbxassetid")
        );
        assert!(
            bad(&|d| d["layers"][2]["properties"]["Size"] =
                json!([{"time":0.5,"value":1},{"time":1,"value":0}]))
            .contains("time 0")
        );
        assert!(bad(&|d| d["layers"][1]["id"] = json!("core")).contains("twice"));
        assert!(bad(&|d| d["timeline"][0]["layers"] = json!(["ghost"])).contains("unknown layer"));
        assert!(
            bad(&|d| d["timeline"][0]["duration"] = json!(5))
                .contains("within the effect duration")
        );
        assert!(
            bad(&|d| d["timeline"][0]["tweens"][0]["properties"] = json!({"Shape":"Ball"}))
                .contains("cannot tween")
        );
        assert!(
            bad(&|d| d["timeline"][0]["tweens"][0]["delay"] = json!(0.5)).contains("fit inside")
        );
        assert!(bad(&|d| d["timeline"][0]["emit"] = json!(101)).contains("emit"));
        assert!(
            bad(&|d| d["layers"][0]["attachments"] = json!([[0, 0, 0], [1, 1, 1]]))
                .contains("Beam and Trail")
        );
        assert!(
            bad(&|d| {
                d["layers"][2]["properties"]
                    .as_object_mut()
                    .unwrap()
                    .remove("Rate");
            })
            .contains("Rate")
        );
        let mut budget = sample("budget");
        budget["duration"] = json!(5);
        budget["layers"][2]["properties"]["Rate"] = json!(60);
        budget["timeline"][0]["duration"] = json!(5);
        budget["timeline"][0]["tweens"] = json!([]);
        assert!(
            err(run(&f, "vfx_create", json!({"definition":budget}))).contains("particle births")
        );
        let mut overlap = sample("overlap");
        overlap["timeline"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"again","start":0.3,"duration":0.2,"layers":["glow"]}));
        assert!(err(run(&f, "vfx_create", json!({"definition":overlap}))).contains("overlap"));

        assert!(
            err(run(
                &f,
                "vfx_create",
                json!({"definition":sample("good_one")})
            ))
            .contains("already exists")
        );
        assert!(
            err(run(
                &f,
                "vfx_update",
                json!({"definition":sample("missing_one")})
            ))
            .contains("does not exist")
        );
        assert!(err(run(&f, "vfx_create", json!({"definition":"{}"}))).contains("wrong type"));
        assert!(
            err(run(
                &f,
                "vfx_create",
                json!({"definition":sample("x_one"),"project":"../x"})
            ))
            .contains("project must")
        );
        assert!(
            !err(run(
                &f,
                "vfx_create",
                json!({"definition":sample("x_one"),"project":"con"})
            ))
            .is_empty()
        );
        assert!(
            err(run(
                &f,
                "vfx_create",
                json!({"definition":sample("secret_key")})
            ))
            .contains("not allowed")
        );
        assert!(err(run(&f, "vfx_list", json!({"name":"../x"}))).contains("snake_case"));
        assert!(err(run(&f, "vfx_list", json!({"name":"nothing_here"}))).contains("No effect"));
        assert!(err(run(&f, "vfx_delete", json!({"name":"nothing_here"}))).contains("No effect"));
        assert!(
            err(run(
                &f,
                "vfx_create",
                json!({"definition":sample("x_one"),"other":1})
            ))
            .contains("does not take")
        );
        for (layer, path, value, needle) in [
            ("glow", "Brightness", "99", "Brightness"),
            ("glow", "Brightness", "not json", "JSON text"),
            ("glow", "Source", "1", "no property"),
            ("glow", "a.b.c.d", "1", "property_path"),
            ("glow", "tween.impact.Range", "99", "Range"),
            ("glow", "tween.impact.Color", "[2,0,0]", "Color"),
            ("sparks", "tween.impact.Drag", "1", "exactly one tween"),
            ("ghost", "Brightness", "1", "no layer"),
        ] {
            let e = err(run(
                &f,
                "vfx_tweak",
                json!({"name":"good_one","layer":layer,"property_path":path,"value":value}),
            ));
            assert!(e.contains(needle), "{path}: {e}");
        }
        let e = err(run(
            &f,
            "vfx_tweak",
            json!({"name":"missing_one","layer":"glow","property_path":"Range","value":"1"}),
        ));
        assert!(e.contains("No effect"));

        let listed = ok(run(&f, "vfx_list", json!({})));
        assert_eq!(listed["effects"].as_array().unwrap().len(), 1);
        assert_eq!(
            ok(run(&f, "vfx_list", json!({"name":"good_one"})))["definition"],
            sample("good_one")
        );
    }

    #[test]
    fn damaged_library_entries_are_reported_not_trusted() {
        let f = enabled();
        f.write(
            "roblox/VFXStudio/.pcbridge-vfx/definitions/broken.json",
            b"{nope",
        );
        f.write("roblox/VFXStudio/.pcbridge-vfx/definitions/notes.txt", b"x");
        let listed = ok(run(&f, "vfx_list", json!({})));
        assert_eq!(listed["effects"][0]["valid"], false);
        assert_eq!(listed["ignored_files"], 1);
        let e = err(run(
            &f,
            "vfx_tweak",
            json!({"name":"broken","layer":"a","property_path":"offset","value":"[0,0,0]"}),
        ));
        assert!(e.contains("valid JSON"));
    }
}

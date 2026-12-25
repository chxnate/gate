//! Fixed, named Blender recipes behind `blender_run_python`. No client text ever reaches Python:
//! `code` must equal one of the literal names below, and each recipe is a prewritten, read-only
//! metadata query embedded in this file. Results are counts and sizes only; the output is
//! rebuilt from validated numbers (never passed through), so names and paths cannot leak.
//! Runs use the same install, pinning, factory startup, autoexec-off, empty profile folders and
//! shelf-scoped `.blend` input as the rest of `blender_local`, plus a 60 s / 64 KiB / 1 GiB cap.
use super::{
    Install, Runner, SAFE, installed, path, scoped_blend, size_text, user_dirs, verify_portable,
    with_env,
};
use crate::compat::{
    Args, Ctx, Effect, Group, Outcome, Output, Tool, approval,
    proc::{self, Cmd, Keep},
};
use serde_json::{Map, Value, json};
use std::{
    sync::{Mutex, TryLockError},
    time::Duration,
};

const LIMIT: Duration = Duration::from_secs(60);
const MAX_OUT: usize = 64 * 1024;
const MAX_BLEND: u64 = 1024 * 1024 * 1024;
const MAX_LINE: usize = 4096;
const BAD_RESULT: &str = "The recipe did not return a valid result, so nothing is shown.";

static RUNNING: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Whole number, 0..=1e12.
    Count,
    /// Whole number, -1e12..=1e12.
    Int,
    /// Finite number, |x| <= 1e12, rounded to 4 places.
    Float,
    /// One of Blender's render engines, otherwise "other".
    Engine,
}

impl Kind {
    fn check(self, v: &Value) -> Option<Value> {
        const BIG: i64 = 1_000_000_000_000;
        match self {
            Kind::Count => v.as_u64().filter(|n| *n <= BIG as u64).map(Value::from),
            Kind::Int => v.as_i64().filter(|n| n.abs() <= BIG).map(Value::from),
            Kind::Float => v
                .as_f64()
                .filter(|x| x.is_finite() && x.abs() <= BIG as f64)
                .map(|x| json!((x * 10_000.0).round() / 10_000.0)),
            Kind::Engine => {
                let engine = v.as_str()?;
                Some(json!(if super::ENGINES.contains(&engine) { engine } else { "other" }))
            }
        }
    }
}

pub(super) struct Recipe {
    name: &'static str,
    about: &'static str,
    script: &'static str,
    keys: &'static [(&'static str, Kind)],
}

use Kind::{Count, Engine, Float, Int};

pub(super) const ALL: &[Recipe] = &[
    Recipe {
        name: "builtin:scene_summary",
        about: "counts of scenes, objects, collections, cameras, lights and materials; frame range, fps, resolution and render engine",
        script: r#"import bpy, json, os
s = bpy.context.scene
d = bpy.data
r = {"scenes": len(d.scenes), "objects": len(d.objects), "collections": len(d.collections), "cameras": len(d.cameras), "lights": len(d.lights), "materials": len(d.materials), "frame_start": s.frame_start, "frame_end": s.frame_end, "fps": s.render.fps, "resolution_x": s.render.resolution_x, "resolution_y": s.render.resolution_y, "resolution_percent": s.render.resolution_percentage, "engine": s.render.engine}
print("PCB4:" + os.environ["PCB4_NONCE"] + ":" + json.dumps(r))
"#,
        keys: &[
            ("scenes", Count),
            ("objects", Count),
            ("collections", Count),
            ("cameras", Count),
            ("lights", Count),
            ("materials", Count),
            ("frame_start", Int),
            ("frame_end", Int),
            ("fps", Count),
            ("resolution_x", Count),
            ("resolution_y", Count),
            ("resolution_percent", Count),
            ("engine", Engine),
        ],
    },
    Recipe {
        name: "builtin:mesh_totals",
        about: "mesh object and mesh data counts with total vertices, edges, faces and triangles",
        script: r#"import bpy, json, os
m = bpy.data.meshes
r = {"mesh_objects": sum(1 for o in bpy.data.objects if o.type == "MESH"), "mesh_datablocks": len(m), "vertices": sum(len(x.vertices) for x in m), "edges": sum(len(x.edges) for x in m), "faces": sum(len(x.polygons) for x in m), "triangles": sum(max(len(p.vertices) - 2, 0) for x in m for p in x.polygons)}
print("PCB4:" + os.environ["PCB4_NONCE"] + ":" + json.dumps(r))
"#,
        keys: &[
            ("mesh_objects", Count),
            ("mesh_datablocks", Count),
            ("vertices", Count),
            ("edges", Count),
            ("faces", Count),
            ("triangles", Count),
        ],
    },
    Recipe {
        name: "builtin:bounds_dimensions",
        about: "combined world-space bounding size (x, y, z in Blender units) of all mesh objects and the largest single object extent",
        script: r#"import bpy, json, os
from mathutils import Vector
lo = [1e30, 1e30, 1e30]
hi = [-1e30, -1e30, -1e30]
n = 0
big = 0.0
for o in bpy.data.objects:
    if o.type == "MESH":
        n += 1
        big = max(big, max(o.dimensions))
        for c in o.bound_box:
            w = o.matrix_world @ Vector(c)
            for i in range(3):
                lo[i] = min(lo[i], w[i])
                hi[i] = max(hi[i], w[i])
d = [hi[i] - lo[i] for i in range(3)] if n else [0.0, 0.0, 0.0]
r = {"mesh_objects": n, "size_x": d[0], "size_y": d[1], "size_z": d[2], "largest_object_extent": big}
print("PCB4:" + os.environ["PCB4_NONCE"] + ":" + json.dumps(r))
"#,
        keys: &[
            ("mesh_objects", Count),
            ("size_x", Float),
            ("size_y", Float),
            ("size_z", Float),
            ("largest_object_extent", Float),
        ],
    },
];

impl Recipe {
    /// Exact, case-sensitive match only: no trimming, no prefixes, no code.
    fn find(name: &str) -> Option<&'static Recipe> {
        ALL.iter().find(|r| r.name == name)
    }

    /// The one marker line for this call's nonce, rebuilt from validated numbers only.
    fn parse(&self, stdout: &[u8], nonce: &str) -> Result<Value, String> {
        let text = String::from_utf8_lossy(stdout);
        let marker = format!("PCB4:{nonce}:");
        let mut hits = text.lines().filter_map(|l| l.trim().strip_prefix(marker.as_str()));
        let (Some(raw), None) = (hits.next(), hits.next()) else {
            return Err(BAD_RESULT.into());
        };
        if raw.len() > MAX_LINE {
            return Err(BAD_RESULT.into());
        }
        let parsed: Value = serde_json::from_str(raw).map_err(|_| BAD_RESULT.to_owned())?;
        let obj = parsed
            .as_object()
            .filter(|o| o.len() == self.keys.len())
            .ok_or_else(|| BAD_RESULT.to_owned())?;
        let mut out = Map::new();
        for (key, kind) in self.keys {
            let value = obj.get(*key).and_then(|v| kind.check(v));
            out.insert((*key).to_owned(), value.ok_or_else(|| BAD_RESULT.to_owned())?);
        }
        Ok(Value::Object(out))
    }
}

fn names() -> String {
    ALL.iter().map(|r| r.name).collect::<Vec<_>>().join(", ")
}

fn pick(args: &Args) -> Result<&'static Recipe, String> {
    Recipe::find(args.str("code", "")).ok_or_else(|| {
        format!(
            "Only these built-in recipes exist, by exact name: {}. Custom Python is never run.",
            names()
        )
    })
}

fn run_with(ctx: &Ctx, args: &Args, install: &Install, run: Runner) -> Outcome {
    let recipe = pick(args)?;
    let shelf = ctx.shelf()?;
    let (blend, size) = scoped_blend(&shelf, args.str("blend_file", ""))?;
    if size > MAX_BLEND {
        return Err("That .blend file is over 1 GB, too large for a recipe.".into());
    }
    let detail = format!(
        "Recipe: {} ({})\nFile: {} ({})\nBlender {} at {}.\nRead-only fixed script: nothing is saved or written, autoexec off, factory startup, no add-ons, {} s limit. Only counts and sizes come back.",
        recipe.name,
        recipe.about,
        blend.display(),
        size_text(size),
        install.label(),
        install.cli.display(),
        LIMIT.as_secs()
    );
    approval::ask("Run a built-in Blender recipe on this .blend file:", &detail)?;
    let dirs = user_dirs(ctx)?;
    let nonce = proc::random_hex(8)?;
    let cmd = Cmd::new(install.cli.clone(), &install.dir)
        .arg("-b")
        .args(SAFE)
        .arg("-noaudio")
        .arg(blend.into_os_string())
        .args(["--python-exit-code", "3", "--python-expr"])
        .arg(recipe.script)
        .env("PCB4_NONCE", nonce.clone());
    let done = run(&with_env(cmd, &dirs), LIMIT)?;
    match done.code {
        Some(0) => {}
        None => return Err(format!("Blender did not finish within {} s and was stopped.", LIMIT.as_secs())),
        Some(code) => {
            return Err(format!(
                "Blender exited with code {code}. Its output is withheld so no file names or paths are shown."
            ));
        }
    }
    Ok(Output::Json(json!({
        "recipe": recipe.name,
        "blender": install.label(),
        "result": recipe.parse(&done.stdout, &nonce)?,
    })))
}

fn run(ctx: &Ctx, args: &Args) -> Outcome {
    pick(args)?;
    let _one = match RUNNING.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::Poisoned(p)) => p.into_inner(),
        Err(TryLockError::WouldBlock) => {
            return Err("A Blender recipe is already running; try again when it has finished.".into());
        }
    };
    let install = installed(ctx)?;
    run_with(ctx, args, &install, &|cmd, limit| {
        let _pin = verify_portable(&install)?;
        proc::run(cmd, limit, MAX_OUT, Keep::Tail)
    })
}

pub(super) const TOOLS: &[Tool] = &[Tool {
    name: "blender_run_python",
    description: "Run ONE fixed built-in Blender recipe on a workspace .blend and return counts and sizes only (no names or paths). Never runs client Python: `code` must be exactly one of builtin:scene_summary, builtin:mesh_totals or builtin:bounds_dimensions; anything else is refused, and save_as, timeout and background are not accepted. Read-only, factory startup, auto-run off, 60 s limit. The owner approves each call on the PC.",
    effect: Effect::Read,
    group: Some(Group::BlenderRecipes),
    open_world: false,
    schema: || {
        json!({
            "code": {"type":"string","maxLength":40,"description":"Exact recipe name, e.g. builtin:scene_summary."},
            "blend_file": path("The .blend file inside the workspace.")
        })
    },
    required: &["code", "blend_file"],
    run,
}];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::{check_args, testkit::Fixture};
    use std::{cell::RefCell, ffi::OsString, path::PathBuf};

    const BLEND: &[u8] = b"BLENDER-v400\0\0\0\0\0\0\0\0";

    fn runner<F: Fn(&Cmd, Duration) -> Result<proc::Done, String>>(f: F) -> F {
        f
    }
    fn never(_: &Cmd, _: Duration) -> Result<proc::Done, String> {
        panic!("Blender must not be started");
    }
    fn fake() -> Install {
        let dir = PathBuf::from(r"C:\Program Files\Blender Foundation\Blender 4.2");
        Install { cli: dir.join("blender.exe"), gui: dir.join("blender.exe"), dir, version: (4, 2) }
    }
    fn args(code: &str, file: &str) -> Args {
        check_args(&TOOLS[0], Some(&json!({"code":code,"blend_file":file}))).unwrap()
    }
    fn nonce(cmd: &Cmd) -> String {
        let hit = cmd.env.iter().find(|(k, _)| k.to_string_lossy() == "PCB4_NONCE");
        hit.unwrap().1.to_string_lossy().into_owned()
    }
    fn sample(recipe: &Recipe) -> Map<String, Value> {
        let mut m = Map::new();
        for (key, kind) in recipe.keys {
            let v = match kind {
                Kind::Count => json!(7),
                Kind::Int => json!(-5),
                Kind::Float => json!(1.234_567),
                Kind::Engine => json!("CYCLES"),
            };
            m.insert((*key).to_owned(), v);
        }
        m
    }
    fn done(code: Option<i32>, cmd: &Cmd, result: &Map<String, Value>) -> proc::Done {
        let out = format!(
            "Blender 4.2\nRead blend: \"C:\\secret\\Cube.blend\"\nPCB4:{}:{}\nBlender quit\n",
            nonce(cmd),
            Value::Object(result.clone())
        );
        proc::Done { code, stdout: out.into_bytes(), stderr: String::new(), truncated: false }
    }

    #[test]
    fn recipe_table_is_exactly_the_named_fixed_set() {
        let names: Vec<_> = ALL.iter().map(|r| r.name).collect();
        assert_eq!(
            names,
            ["builtin:scene_summary", "builtin:mesh_totals", "builtin:bounds_dimensions"]
        );
        let banned = [
            "save", "write", "open(", "subprocess", "exec", "eval", "__import__", "compile", "getattr",
            "setattr", "input(", "socket", "urllib", "requests", "sys.", "os.system", "os.popen",
            "os.remove", "os.environ.get", "ops.", "libraries", "load", "import os, sys",
        ];
        for r in ALL {
            assert!(r.script.is_ascii() && r.script.len() < 2500, "{}", r.name);
            assert_eq!(r.script.matches("os.environ[\"PCB4_NONCE\"]").count(), 1);
            assert_eq!(r.script.matches("print(").count(), 1);
            assert!(r.script.starts_with("import bpy, json, os\n"));
            for b in banned {
                assert!(!r.script.contains(b), "{} contains {b}", r.name);
            }
            let mut keys: Vec<_> = r.keys.iter().map(|k| k.0).collect();
            keys.sort_unstable();
            keys.dedup();
            assert_eq!(keys.len(), r.keys.len());
            for (k, _) in r.keys {
                assert!(r.script.contains(&format!("\"{k}\"")), "{} lacks {k}", r.name);
            }
            assert!(TOOLS[0].description.contains(r.name));
        }
    }

    #[test]
    fn tool_is_gated_read_only_and_takes_only_code_and_file() {
        let t = &TOOLS[0];
        assert_eq!((t.name, t.group, t.effect), ("blender_run_python", Some(Group::BlenderRecipes), Effect::Read));
        assert_eq!(t.required, ["code", "blend_file"]);
        for extra in ["save_as", "timeout", "background", "python", "args", "env", "exe", "output"] {
            let v = json!({"code":"builtin:mesh_totals","blend_file":"a.blend", extra:"x"});
            assert!(check_args(t, Some(&v)).is_err(), "{extra}");
        }
        assert!(check_args(t, Some(&json!({"code":"builtin:mesh_totals"}))).is_err());
        assert!(check_args(t, Some(&json!({"blend_file":"a.blend"}))).is_err());
        assert!(check_args(t, Some(&json!({"code":"x".repeat(41),"blend_file":"a.blend"}))).is_err());
    }

    #[test]
    fn anything_but_an_exact_recipe_name_is_refused_before_asking() {
        let f = Fixture::new();
        f.write("a.blend", BLEND);
        crate::compat::approval::test_answer(true);
        for bad in [
            "", "scene_summary", "builtin:", "BUILTIN:scene_summary", "builtin:Scene_Summary",
            " builtin:scene_summary", "builtin:scene_summary ", "builtin:scene_summary\n",
            "builtin:scene_summary;print(1)", "import bpy", "print(1)", "builtin:../x",
            "builtin:scene_summary\nimport os", "file:C:/x.py",
        ] {
            let err = run_with(&f.ctx, &args(bad, "a.blend"), &fake(), &never).err().unwrap();
            assert!(err.contains("exact name"), "{bad:?}: {err}");
        }
        assert!(!f.ctx.app_root.join("blender-home").exists());
    }

    #[test]
    fn unscoped_or_non_blend_inputs_are_refused() {
        let f = Fixture::new();
        f.write("a.blend", BLEND);
        f.write("b.py", BLEND);
        f.write("fake.blend", b"print('x') not a blend file");
        crate::compat::approval::test_answer(true);
        for bad in ["", "b.py", "fake.blend", "missing.blend", "../a.blend", "C:/Windows/x.blend", "/a.blend"] {
            let a = args("builtin:mesh_totals", bad);
            assert!(run_with(&f.ctx, &a, &fake(), &never).is_err(), "{bad}");
        }
    }

    #[test]
    fn declined_approval_runs_nothing() {
        let f = Fixture::new();
        f.write("a.blend", BLEND);
        crate::compat::approval::test_answer(false);
        let err = run_with(&f.ctx, &args("builtin:mesh_totals", "a.blend"), &fake(), &never).err().unwrap();
        assert_eq!(err, approval::REFUSED);
        assert!(!f.ctx.app_root.join("blender-home").exists());
    }

    #[test]
    fn command_is_safe_fixed_and_carries_only_our_script() {
        let f = Fixture::new();
        f.write("Demo/a.blend", BLEND);
        crate::compat::approval::test_answer(true);
        for recipe in ALL {
            let seen: RefCell<Vec<String>> = RefCell::new(Vec::new());
            let envs: RefCell<Vec<String>> = RefCell::new(Vec::new());
            let run = runner(|cmd, limit| {
                assert_eq!(limit, Duration::from_secs(60));
                *seen.borrow_mut() = cmd.args.iter().map(|a: &OsString| a.to_string_lossy().into_owned()).collect();
                *envs.borrow_mut() = cmd.env.iter().map(|(k, _)| k.to_string_lossy().into_owned()).collect();
                Ok(done(Some(0), cmd, &sample(recipe)))
            });
            let out = run_with(&f.ctx, &args(recipe.name, "Demo/a.blend"), &fake(), &run).unwrap();
            let Output::Json(v) = out else { panic!("json expected") };
            assert_eq!(v["recipe"], recipe.name);

            let argv = seen.borrow().clone();
            let blend = f.path("Demo").join("a.blend").to_string_lossy().into_owned();
            let at = |s: &str| argv.iter().position(|a| a == s).unwrap_or_else(|| panic!("missing {s}"));
            assert_eq!(argv[0], "-b");
            assert!(at("--factory-startup") < at(&blend) && at("--disable-autoexec") < at(&blend));
            assert!(at(&blend) < at("--python-expr"));
            assert_eq!(argv[at("--python-expr") + 1], recipe.script);
            assert_eq!(argv.len(), at("--python-expr") + 2, "nothing after the script: {argv:?}");
            assert_eq!(argv[at("--python-exit-code") + 1], "3");
            for flag in ["--python", "-P", "--python-text", "--python-console", "--enable-autoexec", "--addons", "--python-use-system-env"] {
                assert!(!argv.iter().any(|a| a == flag), "{flag}");
            }
            assert_eq!(argv.iter().filter(|a| a.starts_with("--python")).count(), 2);
            assert!(envs.borrow().iter().any(|k| k == "PCB4_NONCE"));
            assert!(envs.borrow().iter().any(|k| k == "BLENDER_USER_SCRIPTS"));
        }
        assert_eq!(std::fs::read(f.path("Demo/a.blend")).unwrap(), BLEND);
    }

    #[test]
    fn results_are_rebuilt_from_validated_numbers_without_names_or_paths() {
        let f = Fixture::new();
        f.write("a.blend", BLEND);
        crate::compat::approval::test_answer(true);
        let recipe = &ALL[0];
        let run = runner(|cmd, _| Ok(done(Some(0), cmd, &sample(recipe))));
        let Output::Json(v) = run_with(&f.ctx, &args(recipe.name, "a.blend"), &fake(), &run).unwrap() else {
            panic!()
        };
        let shown = v.to_string();
        assert!(!shown.contains("secret") && !shown.contains("Cube") && !shown.contains(":\\"), "{shown}");
        assert_eq!(v["result"]["scenes"], 7);
        assert_eq!(v["result"]["frame_start"], -5);
        assert_eq!(v["result"]["engine"], "CYCLES");

        let dims = &ALL[2];
        let run = runner(|cmd, _| Ok(done(Some(0), cmd, &sample(dims))));
        let Output::Json(v) = run_with(&f.ctx, &args(dims.name, "a.blend"), &fake(), &run).unwrap() else {
            panic!()
        };
        assert_eq!(v["result"]["size_x"], 1.2346);
    }

    #[test]
    fn tampered_or_malformed_output_is_rejected() {
        let n = "abc";
        let r = &ALL[0];
        let line = |m: &Map<String, Value>| format!("PCB4:{n}:{}\n", Value::Object(m.clone()));
        let good = sample(r);
        assert!(r.parse(line(&good).as_bytes(), n).is_ok());

        let mut extra = good.clone();
        extra.insert("scene_name".into(), json!("Secret"));
        let mut missing = good.clone();
        missing.remove("objects");
        let mut text = good.clone();
        text.insert("objects".into(), json!("many"));
        let mut negative = good.clone();
        negative.insert("objects".into(), json!(-1));
        let mut fractional = good.clone();
        fractional.insert("objects".into(), json!(1.5));
        let mut huge = good.clone();
        huge.insert("objects".into(), json!(2_000_000_000_000u64));
        let mut boolean = good.clone();
        boolean.insert("scenes".into(), json!(true));
        for bad in [extra, missing, text, negative, fractional, huge, boolean] {
            assert!(r.parse(line(&bad).as_bytes(), n).is_err(), "{bad:?}");
        }
        let ok = line(&good);
        assert!(r.parse(ok.as_bytes(), "other").is_err(), "wrong nonce");
        assert!(r.parse(format!("{ok}{ok}").as_bytes(), n).is_err(), "duplicate marker");
        assert!(r.parse(b"", n).is_err());
        assert!(r.parse(format!("PCB4:{n}:not json\n").as_bytes(), n).is_err());
        assert!(r.parse(format!("PCB4:{n}:{}\n", "x".repeat(5000)).as_bytes(), n).is_err());
        assert!(r.parse(format!("PCB4:{n}:[1,2]\n").as_bytes(), n).is_err());

        let mut engine = good.clone();
        engine.insert("engine".into(), json!("My Private Engine C:\\x"));
        let out = r.parse(line(&engine).as_bytes(), n).unwrap();
        assert_eq!(out["engine"], "other");
        let mut num = good.clone();
        num.insert("engine".into(), json!(3));
        assert!(r.parse(line(&num).as_bytes(), n).is_err());

        let dims = &ALL[2];
        let mut nan = sample(dims);
        nan.insert("size_x".into(), json!(1e30));
        assert!(dims.parse(line(&nan).as_bytes(), n).is_err());
        assert!(dims.parse(format!("PCB4:{n}:{{\"mesh_objects\":1,\"size_x\":NaN,\"size_y\":1,\"size_z\":1,\"largest_object_extent\":1}}\n").as_bytes(), n).is_err());
    }

    #[test]
    fn failures_and_timeouts_show_no_blender_text() {
        let f = Fixture::new();
        f.write("a.blend", BLEND);
        crate::compat::approval::test_answer(true);
        let a = || args("builtin:mesh_totals", "a.blend");
        let crash = runner(|cmd, _| Ok(done(Some(3), cmd, &sample(&ALL[1]))));
        let err = run_with(&f.ctx, &a(), &fake(), &crash).err().unwrap();
        assert!(err.contains("3") && !err.contains("secret") && !err.contains("PCB4"), "{err}");
        let hang = runner(|cmd, _| Ok(done(None, cmd, &sample(&ALL[1]))));
        assert!(run_with(&f.ctx, &a(), &fake(), &hang).err().unwrap().contains("stopped"));
        let silent = runner(|_, _| {
            Ok(proc::Done { code: Some(0), stdout: b"Blender quit\n".to_vec(), stderr: String::new(), truncated: false })
        });
        assert_eq!(run_with(&f.ctx, &a(), &fake(), &silent).err().unwrap(), BAD_RESULT);
        let broken = runner(|_, _| Err("Could not start the local program.".to_owned()));
        assert!(run_with(&f.ctx, &a(), &fake(), &broken).is_err());
    }
}

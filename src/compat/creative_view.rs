//! Creative View: an isolated preview surface that lives inside PC Bridge 4.
//!
//! The surface is built only from an image or a `.json` layout file the owner keeps in
//! `workspace/Projects`. Pointer, scroll, key and text tools act on that in-memory preview
//! (its own viewport, selection, text fields and private clipboard). Nothing here captures the
//! screen, reads the Windows clipboard, injects input, finds other windows or touches another
//! program. `roblox_studio_screenshot` shows a Studio screenshot file the owner saved; it is not
//! a live capture. Every tool needs the default-off "CreativeView" permission, and loading or
//! showing an owner image needs a fresh local yes each time.
use super::{Args, Ctx, Effect, Group, Outcome, Output, Tool, approval, archive, caps, history};
use image::{Rgba, RgbaImage};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    io::Cursor,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

const MAX_FILE_BYTES: u64 = 100 * 1024 * 1024;
const MAX_LAYOUT_BYTES: u64 = 64 * 1024;
const MAX_SIDE: u32 = 4096;
const DEFAULT_W: u32 = 1280;
const DEFAULT_H: u32 = 720;
const VIEW_W: u32 = 1600;
const VIEW_H: u32 = 1000;
const MAX_CONTROLS: usize = 100;
const MAX_LABEL: usize = 80;
const MAX_NOTE: usize = 4000;
const MAX_VALUE: usize = 10_000;
const MAX_CLIP: usize = 10_000;
const MAX_TYPE: usize = 2000;
const MAX_KEYS: usize = 32;
const MAX_EVENTS: usize = 50;
const MAX_SURFACES: usize = 4;
const IMAGE_EXTS: [&str; 6] = ["png", "jpg", "jpeg", "bmp", "gif", "webp"];

// ------------------------------------------------------------------ gates

fn gate_off() -> String {
    format!(
        "\"{}\" is turned off on this PC. The owner can turn it on in PC Bridge 4 > Modules > Tool permissions.",
        Group::CreativeView.label()
    )
}

/// Checked before work and again right after a local approval, so a switch flipped while the
/// prompt was open is honoured.
fn require(ctx: &Ctx) -> Result<(), String> {
    if caps::enabled(&ctx.app_root, Group::CreativeView) {
        Ok(())
    } else {
        Err(gate_off())
    }
}

fn ask_then_recheck(ctx: &Ctx, action: &str, detail: &str) -> Result<(), String> {
    require(ctx)?;
    approval::ask(action, detail)?;
    require(ctx)
}

// ------------------------------------------------------------------ model

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
struct Rect {
    x: u32,
    y: u32,
    w: u32,
    h: u32,
}

impl Rect {
    fn contains(&self, x: u32, y: u32) -> bool {
        x >= self.x && y >= self.y && x - self.x < self.w && y - self.y < self.h
    }
    fn json(&self) -> Value {
        json!({"x":self.x,"y":self.y,"width":self.w,"height":self.h})
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Button,
    Toggle,
    Field,
}

impl Kind {
    fn key(self) -> &'static str {
        match self {
            Self::Button => "button",
            Self::Toggle => "toggle",
            Self::Field => "field",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Control {
    id: String,
    label: String,
    kind: Kind,
    rect: Rect,
    on: bool,
    value: String,
}

/// Everything a tool may change. Cloned, edited, then committed only when the whole call worked.
#[derive(Clone, Debug, PartialEq, Default)]
struct State {
    controls: Vec<Control>,
    focus: Option<usize>,
    /// Caret as a character index into the focused field.
    caret: usize,
    select_all: bool,
    selection: Option<Rect>,
    clipboard: String,
    events: VecDeque<String>,
    view_x: u32,
    view_y: u32,
}

struct Surface {
    /// Workspace-relative display name of what was loaded.
    source: String,
    note: String,
    width: u32,
    height: u32,
    image: Option<RgbaImage>,
    state: State,
}

impl Surface {
    fn view(&self) -> Rect {
        Rect {
            x: self.state.view_x,
            y: self.state.view_y,
            w: self.width.min(VIEW_W),
            h: self.height.min(VIEW_H),
        }
    }
}

static SURFACES: Mutex<BTreeMap<PathBuf, Surface>> = Mutex::new(BTreeMap::new());

fn surfaces() -> MutexGuard<'static, BTreeMap<PathBuf, Surface>> {
    SURFACES.lock().unwrap_or_else(|p| p.into_inner())
}

const NOTHING_LOADED: &str =
    "No preview is loaded. Call screenshot with source = a project image or .json layout first.";

/// Run `edit` on a copy of the loaded preview's state; keep the copy only if it succeeded.
fn with_state(
    ctx: &Ctx,
    edit: impl FnOnce(&mut State, &Surface) -> Result<Value, String>,
) -> Outcome {
    require(ctx)?;
    let mut all = surfaces();
    let surface = all.get_mut(&ctx.app_root).ok_or(NOTHING_LOADED)?;
    let mut next = surface.state.clone();
    let out = edit(&mut next, surface)?;
    surface.state = next;
    Ok(Output::Json(out))
}

fn install(ctx: &Ctx, surface: Surface) {
    let mut all = surfaces();
    if !all.contains_key(&ctx.app_root) && all.len() >= MAX_SURFACES {
        let oldest = all.keys().next().cloned();
        if let Some(key) = oldest {
            all.remove(&key);
        }
    }
    all.insert(ctx.app_root.clone(), surface);
}

fn push_event(state: &mut State, text: String) {
    if state.events.len() >= MAX_EVENTS {
        state.events.pop_front();
    }
    state.events.push_back(text);
}

fn clean(text: &str, max: usize) -> String {
    text.chars().filter(|c| !c.is_control()).take(max).collect()
}

// ------------------------------------------------------------------ loading

fn projects(ctx: &Ctx) -> PathBuf {
    ctx.app_root.join("workspace").join("Projects")
}

fn ext(path: &Path) -> String {
    path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default()
}

/// A checked existing file strictly inside Projects.
fn project_file(ctx: &Ctx, client: &str) -> Result<(PathBuf, String), String> {
    let shelf = ctx.shelf()?;
    let path = shelf.existing(client)?;
    if !history::within(&path, &projects(ctx)) || !path.is_file() {
        return Err("Use a file inside workspace/Projects.".into());
    }
    if fs::metadata(&path).map_or(u64::MAX, |m| m.len()) > MAX_FILE_BYTES {
        return Err("That file is over 100 MB.".into());
    }
    let rel = shelf.rel(&path);
    Ok((path, rel))
}

fn decode(path: &Path) -> Result<RgbaImage, String> {
    if !IMAGE_EXTS.contains(&ext(path).as_str()) {
        return Err("Use a png, jpg, bmp, gif or webp image.".into());
    }
    let data = fs::read(path).map_err(|_| "Could not read the image.")?;
    decode_bytes(data)
}

fn decode_bytes(data: Vec<u8>) -> Result<RgbaImage, String> {
    let mut reader = image::ImageReader::new(Cursor::new(data))
        .with_guessed_format()
        .map_err(|_| "Could not read the image.")?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(256 * 1024 * 1024);
    reader.limits(limits);
    let image = reader
        .decode()
        .map_err(|_| format!("Not a supported image, or larger than {MAX_SIDE} pixels a side."))?;
    Ok(image.to_rgba8())
}

fn num(v: &Value, key: &str, default: u32) -> Result<u32, String> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(n) => n
            .as_u64()
            .filter(|n| *n <= u64::from(MAX_SIDE))
            .map(|n| n as u32)
            .ok_or_else(|| format!("Layout '{key}' must be a whole number from 0 to {MAX_SIDE}.")),
    }
}

/// Parse a layout's controls against the surface size. Pure: used by tests directly.
fn parse_controls(layout: &Value, width: u32, height: u32) -> Result<Vec<Control>, String> {
    let list = match layout.get("controls") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(list)) => list,
        Some(_) => return Err("Layout 'controls' must be a list.".into()),
    };
    if list.len() > MAX_CONTROLS {
        return Err(format!("A layout may have at most {MAX_CONTROLS} controls."));
    }
    let mut out = Vec::with_capacity(list.len());
    for (i, c) in list.iter().enumerate() {
        let label = clean(c.get("label").and_then(Value::as_str).unwrap_or(""), MAX_LABEL);
        if label.trim().is_empty() {
            return Err(format!("Control {} needs a label.", i + 1));
        }
        let kind = match c.get("kind").and_then(Value::as_str).unwrap_or("button") {
            "button" => Kind::Button,
            "toggle" => Kind::Toggle,
            "field" => Kind::Field,
            _ => return Err(format!("Control {} kind must be button, toggle or field.", i + 1)),
        };
        let rect = Rect { x: num(c, "x", 0)?, y: num(c, "y", 0)?, w: num(c, "w", 0)?, h: num(c, "h", 0)? };
        if rect.w == 0 || rect.h == 0 || rect.x + rect.w > width || rect.y + rect.h > height {
            return Err(format!("Control {} must have a size and fit inside the {width}x{height} surface.", i + 1));
        }
        let id = clean(c.get("id").and_then(Value::as_str).unwrap_or(""), MAX_LABEL);
        out.push(Control {
            id: if id.is_empty() { format!("c{}", i + 1) } else { id },
            label,
            kind,
            rect,
            on: c.get("on").and_then(Value::as_bool).unwrap_or(false),
            value: if kind == Kind::Field {
                clean(c.get("value").and_then(Value::as_str).unwrap_or(""), MAX_VALUE)
            } else {
                String::new()
            },
        });
    }
    Ok(out)
}

fn load(ctx: &Ctx, client: &str) -> Result<Surface, String> {
    let (path, rel) = project_file(ctx, client)?;
    if ext(&path) != "json" {
        let image = decode(&path)?;
        return Ok(surface_from(rel, String::new(), image.width(), image.height(), Some(image), Vec::new()));
    }
    if fs::metadata(&path).map_or(u64::MAX, |m| m.len()) > MAX_LAYOUT_BYTES {
        return Err("A layout file may be at most 64 KB.".into());
    }
    let layout: Value = fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .filter(Value::is_object)
        .ok_or("The layout is not a JSON object.")?;
    let image = match layout.get("image").and_then(Value::as_str) {
        Some(img) if !img.trim().is_empty() => Some(decode(&project_file(ctx, img)?.0)?),
        _ => None,
    };
    let (width, height) = match &image {
        Some(i) => (i.width(), i.height()),
        None => (num(&layout, "width", DEFAULT_W)?.max(1), num(&layout, "height", DEFAULT_H)?.max(1)),
    };
    let controls = parse_controls(&layout, width, height)?;
    let note = clean(layout.get("text").and_then(Value::as_str).unwrap_or(""), MAX_NOTE);
    Ok(surface_from(rel, note, width, height, image, controls))
}

fn surface_from(
    source: String,
    note: String,
    width: u32,
    height: u32,
    image: Option<RgbaImage>,
    controls: Vec<Control>,
) -> Surface {
    Surface { source, note, width, height, image, state: State { controls, ..State::default() } }
}

// ------------------------------------------------------------------ rendering

fn outline(img: &mut RgbaImage, area: Rect, r: Rect, color: Rgba<u8>) {
    let (ax, ay) = (i64::from(area.x), i64::from(area.y));
    let (w, h) = (i64::from(img.width()), i64::from(img.height()));
    let (x0, y0) = (i64::from(r.x) - ax, i64::from(r.y) - ay);
    let (x1, y1) = (x0 + i64::from(r.w) - 1, y0 + i64::from(r.h) - 1);
    let mut put = |x: i64, y: i64| {
        if (0..w).contains(&x) && (0..h).contains(&y) {
            img.put_pixel(x as u32, y as u32, color);
        }
    };
    for t in 0..2 {
        for x in x0..=x1 {
            put(x, y0 + t);
            put(x, y1 - t);
        }
        for y in y0..=y1 {
            put(x0 + t, y);
            put(x1 - t, y);
        }
    }
}

fn render(s: &Surface, area: Rect) -> RgbaImage {
    let mut img = match &s.image {
        Some(src) => RgbaImage::from_fn(area.w, area.h, |x, y| *src.get_pixel(area.x + x, area.y + y)),
        None => RgbaImage::from_pixel(area.w, area.h, Rgba([236, 236, 236, 255])),
    };
    for (i, c) in s.state.controls.iter().enumerate() {
        let color = match (c.kind, s.state.focus == Some(i), c.on) {
            (_, true, _) => Rgba([0, 170, 70, 255]),
            (Kind::Toggle, _, true) => Rgba([150, 60, 200, 255]),
            _ => Rgba([30, 110, 230, 255]),
        };
        outline(&mut img, area, c.rect, color);
    }
    if let Some(sel) = s.state.selection {
        outline(&mut img, area, sel, Rgba([255, 140, 0, 255]));
    }
    img
}

fn picture(s: &Surface, area: Rect, max_side: u32, extra: Value) -> Outcome {
    let (data, sw, sh) = archive::jpeg(image::DynamicImage::ImageRgba8(render(s, area)), max_side)?;
    let mut note = json!({
        "source": s.source, "region": area.json(), "shown_width": sw, "shown_height": sh,
        "viewport": s.view().json(),
        "note": "Bridge 4 preview of an owner project file, with control outlines (blue), focus (green), toggles on (purple) and selection (orange). Not a live screen capture. Pointer tools take viewport pixel coordinates."
    });
    if let (Some(n), Some(e)) = (note.as_object_mut(), extra.as_object()) {
        n.extend(e.clone());
    }
    Ok(Output::Image { note, mime: "image/jpeg", data })
}

fn max_side(args: &Args) -> Result<u32, String> {
    let m = args.int("max_side", 1600);
    if !(64..=2000).contains(&m) {
        return Err("Argument 'max_side' must be between 64 and 2000.".into());
    }
    Ok(m as u32)
}

// ------------------------------------------------------------------ tools

fn screenshot(ctx: &Ctx, args: &Args) -> Outcome {
    require(ctx)?;
    let side = max_side(args)?;
    let region = args.str("region", "viewport").trim().to_ascii_lowercase();
    if !["viewport", "selection", "full"].contains(&region.as_str()) {
        return Err("Argument 'region' must be viewport, selection or full.".into());
    }
    let source = args.str("source", "").trim();
    if !source.is_empty() {
        // Validate the path before asking, so the prompt names a real project file.
        let (_, rel) = project_file(ctx, source)?;
        ask_then_recheck(
            ctx,
            "Load this project file into PC Bridge 4's own preview and send a picture of it to the connected AI client:",
            &format!("{rel}\nOnly this file is shown. Your screen, other windows and the Windows clipboard are not touched."),
        )?;
        let surface = load(ctx, source)?;
        install(ctx, surface);
    } else {
        let all = surfaces();
        let s = all.get(&ctx.app_root).ok_or(NOTHING_LOADED)?;
        let detail = format!("{}\nA picture of PC Bridge 4's own preview of this file. Not a screen capture.", s.source);
        drop(all);
        ask_then_recheck(ctx, "Send a picture of the Bridge 4 project preview to the connected AI client:", &detail)?;
    }
    let all = surfaces();
    let s = all.get(&ctx.app_root).ok_or(NOTHING_LOADED)?;
    let area = match region.as_str() {
        "full" => Rect { x: 0, y: 0, w: s.width, h: s.height },
        "selection" => s.state.selection.ok_or("Nothing is selected; use mouse_drag first.")?,
        _ => s.view(),
    };
    picture(s, area, side, json!({}))
}

fn studio_screenshot(ctx: &Ctx, args: &Args) -> Outcome {
    require(ctx)?;
    let side = max_side(args)?;
    let (path, rel) = project_file(ctx, args.str("path", "").trim())?;
    if ext(&path) == "json" {
        return Err("Name a Studio screenshot image (png, jpg, bmp, gif or webp).".into());
    }
    ask_then_recheck(
        ctx,
        "Send this saved Roblox Studio screenshot to the connected AI client:",
        &format!("{rel}\nAn image file you saved in Projects. Studio and your screen are not captured."),
    )?;
    let image = decode(&path)?;
    let surface = surface_from(rel, String::new(), image.width(), image.height(), Some(image), Vec::new());
    let area = Rect { x: 0, y: 0, w: surface.width, h: surface.height };
    let out = picture(
        &surface,
        area,
        side,
        json!({"capture":"saved_file","live":false,
            "note":"Owner-saved Roblox Studio screenshot from Projects, now also the Bridge 4 preview. Not a live capture."}),
    );
    install(ctx, surface);
    out
}

fn control_json(c: &Control, focused: bool) -> Value {
    let mut v = json!({"id":c.id,"label":c.label,"kind":c.kind.key(),"rect":c.rect.json()});
    match c.kind {
        Kind::Toggle => v["on"] = json!(c.on),
        Kind::Field => {
            v["value"] = json!(c.value);
            v["focused"] = json!(focused);
        }
        Kind::Button => {}
    }
    v
}

/// What a click on control `i` does to the preview.
fn activate(state: &mut State, i: usize) -> Value {
    let c = &mut state.controls[i];
    let label = c.label.clone();
    match c.kind {
        Kind::Button => push_event(state, format!("pressed {label}")),
        Kind::Toggle => {
            c.on = !c.on;
            let on = c.on;
            push_event(state, format!("{label} {}", if on { "on" } else { "off" }));
        }
        Kind::Field => {
            state.caret = c.value.chars().count();
            state.focus = Some(i);
            state.select_all = false;
        }
    }
    if state.controls[i].kind != Kind::Field {
        state.focus = None;
    }
    control_json(&state.controls[i], state.focus == Some(i))
}

fn find_label(controls: &[Control], text: &str) -> Result<usize, String> {
    let want = text.trim().to_lowercase();
    if want.is_empty() {
        return Err("Argument 'text' is empty.".into());
    }
    if let Some(i) = controls.iter().position(|c| c.label.to_lowercase() == want) {
        return Ok(i);
    }
    let hits: Vec<usize> =
        (0..controls.len()).filter(|i| controls[*i].label.to_lowercase().contains(&want)).collect();
    match hits.as_slice() {
        [one] => Ok(*one),
        [] => Err("No control in the preview has that label.".into()),
        many => Err(format!("{} controls match; use the exact label.", many.len())),
    }
}

fn click_text(ctx: &Ctx, args: &Args) -> Outcome {
    let text = args.str("text", "").to_owned();
    with_state(ctx, |st, _| {
        let i = find_label(&st.controls, &text)?;
        Ok(json!({"clicked": activate(st, i)}))
    })
}

fn point(args: &Args, kx: &str, ky: &str, view: Rect) -> Result<(u32, u32), String> {
    let (x, y) = (args.int(kx, -1), args.int(ky, -1));
    if !(0..i64::from(view.w)).contains(&x) || !(0..i64::from(view.h)).contains(&y) {
        return Err(format!("'{kx}','{ky}' must be inside the {}x{} viewport.", view.w, view.h));
    }
    Ok((view.x + x as u32, view.y + y as u32))
}

fn mouse_click(ctx: &Ctx, args: &Args) -> Outcome {
    with_state(ctx, |st, s| {
        let view = Rect { x: st.view_x, y: st.view_y, ..s.view() };
        let (x, y) = point(args, "x", "y", view)?;
        match (0..st.controls.len()).rev().find(|i| st.controls[*i].rect.contains(x, y)) {
            Some(i) => Ok(json!({"surface_point":[x,y],"clicked": activate(st, i)})),
            None => {
                st.focus = None;
                st.select_all = false;
                Ok(json!({"surface_point":[x,y],"clicked":null}))
            }
        }
    })
}

fn mouse_drag(ctx: &Ctx, args: &Args) -> Outcome {
    with_state(ctx, |st, s| {
        let view = Rect { x: st.view_x, y: st.view_y, ..s.view() };
        let (x1, y1) = point(args, "x1", "y1", view)?;
        let (x2, y2) = point(args, "x2", "y2", view)?;
        let sel = Rect { x: x1.min(x2), y: y1.min(y2), w: x1.abs_diff(x2) + 1, h: y1.abs_diff(y2) + 1 };
        st.selection = Some(sel);
        Ok(json!({"selection": sel.json(),
            "hint":"screenshot(region='selection') shows just this area. Dragging only selects; nothing moves."}))
    })
}

fn scroll(ctx: &Ctx, args: &Args) -> Outcome {
    let (dx, dy) = (args.int("dx", 0), args.int("dy", 0));
    if !(-10_000..=10_000).contains(&dx) || !(-10_000..=10_000).contains(&dy) {
        return Err("'dx' and 'dy' must be between -10000 and 10000.".into());
    }
    with_state(ctx, |st, s| {
        let v = s.view();
        let pan = |at: u32, d: i64, max: u32| (i64::from(at) + d).clamp(0, i64::from(max)) as u32;
        st.view_x = pan(st.view_x, dx, s.width - v.w);
        st.view_y = pan(st.view_y, dy, s.height - v.h);
        Ok(json!({"viewport": Rect{x:st.view_x,y:st.view_y,..v}.json(),
            "surface":{"width":s.width,"height":s.height}}))
    })
}

fn byte_at(s: &str, chars: usize) -> usize {
    s.char_indices().nth(chars).map_or(s.len(), |(i, _)| i)
}

fn focused(st: &mut State) -> Result<&mut Control, String> {
    let i = st.focus.ok_or("No text field is focused; click one first.")?;
    Ok(&mut st.controls[i])
}

fn insert(st: &mut State, text: &str) -> Result<(), String> {
    let (all, caret) = (st.select_all, st.caret);
    let field = focused(st)?;
    if all {
        field.value.clear();
    }
    let at = if all { 0 } else { caret.min(field.value.chars().count()) };
    if field.value.chars().count() + text.chars().count() > MAX_VALUE {
        return Err(format!("A field holds at most {MAX_VALUE} characters."));
    }
    let b = byte_at(&field.value, at);
    field.value.insert_str(b, text);
    st.caret = at + text.chars().count();
    st.select_all = false;
    Ok(())
}

const KEYS: [&str; 14] = [
    "backspace", "delete", "enter", "left", "right", "home", "end", "tab", "escape", "ctrl+a",
    "ctrl+c", "ctrl+x", "ctrl+v", "space",
];

fn press(st: &mut State, key: &str) -> Result<(), String> {
    match key {
        "tab" => {
            let fields: Vec<usize> =
                (0..st.controls.len()).filter(|i| st.controls[*i].kind == Kind::Field).collect();
            let next = match st.focus.and_then(|f| fields.iter().position(|i| *i == f)) {
                Some(p) => fields.get(p + 1).or(fields.first()).copied(),
                None => fields.first().copied(),
            };
            let i = next.ok_or("The preview has no text fields.")?;
            st.focus = Some(i);
            st.caret = st.controls[i].value.chars().count();
            st.select_all = false;
        }
        "escape" => {
            st.focus = None;
            st.select_all = false;
            st.selection = None;
        }
        "space" => insert(st, " ")?,
        "ctrl+v" => {
            let clip = st.clipboard.clone();
            insert(st, &clip)?;
        }
        "ctrl+a" => {
            focused(st)?;
            st.select_all = true;
        }
        "ctrl+c" | "ctrl+x" => {
            if !st.select_all {
                return Err("Copy and cut take the whole field: press ctrl+a first.".into());
            }
            let cut = key == "ctrl+x";
            let field = focused(st)?;
            let text = field.value.clone();
            if cut {
                field.value.clear();
            }
            st.clipboard = text.chars().take(MAX_CLIP).collect();
            if cut {
                st.caret = 0;
                st.select_all = false;
            }
        }
        "enter" => {
            let field = focused(st)?;
            let line = format!("submitted {}: {}", field.label, field.value.chars().take(200).collect::<String>());
            push_event(st, line);
        }
        _ => {
            let (all, caret) = (st.select_all, st.caret);
            let field = focused(st)?;
            let len = field.value.chars().count();
            let caret = caret.min(len);
            let new_caret = match key {
                "backspace" | "delete" if all => {
                    field.value.clear();
                    0
                }
                "backspace" if caret > 0 => {
                    let b = byte_at(&field.value, caret - 1);
                    field.value.remove(b);
                    caret - 1
                }
                "delete" if caret < len => {
                    let b = byte_at(&field.value, caret);
                    field.value.remove(b);
                    caret
                }
                "left" => caret.saturating_sub(1),
                "right" => (caret + 1).min(len),
                "home" => 0,
                "end" => len,
                _ => caret,
            };
            st.caret = new_caret;
            st.select_all = false;
        }
    }
    Ok(())
}

fn parse_keys(text: &str) -> Result<Vec<String>, String> {
    let keys: Vec<String> = text.split_whitespace().map(str::to_ascii_lowercase).collect();
    if keys.is_empty() || keys.len() > MAX_KEYS {
        return Err(format!("Give 1 to {MAX_KEYS} keys separated by spaces."));
    }
    if let Some(bad) = keys.iter().find(|k| !KEYS.contains(&k.as_str())) {
        return Err(format!("'{}' is not a preview key. Use: {}.", clean(bad, 20), KEYS.join(", ")));
    }
    Ok(keys)
}

fn field_state(st: &State) -> Value {
    match st.focus {
        Some(i) => json!({"focused": control_json(&st.controls[i], true), "caret": st.caret,
            "all_selected": st.select_all}),
        None => json!({"focused": null}),
    }
}

fn press_keys(ctx: &Ctx, args: &Args) -> Outcome {
    let keys = parse_keys(args.str("keys", ""))?;
    with_state(ctx, |st, _| {
        for k in &keys {
            press(st, k)?;
        }
        Ok(field_state(st))
    })
}

fn type_text(ctx: &Ctx, args: &Args) -> Outcome {
    let text = args.str("text", "").to_owned();
    if text.is_empty() || text.chars().count() > MAX_TYPE || text.chars().any(char::is_control) {
        return Err(format!("Give 1 to {MAX_TYPE} characters with no line breaks or control characters."));
    }
    with_state(ctx, |st, _| {
        insert(st, &text)?;
        Ok(field_state(st))
    })
}

fn read_screen_text(ctx: &Ctx, _: &Args) -> Outcome {
    with_state(ctx, |st, s| {
        let view = s.view();
        let controls: Vec<Value> = st
            .controls
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let mut v = control_json(c, st.focus == Some(i));
                let r = c.rect;
                v["in_viewport"] = json!(
                    r.x < view.x + view.w && view.x < r.x + r.w && r.y < view.y + view.h && view.y < r.y + r.h
                );
                v
            })
            .collect();
        Ok(json!({
            "source": s.source, "text": s.note, "controls": controls,
            "viewport": view.json(), "selection": st.selection.map(|r| r.json()),
            "recent_events": st.events,
            "note": "Text of the Bridge 4 preview layout only (labels, field values, notes). Pixels are not read: there is no OCR."
        }))
    })
}

fn clipboard_get(ctx: &Ctx, _: &Args) -> Outcome {
    with_state(ctx, |st, _| {
        Ok(json!({"text": st.clipboard, "chars": st.clipboard.chars().count(),
            "note":"Private Bridge 4 preview clipboard (filled by ctrl+c / ctrl+x). Not the Windows clipboard."}))
    })
}

// ------------------------------------------------------------------ table

fn side_schema() -> Value {
    json!({"type":"integer","minimum":64,"maximum":2000,"default":1600})
}

fn coord(text: &str) -> Value {
    json!({"type":"integer","minimum":0,"maximum":VIEW_W,"description":text})
}

macro_rules! creative {
    ($name:literal, $desc:literal, $effect:expr, $schema:expr, $req:expr, $run:expr) => {
        Tool {
            name: $name,
            description: concat!($desc, " Works only on PC Bridge 4's own preview of an owner project file, never on the real screen, other windows or the Windows clipboard."),
            effect: $effect,
            group: Some(Group::CreativeView),
            open_world: false,
            schema: $schema,
            required: $req,
            run: $run,
        }
    };
}

pub(super) const TOOLS: &[Tool] = &[
    creative!("screenshot",
        "Picture of the Bridge 4 project preview. source = a project image or .json layout in Projects to load first (layout: {image?, width?, height?, text?, controls:[{id?, label, kind: button|toggle|field, x, y, w, h, on?, value?}]}). region: viewport (default) | selection | full. max_side 64-2000. Asks the owner on the PC every time.",
        Effect::Read,
        || json!({"source":{"type":"string","maxLength":1000,"default":""},
            "region":{"type":"string","enum":["viewport","selection","full"],"maxLength":10,"default":"viewport"},
            "max_side": side_schema()}),
        &[], screenshot),
    creative!("roblox_studio_screenshot",
        "Show a Roblox Studio screenshot the owner saved in Projects (path) and make it the preview. Not a live capture: Studio is never captured and there is no screen fallback. Asks the owner on the PC every time.",
        Effect::Read,
        || json!({"path":{"type":"string","maxLength":1000},"max_side": side_schema()}),
        &["path"], studio_screenshot),
    creative!("click_text",
        "Click the preview control whose label matches text (exact, else one unique partial match). Buttons log a press, toggles flip, fields take focus.",
        Effect::Write,
        || json!({"text":{"type":"string","maxLength":MAX_LABEL}}),
        &["text"], click_text),
    creative!("read_screen_text",
        "Text of the preview layout: labels, field values, layout notes, viewport, selection and recent presses. No OCR of pixels.",
        Effect::Read,
        || json!({}),
        &[], read_screen_text),
    creative!("mouse_click",
        "Click at x,y viewport pixels of the preview; hits the topmost control there.",
        Effect::Write,
        || json!({"x": coord("Viewport x."), "y": coord("Viewport y.")}),
        &["x", "y"], mouse_click),
    creative!("mouse_drag",
        "Drag from x1,y1 to x2,y2 (viewport pixels) to set the preview selection rectangle. Selects only; nothing moves.",
        Effect::Write,
        || json!({"x1": coord("Start x."), "y1": coord("Start y."), "x2": coord("End x."), "y2": coord("End y.")}),
        &["x1", "y1", "x2", "y2"], mouse_drag),
    creative!("scroll",
        "Pan the preview viewport by dx,dy pixels (-10000 to 10000) over a surface larger than 1600x1000.",
        Effect::Write,
        || json!({"dx":{"type":"integer","minimum":-10000,"maximum":10000,"default":0},
            "dy":{"type":"integer","minimum":-10000,"maximum":10000,"default":0}}),
        &[], scroll),
    creative!("press_keys",
        "Press up to 32 space-separated preview keys on the focused field: backspace delete enter left right home end tab escape space ctrl+a ctrl+c ctrl+x ctrl+v. All or nothing.",
        Effect::Write,
        || json!({"keys":{"type":"string","maxLength":300}}),
        &["keys"], press_keys),
    creative!("type_text",
        "Type up to 2000 characters (no line breaks) into the focused preview field.",
        Effect::Write,
        || json!({"text":{"type":"string","maxLength":MAX_TYPE}}),
        &["text"], type_text),
    creative!("clipboard_get",
        "Read the private preview clipboard filled by ctrl+c / ctrl+x.",
        Effect::Read,
        || json!({}),
        &[], clipboard_get),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::{call, check_args, testkit::Fixture};

    fn tool(name: &str) -> &'static Tool {
        TOOLS.iter().find(|t| t.name == name).unwrap()
    }

    fn run(f: &Fixture, name: &str, args: Value) -> Outcome {
        let t = tool(name);
        call(t, &f.ctx, &check_args(t, Some(&args))?)
    }

    fn json_of(out: Outcome) -> Value {
        match out.unwrap() {
            Output::Json(v) => v,
            Output::Image { note, .. } => note,
            Output::Text(t) => Value::String(t),
        }
    }

    fn png(f: &Fixture, rel: &str, w: u32, h: u32) {
        let mut data = Vec::new();
        image::DynamicImage::ImageRgba8(RgbaImage::from_pixel(w, h, Rgba([10, 20, 30, 255])))
            .write_to(&mut Cursor::new(&mut data), image::ImageFormat::Png)
            .unwrap();
        f.write(rel, &data);
    }

    fn layout(f: &Fixture) {
        png(f, "game/bg.png", 2000, 1200);
        let l = json!({"image":"game/bg.png","text":"Main menu mock",
            "controls":[
                {"id":"play","label":"Play","kind":"button","x":10,"y":10,"w":100,"h":40},
                {"label":"Music","kind":"toggle","x":10,"y":60,"w":100,"h":40},
                {"id":"name","label":"Player name","kind":"field","x":10,"y":110,"w":300,"h":40,"value":"Ana"},
                {"label":"Seed","kind":"field","x":1800,"y":1100,"w":100,"h":40}
            ]});
        f.write("game/menu.json", l.to_string().as_bytes());
    }

    fn ready() -> Fixture {
        let f = Fixture::new();
        layout(&f);
        caps::set(&f.ctx.app_root, Group::CreativeView, true).unwrap();
        approval::test_answer(true);
        let out = run(&f, "screenshot", json!({"source":"game/menu.json"}));
        assert!(matches!(out, Ok(Output::Image { .. })));
        f
    }

    #[test]
    fn every_tool_is_off_until_enabled() {
        let f = Fixture::new();
        for t in TOOLS {
            assert_eq!(t.group, Some(Group::CreativeView));
            let err = call(t, &f.ctx, &Args(serde_json::Map::new())).err().unwrap();
            assert!(err.contains("turned off"), "{}", t.name);
        }
        assert_eq!(TOOLS.len(), 10);
    }

    #[test]
    fn owner_images_need_a_yes_every_time() {
        let f = Fixture::new();
        layout(&f);
        caps::set(&f.ctx.app_root, Group::CreativeView, true).unwrap();
        approval::test_answer(false);
        assert!(run(&f, "screenshot", json!({"source":"game/menu.json"})).is_err());
        assert!(run(&f, "read_screen_text", json!({})).is_err(), "declined load leaves nothing loaded");
        assert!(run(&f, "roblox_studio_screenshot", json!({"path":"game/bg.png"})).is_err());
        approval::test_answer(true);
        let note = json_of(run(&f, "roblox_studio_screenshot", json!({"path":"game/bg.png","max_side":200})));
        assert_eq!(note["live"], false);
        assert!(note["shown_width"].as_u64().unwrap() <= 200);
        approval::test_answer(false);
        assert!(run(&f, "screenshot", json!({})).is_err());
        approval::test_answer(true);
        assert!(run(&f, "screenshot", json!({})).is_ok());
    }

    #[test]
    fn files_outside_projects_and_bad_layouts_are_refused() {
        let f = ready();
        assert!(run(&f, "screenshot", json!({"source":"../settings/tool-permissions.json"})).is_err());
        assert!(run(&f, "roblox_studio_screenshot", json!({"path":"game/menu.json"})).is_err());
        f.write("game/bad.json", br#"{"controls":[{"label":"X","x":5000,"y":0,"w":1,"h":1}]}"#);
        assert!(run(&f, "screenshot", json!({"source":"game/bad.json"})).is_err());
        assert!(parse_controls(&json!({"controls":[{"label":"","w":1,"h":1}]}), 10, 10).is_err());
        assert!(parse_controls(&json!({"controls":[{"label":"a","kind":"slider","w":1,"h":1}]}), 10, 10).is_err());
        let many: Vec<Value> = (0..101).map(|_| json!({"label":"a","w":1,"h":1})).collect();
        assert!(parse_controls(&json!({"controls":many}), 10, 10).is_err());
    }

    #[test]
    fn clicks_toggle_focus_and_log() {
        let f = ready();
        assert_eq!(json_of(run(&f, "click_text", json!({"text":"play"})))["clicked"]["id"], "play");
        let v = json_of(run(&f, "mouse_click", json!({"x":20,"y":70})));
        assert_eq!(v["clicked"]["on"], true);
        assert!(run(&f, "click_text", json!({"text":"nope"})).is_err());
        let text = json_of(run(&f, "read_screen_text", json!({})));
        assert_eq!(text["recent_events"], json!(["pressed Play", "Music on"]));
        assert_eq!(text["text"], "Main menu mock");
        assert_eq!(text["controls"][3]["in_viewport"], false);
        assert!(run(&f, "mouse_click", json!({"x":1600,"y":0})).is_err());
    }

    #[test]
    fn typing_keys_and_private_clipboard() {
        let f = ready();
        assert!(run(&f, "type_text", json!({"text":"x"})).is_err(), "no field focused");
        run(&f, "click_text", json!({"text":"Player name"})).unwrap();
        run(&f, "type_text", json!({"text":"lia"})).unwrap();
        let v = json_of(run(&f, "press_keys", json!({"keys":"home right ctrl+a ctrl+c"})));
        assert_eq!(v["focused"]["value"], "Analia");
        assert_eq!(json_of(run(&f, "clipboard_get", json!({})))["text"], "Analia");
        run(&f, "press_keys", json!({"keys":"tab ctrl+v enter"})).unwrap();
        let text = json_of(run(&f, "read_screen_text", json!({})));
        assert_eq!(text["controls"][3]["value"], "Analia");
        assert!(text["recent_events"][0].as_str().unwrap().starts_with("submitted Seed"));
        // All or nothing: an unknown key or a failing key leaves the state unchanged.
        assert!(run(&f, "press_keys", json!({"keys":"backspace alt+f4"})).is_err());
        assert!(run(&f, "press_keys", json!({"keys":"escape backspace"})).is_err());
        let after = json_of(run(&f, "read_screen_text", json!({})));
        assert_eq!(after["controls"][3]["value"], "Analia");
        assert!(run(&f, "type_text", json!({"text":"a\nb"})).is_err());
        assert!(run(&f, "press_keys", json!({"keys":"left ".repeat(33)})).is_err());
    }

    #[test]
    fn drag_selects_scroll_pans_and_selection_renders() {
        let f = ready();
        assert!(run(&f, "screenshot", json!({"region":"selection"})).is_err());
        let v = json_of(run(&f, "mouse_drag", json!({"x1":50,"y1":40,"x2":10,"y2":20})));
        assert_eq!(v["selection"], json!({"x":10,"y":20,"width":41,"height":21}));
        let note = json_of(run(&f, "screenshot", json!({"region":"selection"})));
        assert_eq!(note["region"]["width"], 41);
        let v = json_of(run(&f, "scroll", json!({"dx":9000,"dy":-5})));
        assert_eq!(v["viewport"], json!({"x":400,"y":0,"width":1600,"height":1000}));
        assert!(run(&f, "scroll", json!({"dx":10001})).is_err());
        let text = json_of(run(&f, "read_screen_text", json!({})));
        assert_eq!(text["controls"][3]["in_viewport"], false);
        run(&f, "scroll", json!({"dy":500})).unwrap();
        let text = json_of(run(&f, "read_screen_text", json!({})));
        assert_eq!(text["controls"][3]["in_viewport"], true);
        assert!(run(&f, "screenshot", json!({"max_side":63})).is_err());
        assert!(run(&f, "screenshot", json!({"region":"desktop"})).is_err());
    }

    #[test]
    fn plain_image_preview_has_no_controls() {
        let f = Fixture::new();
        png(&f, "shot.png", 64, 48);
        caps::set(&f.ctx.app_root, Group::CreativeView, true).unwrap();
        approval::test_answer(true);
        let note = json_of(run(&f, "screenshot", json!({"source":"shot.png","region":"full"})));
        assert_eq!(note["region"], json!({"x":0,"y":0,"width":64,"height":48}));
        assert_eq!(json_of(run(&f, "read_screen_text", json!({})))["controls"], json!([]));
        assert!(run(&f, "click_text", json!({"text":"Play"})).is_err());
    }
}

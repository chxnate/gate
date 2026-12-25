//! Modern native Win32 + GDI+ dashboard for Gate MCP.
//! Zero Electron/WebView overhead, anti-aliased cards & toggles, live RAM telemetry,
//! tray memory hibernation, and local-only security profiles.
#![allow(unsafe_op_in_unsafe_fn)]
#[path = "tray.rs"]
mod tray;

use crate::{
    compat::caps::{self, AccessProfile, Category, Group},
    core::{Controller, Snapshot},
    ui_gfx::{
        ALIGN_CENTER, ALIGN_LEFT, ALIGN_RIGHT, ALIGN_WRAP, Canvas, FontSet, GdiPlusGuard, bgr,
    },
};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    mem::size_of,
    os::windows::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    sync::mpsc,
    time::{Duration, Instant, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::{Dwm::DwmSetWindowAttribute, Gdi::*},
    System::{
        DataExchange::*,
        LibraryLoader::GetModuleHandleW,
        Memory::*,
        ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::GetCurrentProcess,
    },
    UI::{
        HiDpi::{
            DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForWindow,
            SetProcessDpiAwarenessContext,
        },
        Input::KeyboardAndMouse::{TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent},
        Shell::ShellExecuteW,
        WindowsAndMessaging::*,
    },
};

pub(crate) const RESTORE_MSG: u32 = WM_APP + 18;
const TRAY: u32 = WM_APP + 17;
const WM_MOUSELEAVE_MSG: u32 = 0x02A3;

// Command IDs shared with tray.rs
const START: u32 = 310;
const STOP: u32 = 311;
const RESTART: u32 = 312;
const CHECK: u32 = 313;
const COPY: u32 = 314;
const PAUSE: u32 = 315;
const RO: u32 = 316;

// Refined obsidian + electric indigo + emerald palette
const BG: u32 = 0x0c0d12;
const SIDEBAR: u32 = 0x11131b;
const SURFACE: u32 = 0x161925;
const SURFACE_HI: u32 = 0x1d2132;
const SURFACE_ACT: u32 = 0x242a40;
const BORDER: u32 = 0x262c42;
const BORDER_HI: u32 = 0x414a6e;
const TEXT: u32 = 0xf3f5fa;
const SOFT: u32 = 0x9aa2bf;
const MUTED: u32 = 0x67708e;
const ACCENT: u32 = 0x7c8cff;
const ACCENT_DARK: u32 = 0x4f5fd9;
const MINT: u32 = 0x3ee3b5;
const AMBER: u32 = 0xf5b971;
const CORAL: u32 = 0xf46b7d;

const TABS: [&str; 4] = ["Home", "Permissions", "Activity", "Settings"];
const TAB_SUBS: [&str; 4] = [
    "Connect AI clients fast, monitor RAM, and pick your access level.",
    "Toggle individual MCP tool groups directly. Only this PC can change these.",
    "Inspect recent file changes for undo or follow live bridge activity.",
    "Local diagnostics, workspaces, Roblox Studio helper, and bridge controls.",
];

const HOME_TAB: usize = 0;
const PERMS_TAB: usize = 1;
const ACTIVITY_TAB: usize = 2;
const SETTINGS_TAB: usize = 3;

fn public_url() -> String {
    if let Ok(url) = std::env::var("PCBRIDGE_PUBLIC_URL") {
        let trimmed = url.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    if let Ok(host) = std::env::var("PCBRIDGE_STAGE_HOST") {
        let trimmed = host.trim();
        if !trimmed.is_empty() {
            return format!("https://{trimmed}/mcp");
        }
    }
    "http://127.0.0.1:47853/mcp".to_owned()
}
const SIDEBAR_W: i32 = 216;
const HISTORY_LIMIT: usize = 50;
const HISTORY_POLL: Duration = Duration::from_secs(3);
const MAX_INDEX_BYTES: u64 = 8 * 1024 * 1024;
const MAX_ROW_PATHS: usize = 10;
const MAX_PATH_CHARS: usize = 96;
const ROW_H: i32 = 32;
const REPARSE_POINT: u32 = 0x400;
const VIEW_ONLY_NOTE: &str = "View-only in dashboard: edits execute in the staging process. Click a row to pin it, then Copy Change ID for undo_change.";

const BASE: crate::ui_gfx::TextAlign = ALIGN_LEFT;
const CENTER: crate::ui_gfx::TextAlign = ALIGN_CENTER;
const RIGHT: crate::ui_gfx::TextAlign = ALIGN_RIGHT;
const WRAP: crate::ui_gfx::TextAlign = ALIGN_WRAP;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

const fn rect(x: i32, y: i32, w: i32, h: i32) -> RECT {
    RECT {
        left: x,
        top: y,
        right: x + w,
        bottom: y + h,
    }
}

#[inline]
const fn dp(px: i32, dpi: i32) -> i32 {
    (px * dpi + 48) / 96
}

#[inline]
fn dpf(px: f32, dpi: i32) -> f32 {
    px * dpi as f32 / 96.0
}

fn contains(r: RECT, x: i32, y: i32) -> bool {
    x >= r.left && x < r.right && y >= r.top && y < r.bottom
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Action {
    Tab(usize),
    Profile(AccessProfile),
    ToggleTrustBuilds,
    ToggleAutoApprove,
    ToggleGroup(Group),
    PermFilter(Option<Category>),
    ActivityMode(bool), // false = Changes, true = Live Log
    CopyMcpJson,
    CopyPublicUrl,
    CopyToken,
    CheckStage,
    OpenWorkspace,
    StartBridge,
    StopBridge,
    RestartBridge,
    TogglePause,
    ToggleReadOnly,
    CheckLocal,
    CopyLocalUrl,
    CheckStudio,
    OpenVideoLib,
    OpenVideoFiles,
    RefreshChanges,
    CopyChangeId,
    SelectChange(usize),
}

#[derive(Clone, Copy)]
struct HitZone {
    r: RECT,
    action: Action,
    enabled: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verification {
    NotVerified,
    Checking,
    Verified,
    Failed,
    NoCredential,
}

impl Verification {
    fn local_label(self) -> &'static str {
        match self {
            Self::NotVerified | Self::NoCredential => "Not checked yet",
            Self::Checking => "Checking...",
            Self::Verified => "Healthy — local listener answered",
            Self::Failed => "Unavailable — start local listener",
        }
    }

    fn public_label(self) -> &'static str {
        match self {
            Self::NotVerified => "Ready — click Test to verify live tunnel",
            Self::Checking => "Verifying live endpoint...",
            Self::Verified => "Connected — stage token verified",
            Self::Failed => "Unreachable — check stage server & tunnel",
            Self::NoCredential => "No project edit token found in vault",
        }
    }

    fn tone(self) -> u32 {
        match self {
            Self::Verified => MINT,
            Self::Checking => AMBER,
            Self::Failed | Self::NoCredential => CORAL,
            Self::NotVerified => SOFT,
        }
    }
}

type LocalResult = (u32, Result<&'static str, String>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct ChangeRow {
    id: String,
    time: String,
    op: String,
    paths: Vec<String>,
    more: usize,
    undone: bool,
}

impl ChangeRow {
    fn summary(&self) -> String {
        let first = self.paths.first().map_or("(none)", String::as_str);
        let extra = self.paths.len().saturating_sub(1) + self.more;
        if extra == 0 {
            first.to_owned()
        } else {
            format!("{first}  (+{extra} more)")
        }
    }
    fn path_list(&self) -> String {
        if self.paths.is_empty() {
            return "(none)".to_owned();
        }
        let mut out = self.paths.join(", ");
        if self.more > 0 {
            out.push_str(&format!(", +{} more", self.more));
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum HistoryView {
    NotLoaded,
    Empty,
    Rows(Vec<ChangeRow>),
    Unavailable(&'static str),
}

impl HistoryView {
    fn rows(&self) -> &[ChangeRow] {
        match self {
            Self::Rows(rows) => rows,
            _ => &[],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IndexSig {
    len: u64,
    modified_ns: u128,
}

struct HistoryRead {
    sig: Option<IndexSig>,
    view: Option<HistoryView>,
}

fn valid_change_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 21
        && b[8] == b'-'
        && b[15] == b'-'
        && b[..8].iter().all(u8::is_ascii_digit)
        && b[9..15].iter().all(u8::is_ascii_digit)
        && b[16..]
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

fn clean_text(raw: &str, max: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if out.chars().count() >= max {
            break;
        }
        if ch.is_control()
            || matches!(
                ch,
                '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
        {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out
}

fn display_path(raw: &str) -> String {
    let s = clean_text(raw, 4096).replace('\\', "/");
    if s == "." || s == "(workspace root)" {
        return "(workspace root)".into();
    }
    if s == "(outside workspace)" {
        return s;
    }
    let b = s.as_bytes();
    let absolute = s.starts_with('/')
        || s.contains("://")
        || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':');
    let traversal = s.split('/').any(|part| part == "..");
    if s.is_empty() || absolute || traversal {
        return "(path withheld)".into();
    }
    if s.chars().count() <= MAX_PATH_CHARS {
        return s;
    }
    let tail: String = s
        .chars()
        .rev()
        .take(MAX_PATH_CHARS.saturating_sub(3))
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("...{tail}")
}

fn parse_changes(value: &Value) -> Vec<ChangeRow> {
    let Some(items) = value["changes"].as_array() else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for item in items.iter().take(HISTORY_LIMIT) {
        let Some(id) = item["change_id"].as_str().filter(|id| valid_change_id(id)) else {
            continue;
        };
        let time = item["time"]
            .as_str()
            .filter(|t| {
                t.len() == 19
                    && t.bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b' ' | b':'))
            })
            .unwrap_or("")
            .to_owned();
        let op = item["op"]
            .as_str()
            .filter(|op| {
                !op.is_empty()
                    && op.len() <= 24
                    && op
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            })
            .unwrap_or("change")
            .to_owned();
        let mut paths = Vec::new();
        let mut more = 0usize;
        if let Some(list) = item["paths"].as_array() {
            for raw in list {
                let Some(text) = raw.as_str() else {
                    continue;
                };
                if let Some(n) = text
                    .strip_prefix("... +")
                    .and_then(|s| s.strip_suffix(" more"))
                    .and_then(|s| s.parse::<usize>().ok())
                {
                    more = more.saturating_add(n);
                } else if paths.len() < MAX_ROW_PATHS {
                    paths.push(display_path(text));
                } else {
                    more = more.saturating_add(1);
                }
            }
        }
        rows.push(ChangeRow {
            id: id.to_owned(),
            time,
            op,
            paths,
            more,
            undone: item["undone"].as_bool().unwrap_or(false),
        });
    }
    rows
}

fn index_sig(app_root: &Path) -> Result<Option<IndexSig>, &'static str> {
    let history = app_root.join("history");
    let meta = match std::fs::symlink_metadata(&history) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("Change history folder could not be read."),
    };
    if !meta.is_dir() || meta.file_attributes() & REPARSE_POINT != 0 {
        return Err("Change history folder is not a plain directory.");
    }
    let index = history.join("index.jsonl");
    let meta = match std::fs::symlink_metadata(&index) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("Change history index could not be read."),
    };
    if !meta.is_file() || meta.file_attributes() & REPARSE_POINT != 0 {
        return Err("Change history index is not a plain file.");
    }
    if meta.len() > MAX_INDEX_BYTES {
        return Err("Change history index is larger than expected.");
    }
    let modified_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    Ok(Some(IndexSig {
        len: meta.len(),
        modified_ns,
    }))
}

fn list_via_compat(app_root: &Path) -> HistoryView {
    use crate::compat::{Ctx, Effect, Output, call, check_args, find};
    let Some(tool) = find("list_changes").filter(|t| t.effect == Effect::Read) else {
        return HistoryView::Unavailable("Change history reader is unavailable.");
    };
    let Ok(args) = check_args(tool, Some(&json!({ "limit": HISTORY_LIMIT }))) else {
        return HistoryView::Unavailable("Change history request failed validation.");
    };
    match call(tool, &Ctx::new(app_root), &args) {
        Ok(Output::Json(value)) => {
            let rows = parse_changes(&value);
            if rows.is_empty() {
                HistoryView::Empty
            } else {
                HistoryView::Rows(rows)
            }
        }
        Ok(_) => HistoryView::Unavailable("Change history returned an unexpected shape."),
        Err(_) => HistoryView::Unavailable("Change history could not be read."),
    }
}

fn read_history(app_root: &Path, last: Option<IndexSig>) -> HistoryRead {
    match index_sig(app_root) {
        Ok(None) => HistoryRead {
            sig: None,
            view: Some(HistoryView::Empty),
        },
        Err(message) => HistoryRead {
            sig: None,
            view: Some(HistoryView::Unavailable(message)),
        },
        Ok(Some(sig)) if last == Some(sig) => HistoryRead {
            sig: Some(sig),
            view: None,
        },
        Ok(Some(sig)) => HistoryRead {
            sig: Some(sig),
            view: Some(list_via_compat(app_root)),
        },
    }
}

unsafe fn enable_modern_chrome(w: HWND) {
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWA_CAPTION_COLOR: u32 = 35;
    const DWMWCP_ROUND: u32 = 2;
    let dark: i32 = 1;
    let _ = DwmSetWindowAttribute(
        w,
        DWMWA_USE_IMMERSIVE_DARK_MODE,
        (&raw const dark).cast(),
        size_of::<i32>() as u32,
    );
    let corner: u32 = DWMWCP_ROUND;
    let _ = DwmSetWindowAttribute(
        w,
        DWMWA_WINDOW_CORNER_PREFERENCE,
        (&raw const corner).cast(),
        size_of::<u32>() as u32,
    );
    let border: u32 = bgr(BORDER);
    let _ = DwmSetWindowAttribute(
        w,
        DWMWA_BORDER_COLOR,
        (&raw const border).cast(),
        size_of::<u32>() as u32,
    );
    let caption: u32 = bgr(SIDEBAR);
    let _ = DwmSetWindowAttribute(
        w,
        DWMWA_CAPTION_COLOR,
        (&raw const caption).cast(),
        size_of::<u32>() as u32,
    );
}

unsafe fn current_ram_mb() -> f64 {
    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    if K32GetProcessMemoryInfo(
        GetCurrentProcess(),
        &mut counters,
        size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
    ) != 0
    {
        counters.WorkingSetSize as f64 / (1024.0 * 1024.0)
    } else {
        0.0
    }
}

unsafe fn trim_working_set() {
    let _ = SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0);
}

fn mcp_config_snippet(url: &str) -> String {
    serde_json::to_string_pretty(&json!({
        "mcpServers": {
            "gate": {
                "url": url,
                "headers": {
                    "Authorization": "Bearer <paste-token-from-Copy-Token>"
                }
            }
        }
    }))
    .unwrap_or_default()
}

fn profile_badge(app_root: &Path) -> (String, u32) {
    let active = crate::compat::active_groups_mask();
    let mask = caps::enabled_mask(app_root) & active;
    match caps::detect_profile(mask, active) {
        Some(AccessProfile::Safe) => ("Safe".into(), MINT),
        Some(AccessProfile::Developer) => ("Developer".into(), ACCENT),
        Some(AccessProfile::Power) => ("Power".into(), AMBER),
        Some(AccessProfile::FullAccess) => ("Full Access".into(), CORAL),
        None => (
            format!("Custom ({}/{})", mask.count_ones(), active.count_ones()),
            AMBER,
        ),
    }
}

fn profile_subtitle(p: AccessProfile) -> &'static str {
    match p {
        AccessProfile::Safe => "Locked down · Scoped only",
        AccessProfile::Developer => "Coding, Git & Web reads",
        AccessProfile::Power => "Local apps & creator packs",
        AccessProfile::FullAccess => "All tools · Shell & .env",
    }
}

fn profile_tone(p: AccessProfile) -> u32 {
    match p {
        AccessProfile::Safe => MINT,
        AccessProfile::Developer => ACCENT,
        AccessProfile::Power => AMBER,
        AccessProfile::FullAccess => CORAL,
    }
}

fn risk_color(tag: &str) -> u32 {
    match tag {
        "READ" => MINT,
        "NET/LOCAL" => ACCENT,
        "WRITE" => AMBER,
        "ELEVATED" => 0xf29f6d,
        _ => CORAL,
    }
}

fn filtered_groups(filter: Option<Category>) -> Vec<Group> {
    crate::compat::active_groups()
        .filter(|g| filter.is_none_or(|cat| g.category() == cat))
        .collect()
}

fn studio_message(
    result: Result<crate::studio_inspect::ListResult, crate::studio_inspect::Error>,
) -> String {
    use crate::studio_inspect::{Error, ListResult};
    match result {
        Ok(ListResult::Count(n)) => format!("MCP sessions reported: {n}"),
        Ok(ListResult::CountUnavailable) => "Session count unavailable".into(),
        Err(Error::HelperNotPinned | Error::HelperUnavailable) => {
            "Verified helper unavailable".into()
        }
        Err(Error::TimedOut) => "Studio check timed out".into(),
        Err(Error::CleanupFailed) => "Helper cleanup failed. Restart Bridge 4.".into(),
        Err(_) => "Studio status unavailable".into(),
    }
}

fn first_visible(scroll: usize, len: usize, visible: usize) -> usize {
    scroll.min(len.saturating_sub(visible))
}

struct Ui {
    ctl: Controller,
    cached: RefCell<Snapshot>,
    tab: Cell<usize>,
    perm_filter: Cell<Option<Category>>,
    perm_scroll: Cell<i32>,
    activity_log_mode: Cell<bool>,
    pending: Cell<bool>,
    tx: mpsc::Sender<LocalResult>,
    rx: mpsc::Receiver<LocalResult>,
    local_verification: Cell<Verification>,
    stage_verification: Cell<Verification>,
    stage_tx: mpsc::Sender<Verification>,
    stage_rx: mpsc::Receiver<Verification>,
    studio_present: Cell<bool>,
    studio_pending: Cell<bool>,
    studio_result: RefCell<String>,
    studio_tx: mpsc::Sender<String>,
    studio_rx: mpsc::Receiver<String>,
    app_root: PathBuf,
    log: RefCell<VecDeque<String>>,
    project_journal: RefCell<Vec<String>>,
    journal_tx: mpsc::Sender<Vec<String>>,
    journal_rx: mpsc::Receiver<Vec<String>>,
    journal_pending: Cell<bool>,
    last_journal_poll: Cell<Option<Instant>>,
    history: RefCell<HistoryView>,
    history_sig: Cell<Option<IndexSig>>,
    history_tx: mpsc::Sender<HistoryRead>,
    history_rx: mpsc::Receiver<HistoryRead>,
    history_pending: Cell<bool>,
    history_force: Cell<bool>,
    last_history_poll: Cell<Option<Instant>>,
    history_scroll: Cell<usize>,
    selected_change: RefCell<Option<String>>,
    policy: Cell<Option<(bool, bool)>>,
    signature: RefCell<String>,
    last_activity: RefCell<String>,
    feedback: RefCell<String>,
    feedback_ok: Cell<bool>,
    dpi: Cell<i32>,
    fonts: RefCell<FontSet>,
    tray: tray::Tray,
    tray_menu_open: Cell<bool>,
    hidden_to_tray: Cell<bool>,
    taskbar: u32,
    ram_mb: Cell<f64>,
    hover: Cell<Option<Action>>,
    tracking_mouse: Cell<bool>,
    zones: RefCell<Vec<HitZone>>,
    _gdiplus: GdiPlusGuard,
}

fn record(q: &RefCell<VecDeque<String>>, s: String) {
    let mut q = q.borrow_mut();
    q.push_front(s);
    q.truncate(48);
}

impl Ui {
    fn event(&self, s: &str) {
        let e = format!(
            "{} | [dashboard] {s}",
            crate::bridge_activity::utc_timestamp()
        );
        record(&self.log, e);
    }

    fn feedback(&self, s: &str) {
        self.feedback_ok.set(!s.starts_with("Failed:"));
        *self.feedback.borrow_mut() = s.into();
        self.event(s);
    }

    fn selected_present(&self) -> Option<String> {
        let selected = self.selected_change.borrow();
        let id = selected.as_deref().filter(|id| valid_change_id(id))?;
        self.history
            .borrow()
            .rows()
            .iter()
            .any(|row| row.id == id)
            .then(|| id.to_owned())
    }
}

#[derive(Clone, Copy)]
enum BtnKind {
    Secondary,
    Primary,
    Danger,
}

unsafe fn draw_pill_button(
    g: &Canvas,
    zones: &mut Vec<HitZone>,
    r: RECT,
    label: &str,
    action: Action,
    u: &Ui,
    kind_enabled: (BtnKind, bool),
) {
    let (kind, enabled) = kind_enabled;
    zones.push(HitZone { r, action, enabled });
    let hovered = enabled && u.hover.get() == Some(action);
    let (bg, border, fg) = if !enabled {
        (SURFACE, Some((BORDER, 140, 1.0)), MUTED)
    } else {
        match kind {
            BtnKind::Primary => (
                if hovered { ACCENT } else { ACCENT_DARK },
                Some((ACCENT, 255, 1.0)),
                TEXT,
            ),
            BtnKind::Danger => (
                if hovered { 0x381c26 } else { 0x26151d },
                Some((CORAL, if hovered { 255 } else { 150 }, 1.0)),
                CORAL,
            ),
            BtnKind::Secondary => (
                if hovered { SURFACE_ACT } else { SURFACE_HI },
                Some((if hovered { BORDER_HI } else { BORDER }, 255, 1.0)),
                TEXT,
            ),
        }
    };
    let dpi = u.dpi.get();
    let fonts = u.fonts.borrow();
    g.rounded_box(r, dpf(9.0, dpi), Some(bg), border);
    g.text(r, label, fonts.small, fg, CENTER);
}

unsafe fn paint(w: HWND, dc: HDC, u: &Ui) {
    let mut c: RECT = std::mem::zeroed();
    GetClientRect(w, &mut c);
    if c.right <= 0 || c.bottom <= 0 {
        return;
    }

    let dpi = u.dpi.get();
    let d = |v: i32| dp(v, dpi);
    let df = |v: f32| dpf(v, dpi);
    let scale = dpi as f32 / 96.0;
    let g = Canvas::new(dc);
    let f = u.fonts.borrow();
    let s = u.cached.borrow().clone();
    let tab = u.tab.get();
    let mut zones = Vec::with_capacity(48);
    let sb = d(SIDEBAR_W);

    // Base canvas + sidebar
    g.fill_rect(c, BG);
    g.fill_rect(rect(0, 0, sb, c.bottom), SIDEBAR);
    g.line_v(sb, 0, c.bottom, BORDER, 255);

    // Brand mark (indigo-violet squircle + geometric bridge icon)
    let mark = rect(d(20), d(22), d(38), d(38));
    g.gradient_box(mark, df(11.0), (0x6e74ff, 255), (0x4248d6, 255), None);
    g.brand_bridge_glyph(
        (mark.left + mark.right) as f32 * 0.5,
        (mark.top + mark.bottom) as f32 * 0.5,
        scale,
        TEXT,
    );
    g.text(rect(d(68), d(21), d(134), d(22)), "Gate MCP", f.heading, TEXT, BASE);
    g.text(rect(d(68), d(43), d(134), d(18)), "NATIVE MCP", f.micro, MINT, BASE);

    // Navigation items (4 clean tabs)
    g.text(rect(d(22), d(84), d(168), d(18)), "NAVIGATION", f.micro, MUTED, BASE);
    for (i, title) in TABS.iter().enumerate() {
        let nr = rect(d(14), d(108) + i as i32 * d(46), sb - d(28), d(40));
        let active = tab == i;
        let hovered = u.hover.get() == Some(Action::Tab(i));
        zones.push(HitZone {
            r: nr,
            action: Action::Tab(i),
            enabled: true,
        });
        if active {
            g.rounded_box(nr, df(10.0), Some(SURFACE_ACT), Some((BORDER_HI, 180, 1.0)));
            g.rounded_box(rect(nr.left + d(2), nr.top + d(9), d(3).max(3), d(22)), df(2.0), Some(MINT), None);
        } else if hovered {
            g.rounded_box(nr, df(10.0), Some(SURFACE_HI), None);
        }
        g.nav_icon(
            i,
            nr.left as f32 + df(24.0),
            nr.top as f32 + df(20.0),
            scale,
            if active { MINT } else if hovered { TEXT } else { SOFT },
        );
        g.text(
            rect(nr.left + d(44), nr.top, nr.right - nr.left - d(52), d(40)),
            title,
            if active { f.medium } else { f.normal },
            if active || hovered { TEXT } else { SOFT },
            BASE,
        );
    }

    // Sidebar bottom status & RAM card
    let (prof_name, prof_ink) = profile_badge(&u.app_root);
    let (status_label, status_ink) = if !s.running {
        ("Stopped", MUTED)
    } else if s.paused {
        ("Paused", AMBER)
    } else {
        ("Running", MINT)
    };
    let foot = rect(d(14), c.bottom - d(122), sb - d(28), d(106));
    g.rounded_box(foot, df(12.0), Some(SURFACE), Some((BORDER, 255, 1.0)));
    g.circle(foot.left as f32 + df(18.0), foot.top as f32 + df(22.0), df(4.5), status_ink, 255);
    g.text(
        rect(foot.left + d(30), foot.top + d(11), foot.right - foot.left - d(40), d(22)),
        &format!("Local · {status_label}"),
        f.small,
        status_ink,
        BASE,
    );
    g.line_h(foot.left + d(12), foot.top + d(40), foot.right - foot.left - d(24), BORDER, 180);
    g.rounded_box_alpha(
        rect(foot.left + d(12), foot.top + d(49), foot.right - foot.left - d(24), d(24)),
        df(7.0),
        prof_ink,
        28,
        Some((prof_ink, 120)),
    );
    g.text(
        rect(foot.left + d(18), foot.top + d(49), foot.right - foot.left - d(36), d(24)),
        &format!("Mode: {prof_name}"),
        f.micro,
        prof_ink,
        BASE,
    );
    g.text(
        rect(foot.left + d(14), foot.top + d(79), foot.right - foot.left - d(28), d(20)),
        &format!("UI RAM: {:.1} MB · MIT", u.ram_mb.get()),
        f.micro,
        SOFT,
        BASE,
    );

    // Main content header
    let x = sb + d(28);
    let wid = (c.right - x - d(28)).max(d(360));
    g.text(rect(x, d(22), wid, d(34)), TABS[tab], f.title, TEXT, BASE);
    g.text(rect(x, d(58), wid, d(22)), TAB_SUBS[tab], f.normal, SOFT, BASE);

    let content_top = d(94);
    let content_bottom = c.bottom - d(44);
    drop(f);

    match tab {
        HOME_TAB => paint_home(&g, u, &s, &mut zones, x, content_top, wid),
        PERMS_TAB => paint_permissions(&g, u, &mut zones, x, content_top, wid, content_bottom),
        ACTIVITY_TAB => paint_activity(&g, u, &mut zones, x, content_top, wid, content_bottom),
        _ => paint_settings(&g, u, &s, &mut zones, x, content_top, wid),
    }

    // Bottom subtle status bar
    let f = u.fonts.borrow();
    let bar_y = c.bottom - d(34);
    g.line_h(x, bar_y - d(4), wid, BORDER, 160);
    let fb_color = if u.pending.get() {
        AMBER
    } else if !u.feedback_ok.get() {
        CORAL
    } else {
        SOFT
    };
    g.text(rect(x, bar_y, wid - d(160), d(24)), &u.feedback.borrow(), f.small, fb_color, BASE);
    g.text(
        rect(x + wid - d(160), bar_y, d(160), d(24)),
        "Keys 1–4 · Close → Tray",
        f.micro,
        MUTED,
        RIGHT,
    );

    *u.zones.borrow_mut() = zones;
}

unsafe fn paint_home(
    g: &Canvas,
    u: &Ui,
    s: &Snapshot,
    zones: &mut Vec<HitZone>,
    x: i32,
    y: i32,
    wid: i32,
) {
    let dpi = u.dpi.get();
    let d = |v: i32| dp(v, dpi);
    let df = |v: f32| dpf(v, dpi);
    let f = u.fonts.borrow();
    let active_mask = crate::compat::active_groups_mask();
    let enabled_mask = caps::enabled_mask(&u.app_root) & active_mask;
    let enabled_n = enabled_mask.count_ones();
    let total_n = active_mask.count_ones();
    let (prof_name, prof_ink) = profile_badge(&u.app_root);

    // 1. Hero Status Card
    let hero = rect(x, y, wid, d(112));
    g.gradient_box(hero, df(14.0), (0x1a1e33, 255), (SURFACE, 255), Some((BORDER, 255)));
    let (st_text, st_ink) = if !s.running {
        ("Bridge Stopped", MUTED)
    } else if s.paused {
        ("Access Paused", AMBER)
    } else {
        ("Bridge Active & Ready", MINT)
    };
    g.circle(x as f32 + df(28.0), y as f32 + df(28.0), df(6.0), st_ink, 255);
    g.circle(x as f32 + df(28.0), y as f32 + df(28.0), df(11.0), st_ink, 40);
    g.text(rect(x + d(48), y + d(14), wid - d(330), d(28)), st_text, f.heading, TEXT, BASE);

    // Inline metric pills
    let pill_y = y + d(50);
    let pills = [
        (format!("UI RAM {:.1} MB", u.ram_mb.get()), SOFT),
        (format!("{enabled_n}/{total_n} Groups On"), ACCENT),
        (format!("Mode: {prof_name}"), prof_ink),
    ];
    let mut px = x + d(20);
    for (text, tone) in pills {
        let pw = d((text.len() as i32 * 7 + 26).clamp(96, 178));
        g.rounded_box_alpha(rect(px, pill_y, pw, d(25)), df(8.0), tone, 24, Some((tone, 90)));
        g.text(rect(px, pill_y, pw, d(25)), &text, f.micro, tone, CENTER);
        px += pw + d(8);
    }
    g.text(
        rect(x + d(20), y + d(83), wid - d(40), d(20)),
        &format!("Local loopback: {}   ·   Read-only: {}", s.endpoint, if s.readonly { "On" } else { "Off" }),
        f.micro,
        MUTED,
        BASE,
    );

    // Inline lifecycle buttons on top-right of hero card
    drop(f);
    let bx = x + wid - d(294);
    let by = y + d(14);
    if s.running {
        draw_pill_button(g, zones, rect(bx, by, d(88), d(34)), if s.paused { "Resume" } else { "Pause" }, Action::TogglePause, u, (BtnKind::Secondary, !u.pending.get()));
        draw_pill_button(g, zones, rect(bx + d(96), by, d(88), d(34)), "Restart", Action::RestartBridge, u, (BtnKind::Secondary, !u.pending.get()));
        draw_pill_button(g, zones, rect(bx + d(192), by, d(84), d(34)), "Stop", Action::StopBridge, u, (BtnKind::Danger, !u.pending.get()));
    } else {
        draw_pill_button(g, zones, rect(bx + d(168), by, d(108), d(34)), "Start Bridge", Action::StartBridge, u, (BtnKind::Primary, !u.pending.get()));
    }

    // 2. Security Level & Persistent Owner Choices Card
    let f = u.fonts.borrow();
    let sec_y = y + d(124);
    let sec_h = d(194);
    g.rounded_box(rect(x, sec_y, wid, sec_h), df(14.0), Some(SURFACE), Some((BORDER, 255, 1.0)));
    g.text(rect(x + d(20), sec_y + d(14), wid - d(200), d(22)), "Security Level", f.heading, TEXT, BASE);
    g.text(rect(x + d(20), sec_y + d(38), wid - d(40), d(18)), "Every choice is saved automatically across restarts until you switch it again.", f.micro, SOFT, BASE);

    let current_prof = caps::detect_profile(enabled_mask, active_mask);
    let gap = d(10);
    let card_w = (wid - d(40) - 3 * gap) / 4;
    let profiles = [
        AccessProfile::Safe,
        AccessProfile::Developer,
        AccessProfile::Power,
        AccessProfile::FullAccess,
    ];
    for (i, prof) in profiles.into_iter().enumerate() {
        let cr = rect(x + d(20) + i as i32 * (card_w + gap), sec_y + d(62), card_w, d(62));
        let selected = current_prof == Some(prof);
        let hovered = u.hover.get() == Some(Action::Profile(prof));
        let tone = profile_tone(prof);
        zones.push(HitZone {
            r: cr,
            action: Action::Profile(prof),
            enabled: true,
        });
        if selected {
            g.rounded_box_alpha(cr, df(11.0), tone, 28, Some((tone, 220)));
        } else {
            g.rounded_box(
                cr,
                df(11.0),
                Some(if hovered { SURFACE_ACT } else { BG }),
                Some((if hovered { BORDER_HI } else { BORDER }, 255, 1.0)),
            );
        }
        g.circle(cr.left as f32 + df(16.0), cr.top as f32 + df(21.0), df(4.0), if selected { tone } else { MUTED }, 255);
        g.text(
            rect(cr.left + d(28), cr.top + d(10), card_w - d(36), d(22)),
            prof.label(),
            f.small,
            if selected { tone } else { TEXT },
            BASE,
        );
        g.text(
            rect(cr.left + d(12), cr.top + d(35), card_w - d(24), d(20)),
            profile_subtitle(prof),
            f.micro,
            SOFT,
            BASE,
        );
    }

    // Persistent owner approval switches (saved until toggled off again)
    let pol = caps::policy(&u.app_root);
    g.line_h(x + d(20), sec_y + d(134), wid - d(40), BORDER, 160);
    let half_w = (wid - d(40) - gap) / 2;
    let t_y = sec_y + d(144);
    let t_h = d(38);

    let tb_r = rect(x + d(20), t_y, half_w, t_h);
    let tb_hov = u.hover.get() == Some(Action::ToggleTrustBuilds);
    zones.push(HitZone { r: tb_r, action: Action::ToggleTrustBuilds, enabled: true });
    g.rounded_box(
        tb_r,
        df(10.0),
        Some(if tb_hov { SURFACE_ACT } else { BG }),
        Some((if pol.trust_local_builds { MINT } else if tb_hov { BORDER_HI } else { BORDER }, if pol.trust_local_builds { 160 } else { 255 }, 1.0)),
    );
    g.text(
        rect(tb_r.left + d(12), tb_r.top, half_w - d(68), t_h),
        "Trust Updated Studio & Local Builds",
        f.small,
        if pol.trust_local_builds { TEXT } else { SOFT },
        BASE,
    );
    g.toggle_switch(
        rect(tb_r.right - d(50), tb_r.top + d(8), d(40), d(22)),
        pol.trust_local_builds,
        tb_hov,
        (MINT, SURFACE_HI, TEXT),
    );

    let aa_r = rect(x + d(20) + half_w + gap, t_y, half_w, t_h);
    let aa_hov = u.hover.get() == Some(Action::ToggleAutoApprove);
    zones.push(HitZone { r: aa_r, action: Action::ToggleAutoApprove, enabled: true });
    g.rounded_box(
        aa_r,
        df(10.0),
        Some(if aa_hov { SURFACE_ACT } else { BG }),
        Some((if pol.auto_approve { AMBER } else if aa_hov { BORDER_HI } else { BORDER }, if pol.auto_approve { 160 } else { 255 }, 1.0)),
    );
    g.text(
        rect(aa_r.left + d(12), aa_r.top, half_w - d(68), t_h),
        "Auto-Approve Actions (No Popups)",
        f.small,
        if pol.auto_approve { TEXT } else { SOFT },
        BASE,
    );
    g.toggle_switch(
        rect(aa_r.right - d(50), aa_r.top + d(8), d(40), d(22)),
        pol.auto_approve,
        aa_hov,
        (AMBER, SURFACE_HI, TEXT),
    );

    // 3. Quick Connect Card
    let con_y = sec_y + sec_h + d(12);
    let con_h = d(146);
    g.rounded_box(rect(x, con_y, wid, con_h), df(14.0), Some(SURFACE), Some((BORDER, 255, 1.0)));
    g.text(rect(x + d(20), con_y + d(16), d(220), d(22)), "Quick Connect (MCP)", f.heading, TEXT, BASE);

    let st_v = u.stage_verification.get();
    let v_tone = st_v.tone();
    let badge_w = d(276);
    g.rounded_box_alpha(
        rect(x + wid - badge_w - d(20), con_y + d(16), badge_w, d(26)),
        df(8.0),
        v_tone,
        24,
        Some((v_tone, 90)),
    );
    g.text(
        rect(x + wid - badge_w - d(14), con_y + d(16), badge_w - d(12), d(26)),
        st_v.public_label(),
        f.micro,
        v_tone,
        CENTER,
    );

    // Endpoint monospace box
    let pub_url = public_url();
    let ep_r = rect(x + d(20), con_y + d(52), wid - d(40), d(34));
    g.rounded_box(ep_r, df(9.0), Some(BG), Some((BORDER, 255, 1.0)));
    g.text(rect(ep_r.left + d(12), ep_r.top, ep_r.right - ep_r.left - d(24), d(34)), &pub_url, f.mono, TEXT, BASE);
    drop(f);

    // Action button row
    let btn_y = con_y + d(100);
    let bgap = d(8);
    let bw = ((wid - d(40) - 4 * bgap) / 5).max(d(100));
    draw_pill_button(g, zones, rect(x + d(20), btn_y, bw + d(12), d(36)), "Copy MCP JSON", Action::CopyMcpJson, u, (BtnKind::Primary, true));
    draw_pill_button(g, zones, rect(x + d(20) + (bw + d(12)) + bgap, btn_y, bw - d(8), d(36)), "Copy URL", Action::CopyPublicUrl, u, (BtnKind::Secondary, true));
    draw_pill_button(g, zones, rect(x + d(20) + bw * 2 + d(4) + bgap * 2, btn_y, bw - d(4), d(36)), "Copy Token", Action::CopyToken, u, (BtnKind::Secondary, true));
    draw_pill_button(g, zones, rect(x + d(20) + bw * 3 + bgap * 3, btn_y, bw, d(36)), if st_v == Verification::Checking { "Checking..." } else { "Test Stage" }, Action::CheckStage, u, (BtnKind::Secondary, st_v != Verification::Checking));
    draw_pill_button(g, zones, rect(x + d(20) + bw * 4 + bgap * 4, btn_y, wid - d(40) - (bw * 4 + bgap * 4), d(36)), "Workspace", Action::OpenWorkspace, u, (BtnKind::Secondary, true));
}

unsafe fn paint_permissions(
    g: &Canvas,
    u: &Ui,
    zones: &mut Vec<HitZone>,
    x: i32,
    y: i32,
    wid: i32,
    bottom: i32,
) {
    let dpi = u.dpi.get();
    let d = |v: i32| dp(v, dpi);
    let df = |v: f32| dpf(v, dpi);
    let f = u.fonts.borrow();
    let filter = u.perm_filter.get();

    let mut filters: Vec<(Option<Category>, &str)> = Vec::with_capacity(Category::ALL.len() + 1);
    filters.push((None, "All"));
    for cat in Category::ALL {
        let short = match cat {
            Category::Coding => "Coding",
            Category::Web => "Web",
            Category::System => "System",
            Category::Creator => "Creator",
            Category::Accounts => "Accounts",
        };
        filters.push((Some(cat), short));
    }
    let mut fx = x;
    for (cat, label) in filters {
        let pw = d((label.len() as i32 * 8 + 26).max(62));
        let fr = rect(fx, y, pw, d(30));
        let active = filter == cat;
        let hovered = u.hover.get() == Some(Action::PermFilter(cat));
        zones.push(HitZone {
            r: fr,
            action: Action::PermFilter(cat),
            enabled: true,
        });
        if active {
            g.rounded_box_alpha(fr, df(9.0), ACCENT, 40, Some((ACCENT, 220)));
        } else {
            g.rounded_box(
                fr,
                df(9.0),
                Some(if hovered { SURFACE_HI } else { SURFACE }),
                Some((if hovered { BORDER_HI } else { BORDER }, 255, 1.0)),
            );
        }
        g.text(fr, label, f.small, if active { TEXT } else { SOFT }, CENTER);
        fx += pw + d(8);
    }
    drop(f);

    draw_pill_button(
        g,
        zones,
        rect(x + wid - d(116), y, d(116), d(30)),
        "Lock Down",
        Action::Profile(AccessProfile::Safe),
        u,
        (BtnKind::Danger, true),
    );

    let f = u.fonts.borrow();
    let grid_top = y + d(42);
    let grid_h = (bottom - grid_top - d(8)).max(d(120));
    let groups = filtered_groups(filter);
    let cols = 2;
    let gap = d(10);
    let card_h = d(66);
    let card_w = (wid - gap - d(10)) / cols;
    let total_rows = groups.len().div_ceil(cols as usize) as i32;
    let content_h = total_rows * (card_h + gap);
    let max_scroll = (content_h - grid_h).max(0);
    let scroll = u.perm_scroll.get().clamp(0, max_scroll);
    u.perm_scroll.set(scroll);

    let enabled_mask = caps::enabled_mask(&u.app_root);

    for (idx, group) in groups.iter().copied().enumerate() {
        let col = (idx as i32) % cols;
        let row = (idx as i32) / cols;
        let cy = grid_top + row * (card_h + gap) - scroll;
        if cy < grid_top - d(4) || cy + card_h > grid_top + grid_h + d(4) {
            continue;
        }
        let cr = rect(x + col * (card_w + gap), cy, card_w, card_h);
        let on = enabled_mask & group.bit() != 0;
        let hovered = u.hover.get() == Some(Action::ToggleGroup(group));
        zones.push(HitZone {
            r: cr,
            action: Action::ToggleGroup(group),
            enabled: true,
        });
        let border = if on {
            Some((MINT, 150, 1.0))
        } else if hovered {
            Some((BORDER_HI, 255, 1.0))
        } else {
            Some((BORDER, 255, 1.0))
        };
        g.rounded_box(
            cr,
            df(12.0),
            Some(if hovered { SURFACE_HI } else { SURFACE }),
            border,
        );

        let rtag = group.risk_tag();
        let rcol = risk_color(rtag);
        let tag_w = d((rtag.len() as i32 * 7 + 16).max(46));
        g.rounded_box_alpha(rect(cr.left + d(14), cr.top + d(11), tag_w, d(18)), df(5.0), rcol, 26, Some((rcol, 100)));
        g.text(rect(cr.left + d(14), cr.top + d(11), tag_w, d(18)), rtag, f.micro, rcol, CENTER);
        g.text(
            rect(cr.left + d(14) + tag_w + d(8), cr.top + d(11), card_w - tag_w - d(86), d(18)),
            group.category().label(),
            f.micro,
            MUTED,
            BASE,
        );
        g.text(
            rect(cr.left + d(14), cr.top + d(34), card_w - d(76), d(22)),
            group.label(),
            f.small,
            if on { TEXT } else { SOFT },
            BASE,
        );
        g.toggle_switch(
            rect(cr.right - d(54), cr.top + d(22), d(40), d(22)),
            on,
            hovered,
            (if rtag == "FULL" { CORAL } else { MINT }, BG, TEXT),
        );
    }

    if max_scroll > 0 {
        let track_x = x + wid - d(5);
        g.rounded_box(rect(track_x, grid_top, d(4).max(3), grid_h), df(2.0), Some(SURFACE_HI), None);
        let thumb_h = ((grid_h as f32 / content_h as f32) * grid_h as f32).clamp(df(28.0), grid_h as f32) as i32;
        let thumb_y = grid_top + ((scroll as f32 / max_scroll as f32) * (grid_h - thumb_h) as f32) as i32;
        g.rounded_box(rect(track_x, thumb_y, d(4).max(3), thumb_h), df(2.0), Some(ACCENT), None);
    }
}

unsafe fn paint_activity(
    g: &Canvas,
    u: &Ui,
    zones: &mut Vec<HitZone>,
    x: i32,
    y: i32,
    wid: i32,
    bottom: i32,
) {
    let dpi = u.dpi.get();
    let d = |v: i32| dp(v, dpi);
    let df = |v: f32| dpf(v, dpi);
    let f = u.fonts.borrow();
    let log_mode = u.activity_log_mode.get();

    let sw = rect(x, y, d(316), d(34));
    g.rounded_box(sw, df(10.0), Some(SURFACE), Some((BORDER, 255, 1.0)));
    let half = (sw.right - sw.left - d(6)) / 2;
    let left_r = rect(sw.left + d(3), sw.top + d(3), half, d(28));
    let right_r = rect(sw.left + d(3) + half, sw.top + d(3), half, d(28));
    zones.push(HitZone { r: left_r, action: Action::ActivityMode(false), enabled: true });
    zones.push(HitZone { r: right_r, action: Action::ActivityMode(true), enabled: true });
    if !log_mode {
        g.rounded_box(left_r, df(8.0), Some(SURFACE_ACT), Some((BORDER_HI, 180, 1.0)));
    } else {
        g.rounded_box(right_r, df(8.0), Some(SURFACE_ACT), Some((BORDER_HI, 180, 1.0)));
    }
    g.text(left_r, "File Changes & Undo", f.small, if !log_mode { TEXT } else { SOFT }, CENTER);
    g.text(right_r, "Live Activity Log", f.small, if log_mode { TEXT } else { SOFT }, CENTER);
    drop(f);

    if !log_mode {
        draw_pill_button(g, zones, rect(x + wid - d(224), y, d(92), d(34)), "Refresh", Action::RefreshChanges, u, (BtnKind::Secondary, true));
        draw_pill_button(g, zones, rect(x + wid - d(124), y, d(124), d(34)), "Copy Change ID", Action::CopyChangeId, u, (BtnKind::Primary, u.selected_present().is_some()));
    }

    let f = u.fonts.borrow();
    let body_top = y + d(46);
    let body_h = (bottom - body_top - d(8)).max(d(160));

    if log_mode {
        g.rounded_box(rect(x, body_top, wid, body_h), df(14.0), Some(0x0a0b10), Some((BORDER, 255, 1.0)));
        g.text(rect(x + d(16), body_top + d(12), wid - d(32), d(20)), "LIVE UTC STREAM  ·  DASHBOARD + STAGING", f.mono, MINT, BASE);
        g.line_h(x + d(14), body_top + d(38), wid - d(28), BORDER, 180);
        let local = u.log.borrow();
        let project = u.project_journal.borrow();
        let mut entries: Vec<&str> = local
            .iter()
            .rev()
            .chain(project.iter())
            .map(String::as_str)
            .collect();
        entries.sort_by_key(|entry| (*entry).get(..23));
        let line_h = d(21).max(16);
        let keep = ((body_h - d(52)) / line_h).max(0) as usize;
        for (i, entry) in entries.iter().skip(entries.len().saturating_sub(keep)).enumerate() {
            g.text(rect(x + d(16), body_top + d(46) + i as i32 * line_h, wid - d(32), line_h), entry, f.mono, 0xc4e2d2, BASE);
        }
        return;
    }

    let detail_h = d(98);
    let list_h = (body_h - detail_h - d(12)).max(d(110));
    g.rounded_box(rect(x, body_top, wid, list_h), df(14.0), Some(SURFACE), Some((BORDER, 255, 1.0)));
    g.text(rect(x + d(16), body_top + d(12), d(240), d(20)), "RECENT WORKSPACE CHANGES", f.micro, ACCENT, BASE);

    let row_h = d(ROW_H);
    let view = u.history.borrow();
    match &*view {
        HistoryView::Rows(rows) => {
            let visible = ((list_h - d(42)) / row_h).max(1) as usize;
            let start = first_visible(u.history_scroll.get(), rows.len(), visible);
            let end = (start + visible).min(rows.len());
            g.text(
                rect(x + wid - d(210), body_top + d(12), d(194), d(20)),
                &format!("{}-{} of {} · scroll", start + 1, end, rows.len()),
                f.micro,
                MUTED,
                RIGHT,
            );
            let selected = u.selected_change.borrow();
            let path_w = (wid - d(350)).max(d(80));
            for (i, row) in rows[start..end].iter().enumerate() {
                let ry = body_top + d(38) + i as i32 * row_h;
                let rr = rect(x + d(10), ry, wid - d(20), row_h - d(2));
                let picked = selected.as_deref() == Some(row.id.as_str());
                let hovered = u.hover.get() == Some(Action::SelectChange(start + i));
                zones.push(HitZone { r: rr, action: Action::SelectChange(start + i), enabled: true });
                if picked {
                    g.rounded_box(rr, df(8.0), Some(SURFACE_ACT), Some((MINT, 150, 1.0)));
                } else if hovered {
                    g.rounded_box(rr, df(8.0), Some(SURFACE_HI), None);
                }
                g.text(rect(rr.left + d(10), ry, d(146), row_h - d(2)), &row.time, f.mono, SOFT, BASE);
                g.rounded_box_alpha(rect(rr.left + d(160), ry + d(5), d(68), d(20)), df(5.0), ACCENT, 26, None);
                g.text(rect(rr.left + d(160), ry + d(5), d(68), d(20)), &row.op, f.micro, ACCENT, CENTER);
                g.text(rect(rr.left + d(238), ry, path_w, row_h - d(2)), &row.summary(), f.normal, TEXT, BASE);
                if row.undone {
                    g.text(rect(rr.right - d(72), ry, d(62), row_h - d(2)), "Undone", f.micro, AMBER, RIGHT);
                }
            }
        }
        other => {
            let msg = match other {
                HistoryView::NotLoaded => "Loading recent changes...",
                HistoryView::Unavailable(m) => *m,
                _ => "No file changes recorded yet. Edits by compatibility file tools will appear here.",
            };
            g.text(rect(x + d(16), body_top + d(46), wid - d(32), list_h - d(56)), msg, f.normal, SOFT, WRAP);
        }
    }

    let detail_top = body_top + list_h + d(12);
    g.rounded_box(rect(x, detail_top, wid, detail_h), df(14.0), Some(SURFACE), Some((BORDER, 255, 1.0)));
    g.text(rect(x + d(16), detail_top + d(12), d(180), d(18)), "PINNED CHANGE", f.micro, ACCENT, BASE);
    let (head, sub) = match u.selected_present() {
        Some(id) => match view.rows().iter().find(|r| r.id == id) {
            Some(row) => (
                format!("{}  ·  {}  ·  {}", row.op, row.time, row.id),
                format!("Paths: {} ({})", row.path_list(), if row.undone { "already undone" } else { "active" }),
            ),
            None => ("Click any row above to pin its change ID".into(), VIEW_ONLY_NOTE.into()),
        },
        None => ("Click any row above to pin its change ID".into(), VIEW_ONLY_NOTE.into()),
    };
    g.text(rect(x + d(16), detail_top + d(34), wid - d(32), d(22)), &head, f.small, TEXT, BASE);
    g.text(rect(x + d(16), detail_top + d(58), wid - d(32), d(32)), &sub, f.micro, SOFT, WRAP);
}

unsafe fn paint_settings(
    g: &Canvas,
    u: &Ui,
    s: &Snapshot,
    zones: &mut Vec<HitZone>,
    x: i32,
    y: i32,
    wid: i32,
) {
    let dpi = u.dpi.get();
    let d = |v: i32| dp(v, dpi);
    let df = |v: f32| dpf(v, dpi);
    let f = u.fonts.borrow();

    let c1 = rect(x, y, wid, d(134));
    g.rounded_box(c1, df(14.0), Some(SURFACE), Some((BORDER, 255, 1.0)));
    g.text(rect(x + d(20), y + d(16), d(260), d(22)), "Local Loopback Listener", f.heading, TEXT, BASE);
    let lv = u.local_verification.get();
    g.text(
        rect(x + d(20), y + d(44), wid - d(220), d(20)),
        &format!("{}   ·   {}", if s.endpoint.is_empty() { "Not configured" } else { &s.endpoint }, lv.local_label()),
        f.normal,
        lv.tone(),
        BASE,
    );
    let ro_r = rect(x + wid - d(186), y + d(14), d(166), d(34));
    zones.push(HitZone { r: ro_r, action: Action::ToggleReadOnly, enabled: !u.pending.get() });
    let ro_hov = u.hover.get() == Some(Action::ToggleReadOnly);
    g.rounded_box(ro_r, df(10.0), Some(if ro_hov { SURFACE_HI } else { BG }), Some((BORDER, 255, 1.0)));
    g.text(rect(ro_r.left + d(12), ro_r.top, d(100), d(34)), "Read-Only", f.small, TEXT, BASE);
    g.toggle_switch(rect(ro_r.right - d(48), ro_r.top + d(6), d(40), d(22)), s.readonly, ro_hov, (MINT, SURFACE_HI, TEXT));
    drop(f);

    draw_pill_button(g, zones, rect(x + d(20), y + d(82), d(146), d(36)), "Check Local", Action::CheckLocal, u, (BtnKind::Secondary, s.running && !u.pending.get()));
    draw_pill_button(g, zones, rect(x + d(174), y + d(82), d(146), d(36)), "Copy Local URL", Action::CopyLocalUrl, u, (BtnKind::Secondary, !s.endpoint.is_empty() && !u.pending.get()));

    let f = u.fonts.borrow();
    let y2 = y + d(150);
    let c2 = rect(x, y2, wid, d(140));
    g.rounded_box(c2, df(14.0), Some(SURFACE), Some((BORDER, 255, 1.0)));
    g.text(rect(x + d(20), y2 + d(16), d(320), d(22)), "Workspaces & Companion Tools", f.heading, TEXT, BASE);
    let studio_line = if u.studio_present.get() {
        format!("Workspace: {}  ·  Studio: {}", s.workspace, u.studio_result.borrow())
    } else {
        format!("Workspace: {}", s.workspace)
    };
    g.text(rect(x + d(20), y2 + d(44), wid - d(40), d(20)), &studio_line, f.normal, SOFT, BASE);
    drop(f);

    let mut bx = x + d(20);
    let by = y2 + d(84);
    draw_pill_button(g, zones, rect(bx, by, d(166), d(36)), "Project Workspace", Action::OpenWorkspace, u, (BtnKind::Secondary, true));
    bx += d(174);
    draw_pill_button(g, zones, rect(bx, by, d(134), d(36)), "Video Library", Action::OpenVideoLib, u, (BtnKind::Secondary, true));
    bx += d(142);
    draw_pill_button(g, zones, rect(bx, by, d(120), d(36)), "Video Files", Action::OpenVideoFiles, u, (BtnKind::Secondary, true));
    if u.studio_present.get() {
        bx += d(128);
        draw_pill_button(
            g,
            zones,
            rect(bx, by, d(134), d(36)),
            if u.studio_pending.get() { "Checking..." } else { "Check Studio" },
            Action::CheckStudio,
            u,
            (BtnKind::Primary, !u.studio_pending.get()),
        );
    }

    let f = u.fonts.borrow();
    let y3 = y2 + d(156);
    g.rounded_box(rect(x, y3, wid, d(114)), df(14.0), Some(SURFACE), Some((BORDER, 255, 1.0)));
    g.text(rect(x + d(20), y3 + d(16), wid - d(40), d(22)), "Memory & Tray Behavior", f.heading, TEXT, BASE);
    g.text(
        rect(x + d(20), y3 + d(44), wid - d(40), d(58)),
        &format!(
            "Current UI working set: {:.1} MB. Minimizing or closing sends Gate MCP to the system tray, drops cached UI views, slows polling, and trims working-set memory automatically.\nOpen-source MIT License · Windows Credential Manager vault · Per-Monitor DPI crisp rendering.",
            u.ram_mb.get()
        ),
        f.normal,
        SOFT,
        WRAP,
    );
}

unsafe fn copy(w: HWND, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err("No endpoint configured".into());
    }
    let v = wide(value);
    let mem = GlobalAlloc(GMEM_MOVEABLE, v.len() * 2);
    if mem.is_null() {
        return Err("Clipboard allocation failed".into());
    }
    let p = GlobalLock(mem) as *mut u16;
    if p.is_null() {
        GlobalFree(mem);
        return Err("Clipboard allocation is unavailable".into());
    }
    std::ptr::copy_nonoverlapping(v.as_ptr(), p, v.len());
    GlobalUnlock(mem);
    if OpenClipboard(w) == 0 {
        GlobalFree(mem);
        return Err("Clipboard is busy; try again".into());
    }
    let copied = EmptyClipboard() != 0 && !SetClipboardData(13, mem).is_null();
    CloseClipboard();
    if copied {
        Ok(())
    } else {
        GlobalFree(mem);
        Err("Could not copy to clipboard".into())
    }
}

unsafe fn open_project_workspace(w: HWND, u: &Ui) -> bool {
    let workspace = u.app_root.join("workspace");
    let projects = workspace.join("Projects");
    for folder in [&u.app_root, &workspace, &projects] {
        if !std::fs::symlink_metadata(folder)
            .is_ok_and(|metadata| metadata.is_dir() && metadata.file_attributes() & REPARSE_POINT == 0)
        {
            return false;
        }
    }
    let path: Vec<u16> = projects.as_os_str().encode_wide().chain(Some(0)).collect();
    ShellExecuteW(
        w,
        wide("explore").as_ptr(),
        path.as_ptr(),
        null(),
        null(),
        SW_SHOWNORMAL,
    ) as isize
        > 32
}

unsafe fn apply_security_profile(w: HWND, u: &Ui, profile: AccessProfile) {
    if profile == AccessProfile::FullAccess {
        let prompt = wide(
            "Enable Full Access?\n\nThis turns on ALL optional tool groups including PowerShell commands, project .env file reads/edits, desktop control, and connected accounts.\n\nOnly enable this for trusted AI clients. You can click Safe (Lockdown) to lock down immediately.",
        );
        let title = wide("Gate MCP - Confirm Full Access");
        let answer = MessageBoxW(
            w,
            prompt.as_ptr(),
            title.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        );
        if answer != IDYES {
            u.feedback("Full Access cancelled. Permissions unchanged.");
            InvalidateRect(w, null(), 0);
            return;
        }
    }
    let active_mask = crate::compat::active_groups_mask();
    match caps::apply_profile(&u.app_root, profile, active_mask) {
        Ok(()) => u.feedback(&format!("Security profile set to {}.", profile.label())),
        Err(message) => u.feedback(&message),
    }
    refresh_tray(w, u, false);
    InvalidateRect(w, null(), 0);
}

unsafe fn check_studio(w: HWND, u: &Ui) {
    if !u.studio_present.get() || u.studio_pending.replace(true) {
        return;
    }
    *u.studio_result.borrow_mut() = "Checking StudioMCP...".into();
    let tx = u.studio_tx.clone();
    let worker = std::thread::Builder::new()
        .name("bridge-studio-check".into())
        .spawn(move || {
            let result =
                std::panic::catch_unwind(crate::studio_inspect::list_installed_studio_status)
                    .unwrap_or(Err(crate::studio_inspect::Error::Io));
            let text = format!(
                "{}  |  {}",
                studio_message(result),
                crate::bridge_activity::utc_timestamp()
            );
            let _ = tx.send(text);
        });
    if worker.is_err() {
        u.studio_pending.set(false);
        *u.studio_result.borrow_mut() = "Could not start the Studio check".into();
    }
    InvalidateRect(w, null(), 0);
}

unsafe fn check_stage(w: HWND, u: &Ui) {
    if u.stage_verification.get() == Verification::Checking {
        return;
    }
    u.stage_verification.set(Verification::Checking);
    InvalidateRect(w, null(), 0);
    let tx = u.stage_tx.clone();
    let worker = std::thread::Builder::new()
        .name("bridge-cloudflare-check".into())
        .spawn(move || {
            let result = std::panic::catch_unwind(|| {
                let Ok(credential) = crate::credential::read_project_edit() else {
                    return Verification::NoCredential;
                };
                match crate::token_stage_check::check_edit(&credential) {
                    Ok(()) => Verification::Verified,
                    Err(_) => Verification::Failed,
                }
            })
            .unwrap_or(Verification::Failed);
            let _ = tx.send(result);
        });
    if worker.is_err() {
        u.stage_verification.set(Verification::Failed);
        u.feedback("Failed: could not dispatch stage check.");
        InvalidateRect(w, null(), 0);
    }
}

unsafe fn dispatch_local(w: HWND, id: u32, u: &Ui) {
    let s = u.cached.borrow().clone();
    if u.pending.get() {
        return;
    }
    match id {
        START if s.running => return,
        STOP | RESTART | CHECK if !s.running => return,
        COPY => {
            u.feedback(&match copy(w, &s.endpoint) {
                Ok(()) => "Local endpoint copied.".into(),
                Err(e) => format!("Failed: {e}"),
            });
            InvalidateRect(w, null(), 0);
            return;
        }
        _ => {}
    }
    let ctl = u.ctl.clone();
    let tx = u.tx.clone();
    if id == CHECK {
        u.local_verification.set(Verification::Checking);
    } else if matches!(id, START | STOP | RESTART) {
        u.local_verification.set(Verification::NotVerified);
    }
    u.pending.set(true);
    *u.feedback.borrow_mut() = "Working...".into();
    InvalidateRect(w, null(), 0);
    refresh_tray(w, u, false);
    let res = std::thread::Builder::new()
        .name("bridge-dashboard-command".into())
        .spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                || -> Result<&'static str, String> {
                    match id {
                        START => {
                            ctl.start()?;
                            Ok("Local bridge started.")
                        }
                        STOP => {
                            ctl.stop();
                            Ok("Local bridge stopped.")
                        }
                        RESTART => {
                            ctl.restart()?;
                            Ok("Local bridge restarted.")
                        }
                        CHECK => {
                            ctl.check_local()?;
                            Ok("Local connection check passed.")
                        }
                        PAUSE => {
                            ctl.set_paused(!s.paused);
                            Ok("Access policy updated.")
                        }
                        _ => {
                            ctl.set_readonly(!s.readonly)?;
                            Ok("Read-only setting updated.")
                        }
                    }
                },
            ));
            let result = result.unwrap_or_else(|_| Err("command failed unexpectedly".into()));
            let _ = tx.send((id, result));
        });
    if res.is_err() {
        u.pending.set(false);
        u.feedback("Failed: could not dispatch command.");
        InvalidateRect(w, null(), 0);
    }
}

unsafe fn handle_action(w: HWND, u: &Ui, action: Action) {
    match action {
        Action::Tab(t) => {
            u.tab.set(t);
            if t == SETTINGS_TAB {
                u.studio_present.set(crate::studio_inspect::helper_present());
            } else if t == ACTIVITY_TAB && !u.activity_log_mode.get() {
                u.last_history_poll.set(None);
                poll_history(w, u);
            }
            InvalidateRect(w, null(), 0);
        }
        Action::Profile(p) => apply_security_profile(w, u, p),
        Action::ToggleTrustBuilds => {
            let mut pol = caps::policy(&u.app_root);
            pol.trust_local_builds = !pol.trust_local_builds;
            match caps::save_policy(&u.app_root, pol) {
                Ok(()) => {
                    u.studio_present.set(crate::studio_inspect::helper_present());
                    u.feedback(if pol.trust_local_builds {
                        "Saved: Trust Updated Studio & Local Builds is ON until you turn it off."
                    } else {
                        "Saved: Trust Updated Studio & Local Builds is OFF (strict build pins)."
                    });
                }
                Err(m) => u.feedback(&format!("Failed: {m}")),
            }
            InvalidateRect(w, null(), 0);
        }
        Action::ToggleAutoApprove => {
            let mut pol = caps::policy(&u.app_root);
            pol.auto_approve = !pol.auto_approve;
            match caps::save_policy(&u.app_root, pol) {
                Ok(()) => u.feedback(if pol.auto_approve {
                    "Saved: Auto-Approve Actions is ON until you turn it off."
                } else {
                    "Saved: Auto-Approve Actions is OFF (prompts restored unless --unattended)."
                }),
                Err(m) => u.feedback(&format!("Failed: {m}")),
            }
            InvalidateRect(w, null(), 0);
        }
        Action::ToggleGroup(group) => {
            let on = !caps::enabled(&u.app_root, group);
            match caps::set(&u.app_root, group, on) {
                Ok(()) => u.feedback(&format!("{}: {}", group.label(), if on { "On" } else { "Off" })),
                Err(m) => u.feedback(&format!("Failed: {m}")),
            }
            refresh_tray(w, u, false);
            InvalidateRect(w, null(), 0);
        }
        Action::PermFilter(cat) => {
            u.perm_filter.set(cat);
            u.perm_scroll.set(0);
            InvalidateRect(w, null(), 0);
        }
        Action::ActivityMode(log_mode) => {
            u.activity_log_mode.set(log_mode);
            if !log_mode {
                u.last_history_poll.set(None);
                poll_history(w, u);
            } else {
                u.last_journal_poll.set(None);
                poll_journal(w, u);
            }
            InvalidateRect(w, null(), 0);
        }
        Action::CopyMcpJson => {
            let pub_url = public_url();
            u.feedback(match copy(w, &mcp_config_snippet(&pub_url)) {
                Ok(()) => "MCP JSON snippet copied. Paste your token into the placeholder.",
                Err(_) => "Failed: could not copy MCP JSON.",
            });
            InvalidateRect(w, null(), 0);
        }
        Action::CopyPublicUrl => {
            let pub_url = public_url();
            u.feedback(match copy(w, &pub_url) {
                Ok(()) => "Stage URL copied.",
                Err(_) => "Failed: could not copy stage URL.",
            });
            InvalidateRect(w, null(), 0);
        }
        Action::CopyToken => {
            u.feedback(match crate::pairing_clipboard::copy_project_edit_token(w) {
                Ok(()) => "Stage token copied (excluded from clipboard history & sync).",
                Err(_) => "Failed: could not copy project edit token.",
            });
            InvalidateRect(w, null(), 0);
        }
        Action::CheckStage => check_stage(w, u),
        Action::OpenWorkspace => {
            u.feedback(if open_project_workspace(w, u) {
                "Opened Projects workspace."
            } else {
                "Failed: could not open Projects workspace."
            });
            InvalidateRect(w, null(), 0);
        }
        Action::StartBridge => dispatch_local(w, START, u),
        Action::StopBridge => dispatch_local(w, STOP, u),
        Action::RestartBridge => dispatch_local(w, RESTART, u),
        Action::TogglePause => dispatch_local(w, PAUSE, u),
        Action::ToggleReadOnly => dispatch_local(w, RO, u),
        Action::CheckLocal => dispatch_local(w, CHECK, u),
        Action::CopyLocalUrl => dispatch_local(w, COPY, u),
        Action::CheckStudio => check_studio(w, u),
        Action::OpenVideoLib | Action::OpenVideoFiles => {
            let mut path = PathBuf::from(std::env::var_os("USERPROFILE").unwrap_or_default())
                .join(r"Videos\PC Bridge Projects");
            if matches!(action, Action::OpenVideoLib) {
                path.push("Library.html");
            }
            let target: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            if ShellExecuteW(
                w,
                wide("open").as_ptr(),
                target.as_ptr(),
                null(),
                null(),
                SW_SHOWNORMAL,
            ) as isize
                <= 32
            {
                u.feedback("Failed: could not open local video folder.");
                InvalidateRect(w, null(), 0);
            }
        }
        Action::RefreshChanges => {
            u.history_force.set(true);
            u.feedback("Refreshing file changes...");
            poll_history(w, u);
            InvalidateRect(w, null(), 0);
        }
        Action::CopyChangeId => {
            match u.selected_present() {
                Some(id) => u.feedback(&match copy(w, &id) {
                    Ok(()) => format!("Copied change ID {id}."),
                    Err(_) => "Failed: could not copy change ID.".into(),
                }),
                None => u.feedback("Select a change row first."),
            }
            InvalidateRect(w, null(), 0);
        }
        Action::SelectChange(idx) => {
            let id = u.history.borrow().rows().get(idx).map(|r| r.id.clone());
            if let Some(id) = id {
                u.selected_change.replace(Some(id.clone()));
                u.feedback(&format!("Pinned change {id}."));
                InvalidateRect(w, null(), 0);
            }
        }
    }
}

unsafe fn poll_journal(w: HWND, u: &Ui) {
    if let Ok(entries) = u.journal_rx.try_recv() {
        u.journal_pending.set(false);
        if *u.project_journal.borrow() != entries {
            u.project_journal.replace(entries);
            if u.tab.get() == ACTIVITY_TAB && u.activity_log_mode.get() {
                InvalidateRect(w, null(), 0);
            }
        }
    }
    if u.tab.get() != ACTIVITY_TAB
        || !u.activity_log_mode.get()
        || IsWindowVisible(w) == 0
        || u.journal_pending.get()
        || u.last_journal_poll
            .get()
            .is_some_and(|at| at.elapsed() < Duration::from_millis(1500))
    {
        return;
    }
    u.last_journal_poll.set(Some(Instant::now()));
    let root = u.app_root.clone();
    let tx = u.journal_tx.clone();
    let started = std::thread::Builder::new()
        .name("bridge-activity-reader".into())
        .spawn(move || {
            let entries = std::panic::catch_unwind(|| crate::bridge_activity::recent(&root))
                .unwrap_or_default();
            let _ = tx.send(entries);
        });
    u.journal_pending.set(started.is_ok());
}

unsafe fn poll_history(w: HWND, u: &Ui) {
    if let Ok(read) = u.history_rx.try_recv() {
        u.history_pending.set(false);
        if let Some(view) = read.view {
            u.history_sig.set(if matches!(view, HistoryView::Unavailable(_)) {
                None
            } else {
                read.sig
            });
            if *u.history.borrow() != view {
                u.history.replace(view);
                if u.selected_change.borrow().is_some() && u.selected_present().is_none() {
                    u.selected_change.replace(None);
                }
                if u.tab.get() == ACTIVITY_TAB && !u.activity_log_mode.get() {
                    InvalidateRect(w, null(), 0);
                }
            }
        }
    }
    let force = u.history_force.get();
    if u.tab.get() != ACTIVITY_TAB
        || u.activity_log_mode.get()
        || IsWindowVisible(w) == 0
        || u.history_pending.get()
        || (!force
            && u.last_history_poll
                .get()
                .is_some_and(|at| at.elapsed() < HISTORY_POLL))
    {
        return;
    }
    u.history_force.set(false);
    u.last_history_poll.set(Some(Instant::now()));
    let last = if force { None } else { u.history_sig.get() };
    let root = u.app_root.clone();
    let tx = u.history_tx.clone();
    let started = std::thread::Builder::new()
        .name("bridge-change-history-reader".into())
        .spawn(move || {
            let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                read_history(&root, last)
            }))
            .unwrap_or(HistoryRead {
                sig: None,
                view: Some(HistoryView::Unavailable("Change history could not be read.")),
            });
            let _ = tx.send(read);
        });
    u.history_pending.set(started.is_ok());
}

unsafe fn sample(w: HWND, u: &Ui, force: bool) {
    poll_journal(w, u);
    poll_history(w, u);
    if let Ok((id, result)) = u.rx.try_recv() {
        u.pending.set(false);
        if id == CHECK {
            u.local_verification.set(if result.is_ok() {
                Verification::Verified
            } else {
                Verification::Failed
            });
        }
        match result {
            Ok(msg) => u.feedback(msg),
            Err(err) => u.feedback(&format!("Failed: {err}")),
        }
        InvalidateRect(w, null(), 0);
    }
    if let Ok(text) = u.studio_rx.try_recv() {
        u.studio_pending.set(false);
        *u.studio_result.borrow_mut() = text;
        InvalidateRect(w, null(), 0);
    }
    if let Ok(result) = u.stage_rx.try_recv() {
        u.stage_verification.set(result);
        u.feedback(&format!("Stage check: {}", result.public_label()));
        InvalidateRect(w, null(), 0);
    }
    if u.pending.get() {
        refresh_tray(w, u, false);
        return;
    }
    let s = u.ctl.snapshot();
    if s.running != u.cached.borrow().running
        && u.local_verification.get() != Verification::Checking
    {
        u.local_verification.set(Verification::NotVerified);
    }
    *u.cached.borrow_mut() = s.clone();
    let p = (s.paused, s.readonly);
    if let Some((a, b)) = u.policy.replace(Some(p)) {
        if a != p.0 {
            u.event(if p.0 { "Access paused" } else { "Access resumed" });
        }
        if b != p.1 {
            u.event(if p.1 { "Read-only enabled" } else { "Read-only disabled" });
        }
    }
    if s.last_activity != *u.last_activity.borrow() {
        *u.last_activity.borrow_mut() = s.last_activity.clone();
        if !s.last_activity.is_empty() {
            u.event(&s.last_activity);
        }
    }
    let ram = current_ram_mb();
    let ram_changed = (ram - u.ram_mb.get()).abs() >= 0.4;
    if ram_changed {
        u.ram_mb.set(ram);
    }
    let sig = format!("{:?}", (s.running, p, s.endpoint, s.last_activity));
    if force || sig != *u.signature.borrow() || (ram_changed && !u.hidden_to_tray.get()) {
        *u.signature.borrow_mut() = sig;
        InvalidateRect(w, null(), 0);
    }
    refresh_tray(w, u, false);
}

unsafe fn refresh_tray(w: HWND, u: &Ui, readd: bool) {
    let snapshot = u.cached.borrow().clone();
    let failed = !u.feedback_ok.get();
    let (prof, _) = profile_badge(&u.app_root);
    let meta = format!("{:.1} MB | {prof}", u.ram_mb.get());
    u.tray
        .update(w, &snapshot, u.pending.get(), failed, readd, &meta);
    if !u.tray.available() && u.hidden_to_tray.get() {
        show_from_tray(w, u);
    }
}

unsafe fn hide_to_tray(w: HWND, u: &Ui) {
    u.hidden_to_tray.set(true);
    ShowWindow(w, SW_HIDE);
    u.history.replace(HistoryView::NotLoaded);
    u.history_sig.set(None);
    {
        let mut journal = u.project_journal.borrow_mut();
        journal.clear();
        journal.shrink_to_fit();
    }
    SetTimer(w, 1, 3000, None);
    trim_working_set();
    u.ram_mb.set(current_ram_mb());
    refresh_tray(w, u, false);
}

unsafe fn show_from_tray(w: HWND, u: &Ui) {
    u.hidden_to_tray.set(false);
    SetTimer(w, 1, 750, None);
    u.ram_mb.set(current_ram_mb());
    if IsIconic(w) != 0 {
        let mut placement = WINDOWPLACEMENT {
            length: size_of::<WINDOWPLACEMENT>() as u32,
            ..Default::default()
        };
        let maximized = GetWindowPlacement(w, &mut placement) != 0
            && placement.flags & WPF_RESTORETOMAXIMIZED != 0;
        ShowWindow(w, if maximized { SW_MAXIMIZE } else { SW_RESTORE });
    } else if IsWindowVisible(w) == 0 {
        ShowWindow(w, SW_SHOW);
    }
    SetForegroundWindow(w);
    InvalidateRect(w, null(), 0);
}

unsafe fn tray_event(w: HWND, u: &Ui, a: WPARAM, b: LPARAM) {
    if u.tray_menu_open.replace(true) {
        return;
    }
    let snapshot = u.cached.borrow().clone();
    let failed = !u.feedback_ok.get();
    let id = u.tray.event(w, a, b, &snapshot, u.pending.get(), failed);
    u.tray_menu_open.set(false);
    match id {
        tray::OPEN => show_from_tray(w, u),
        tray::LOG => {
            u.tab.set(ACTIVITY_TAB);
            u.activity_log_mode.set(true);
            show_from_tray(w, u);
        }
        tray::MODULES => {
            u.tab.set(PERMS_TAB);
            show_from_tray(w, u);
        }
        tray::CONTROL => {
            u.tab.set(SETTINGS_TAB);
            show_from_tray(w, u);
        }
        tray::PROFILE_SAFE => apply_security_profile(w, u, AccessProfile::Safe),
        tray::PROFILE_DEV => apply_security_profile(w, u, AccessProfile::Developer),
        tray::PROFILE_POWER => apply_security_profile(w, u, AccessProfile::Power),
        tray::EXIT if !u.pending.get() => {
            DestroyWindow(w);
        }
        id @ (START | STOP | RESTART | CHECK | COPY | PAUSE | RO) => dispatch_local(w, id, u),
        _ => {}
    }
}

fn hit_at(zones: &[HitZone], px: i32, py: i32) -> Option<HitZone> {
    zones.iter().rev().copied().find(|z| contains(z.r, px, py))
}

unsafe extern "system" fn proc(w: HWND, m: u32, a: WPARAM, b: LPARAM) -> LRESULT {
    if m == WM_NCCREATE {
        let cs = &*(b as *const CREATESTRUCTW);
        SetWindowLongPtrW(w, GWLP_USERDATA, cs.lpCreateParams as isize);
    }
    let ptr = GetWindowLongPtrW(w, GWLP_USERDATA) as *const Ui;
    if ptr.is_null() {
        return DefWindowProcW(w, m, a, b);
    }
    let u = &*ptr;
    if u.taskbar != 0 && m == u.taskbar {
        refresh_tray(w, u, true);
        return 0;
    }
    match m {
        RESTORE_MSG => {
            show_from_tray(w, u);
            0
        }
        WM_GETMINMAXINFO => {
            let dpi = u.dpi.get();
            let mm = &mut *(b as *mut MINMAXINFO);
            mm.ptMinTrackSize = POINT {
                x: dp(880, dpi),
                y: dp(620, dpi),
            };
            0
        }
        WM_DPICHANGED => {
            let next_dpi = (a & 0xffff) as i32;
            if next_dpi > 0 && next_dpi != u.dpi.get() {
                u.dpi.set(next_dpi);
                *u.fonts.borrow_mut() = FontSet::for_dpi(next_dpi);
            }
            if b != 0 {
                let suggested = &*(b as *const RECT);
                SetWindowPos(
                    w,
                    null_mut(),
                    suggested.left,
                    suggested.top,
                    suggested.right - suggested.left,
                    suggested.bottom - suggested.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
            InvalidateRect(w, null(), 0);
            0
        }
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let dc = BeginPaint(w, &mut ps);
            let mut c: RECT = std::mem::zeroed();
            GetClientRect(w, &mut c);
            if c.right > 0 && c.bottom > 0 {
                let mem = CreateCompatibleDC(dc);
                let bmp = if !mem.is_null() {
                    CreateCompatibleBitmap(dc, c.right, c.bottom)
                } else {
                    null_mut()
                };
                if !mem.is_null() && !bmp.is_null() {
                    let old = SelectObject(mem, bmp);
                    paint(w, mem, u);
                    BitBlt(dc, 0, 0, c.right, c.bottom, mem, 0, 0, SRCCOPY);
                    SelectObject(mem, old);
                    DeleteObject(bmp);
                    DeleteDC(mem);
                } else {
                    if !mem.is_null() {
                        DeleteDC(mem);
                    }
                    paint(w, dc, u);
                }
            }
            EndPaint(w, &ps);
            0
        }
        WM_SIZE => {
            if a == SIZE_MINIMIZED as usize && u.tray.available() {
                hide_to_tray(w, u);
            } else {
                InvalidateRect(w, null(), 0);
            }
            0
        }
        WM_MOUSEMOVE => {
            if !u.tracking_mouse.replace(true) {
                let mut tme = TRACKMOUSEEVENT {
                    cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: TME_LEAVE,
                    hwndTrack: w,
                    dwHoverTime: 0,
                };
                TrackMouseEvent(&mut tme);
            }
            let px = (b & 0xffff) as u16 as i16 as i32;
            let py = ((b >> 16) & 0xffff) as u16 as i16 as i32;
            let next = hit_at(&u.zones.borrow(), px, py).filter(|z| z.enabled).map(|z| z.action);
            if next != u.hover.get() {
                u.hover.set(next);
                InvalidateRect(w, null(), 0);
            }
            0
        }
        WM_MOUSELEAVE_MSG => {
            u.tracking_mouse.set(false);
            if u.hover.take().is_some() {
                InvalidateRect(w, null(), 0);
            }
            0
        }
        WM_SETCURSOR => {
            if (b & 0xffff) as u32 == HTCLIENT {
                let cursor = if u.hover.get().is_some() {
                    IDC_HAND
                } else {
                    IDC_ARROW
                };
                SetCursor(LoadCursorW(null_mut(), cursor));
                return 1;
            }
            DefWindowProcW(w, m, a, b)
        }
        WM_LBUTTONDOWN => {
            let px = (b & 0xffff) as u16 as i16 as i32;
            let py = ((b >> 16) & 0xffff) as u16 as i16 as i32;
            let hit = hit_at(&u.zones.borrow(), px, py);
            if let Some(z) = hit
                && z.enabled
            {
                handle_action(w, u, z.action);
            }
            0
        }
        WM_MOUSEWHEEL => {
            let delta = ((a >> 16) & 0xffff) as u16 as i16;
            if delta != 0 {
                if u.tab.get() == PERMS_TAB {
                    let step = if delta < 0 { 48 } else { -48 };
                    let next = (u.perm_scroll.get() + step).max(0);
                    if next != u.perm_scroll.get() {
                        u.perm_scroll.set(next);
                        InvalidateRect(w, null(), 0);
                    }
                } else if u.tab.get() == ACTIVITY_TAB && !u.activity_log_mode.get() {
                    let len = u.history.borrow().rows().len();
                    let cur = u.history_scroll.get();
                    let next = if delta < 0 {
                        first_visible(cur + 1, len, 6)
                    } else {
                        cur.saturating_sub(1)
                    };
                    if next != cur {
                        u.history_scroll.set(next);
                        InvalidateRect(w, null(), 0);
                    }
                }
            }
            0
        }
        WM_KEYDOWN => {
            if let 0x31..=0x34 = a as u32 {
                handle_action(w, u, Action::Tab((a as u32 - 0x31) as usize));
            }
            0
        }
        WM_TIMER => {
            sample(w, u, false);
            0
        }
        TRAY => {
            tray_event(w, u, a, b);
            0
        }
        WM_CLOSE => {
            if u.tray.available() {
                hide_to_tray(w, u);
            } else {
                DestroyWindow(w);
            }
            0
        }
        WM_ENDSESSION if a != 0 => {
            DestroyWindow(w);
            0
        }
        WM_DESTROY => {
            KillTimer(w, 1);
            u.tray.remove(w);
            PostQuitMessage(0);
            0
        }
        WM_NCDESTROY => {
            SetWindowLongPtrW(w, GWLP_USERDATA, 0);
            DefWindowProcW(w, m, a, b)
        }
        _ => DefWindowProcW(w, m, a, b),
    }
}

pub fn run(controller: Controller) -> Result<(), String> {
    let app_root = crate::app_root()?;
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let gdiplus = GdiPlusGuard::start();
        let inst = GetModuleHandleW(null());
        let cls = wide("GateMCP.NativeDashboard");
        let custom_icon = tray::app_icon();
        let icon = if custom_icon.is_null() {
            LoadIconW(null_mut(), IDI_APPLICATION)
        } else {
            custom_icon
        };
        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(proc),
            hInstance: inst,
            hIcon: icon,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            lpszClassName: cls.as_ptr(),
            ..Default::default()
        };
        if RegisterClassW(&wc) == 0 && GetLastError() != ERROR_CLASS_ALREADY_EXISTS {
            if !custom_icon.is_null() {
                DestroyIcon(custom_icon);
            }
            return Err(format!(
                "Dashboard registration: {}",
                std::io::Error::last_os_error()
            ));
        }
        let (tx, rx) = mpsc::channel();
        let (stage_tx, stage_rx) = mpsc::channel();
        let (studio_tx, studio_rx) = mpsc::channel();
        let (journal_tx, journal_rx) = mpsc::channel();
        let (history_tx, history_rx) = mpsc::channel();
        let u = Box::new(Ui {
            cached: RefCell::new(controller.snapshot()),
            ctl: controller,
            tab: Cell::new(HOME_TAB),
            perm_filter: Cell::new(None),
            perm_scroll: Cell::new(0),
            activity_log_mode: Cell::new(false),
            pending: Cell::new(false),
            tx,
            rx,
            local_verification: Cell::new(Verification::NotVerified),
            stage_verification: Cell::new(Verification::NotVerified),
            stage_tx,
            stage_rx,
            studio_present: Cell::new(crate::studio_inspect::helper_present()),
            studio_pending: Cell::new(false),
            studio_result: RefCell::new("Ready to check".into()),
            studio_tx,
            studio_rx,
            app_root,
            log: RefCell::default(),
            project_journal: RefCell::default(),
            journal_tx,
            journal_rx,
            journal_pending: Cell::new(false),
            last_journal_poll: Cell::new(None),
            history: RefCell::new(HistoryView::NotLoaded),
            history_sig: Cell::new(None),
            history_tx,
            history_rx,
            history_pending: Cell::new(false),
            history_force: Cell::new(false),
            last_history_poll: Cell::new(None),
            history_scroll: Cell::new(0),
            selected_change: RefCell::new(None),
            policy: Cell::new(None),
            signature: RefCell::default(),
            last_activity: RefCell::default(),
            feedback: RefCell::new("Ready".into()),
            feedback_ok: Cell::new(true),
            dpi: Cell::new(96),
            fonts: RefCell::new(FontSet::for_dpi(96)),
            tray: tray::Tray::default(),
            tray_menu_open: Cell::new(false),
            hidden_to_tray: Cell::new(false),
            taskbar: RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()),
            ram_mb: Cell::new(current_ram_mb()),
            hover: Cell::new(None),
            tracking_mouse: Cell::new(false),
            zones: RefCell::default(),
            _gdiplus: gdiplus,
        });
        let w = CreateWindowExW(
            0,
            cls.as_ptr(),
            wide("Gate MCP").as_ptr(),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            1060,
            700,
            null_mut(),
            null_mut(),
            inst,
            (&*u as *const Ui).cast(),
        );
        if w.is_null() {
            if !custom_icon.is_null() {
                DestroyIcon(custom_icon);
            }
            return Err(format!(
                "Dashboard window: {}",
                std::io::Error::last_os_error()
            ));
        }
        let actual_dpi = GetDpiForWindow(w) as i32;
        if actual_dpi > 0 && actual_dpi != 96 {
            u.dpi.set(actual_dpi);
            *u.fonts.borrow_mut() = FontSet::for_dpi(actual_dpi);
            SetWindowPos(
                w,
                null_mut(),
                0,
                0,
                dp(1060, actual_dpi),
                dp(700, actual_dpi),
                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
        if !custom_icon.is_null() {
            SendMessageW(w, WM_SETICON, ICON_BIG as usize, custom_icon as isize);
            SendMessageW(w, WM_SETICON, ICON_SMALL as usize, custom_icon as isize);
        }
        enable_modern_chrome(w);
        u.event("Dashboard opened");
        if SetTimer(w, 1, 750, None) == 0 {
            DestroyWindow(w);
            if !custom_icon.is_null() {
                DestroyIcon(custom_icon);
            }
            return Err("Could not create dashboard refresh timer".into());
        }
        sample(w, &u, true);
        ShowWindow(w, SW_SHOW);
        UpdateWindow(w);
        dispatch_local(w, START, &u);
        let mut msg = MSG::default();
        loop {
            let rc = GetMessageW(&mut msg, null_mut(), 0, 0);
            if rc == -1 {
                if IsWindow(w) != 0 {
                    DestroyWindow(w);
                }
                if !custom_icon.is_null() {
                    DestroyIcon(custom_icon);
                }
                return Err("Dashboard message loop failed".into());
            }
            if rc == 0 {
                break;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if !custom_icon.is_null() {
            DestroyIcon(custom_icon);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn studio_unknown_is_distinct_from_reported_zero() {
        use crate::studio_inspect::{Error, ListResult};
        assert_eq!(studio_message(Ok(ListResult::Count(0))), "MCP sessions reported: 0");
        assert_eq!(studio_message(Ok(ListResult::Count(2))), "MCP sessions reported: 2");
        for result in [
            Ok(ListResult::CountUnavailable),
            Err(Error::HelperNotPinned),
            Err(Error::TimedOut),
            Err(Error::InvalidResponse),
        ] {
            assert!(!studio_message(result).contains("reported"));
        }
    }

    fn row(id: &str) -> Value {
        json!({"change_id":id,"time":"2026-12-20 20:12:19","op":"write","paths":["Demo/a.txt"],"undone":false})
    }

    #[test]
    fn change_ids_are_exact() {
        assert!(valid_change_id("20261220-201219-0a1b2"));
        for bad in [
            "",
            "20261220-201219-0A1B2",
            "20261220-201219-0a1b",
            "20261220_201219-0a1b2",
            "2026122a-201219-0a1b2",
            "20261220-201219-0a1b2 ",
            "*",
        ] {
            assert!(!valid_change_id(bad), "{bad}");
        }
    }

    #[test]
    fn paths_stay_relative_sanitized_and_bounded() {
        assert_eq!(display_path("Demo/src/main.rs"), "Demo/src/main.rs");
        assert_eq!(display_path("Demo\\src\\main.rs"), "Demo/src/main.rs");
        assert_eq!(display_path("."), "(workspace root)");
        assert_eq!(display_path("(outside workspace)"), "(outside workspace)");
        for withheld in [
            "C:/Users/me/AppData/Local/PCBridge4/workspace/Projects/a",
            "D:\\Other\\b",
            "//server/share/c",
            "/etc/passwd",
            "Demo/../../x",
            "file://host/x",
        ] {
            assert_eq!(display_path(withheld), "(path withheld)", "{withheld}");
        }
        assert_eq!(display_path("a\u{202E}b\u{0007}c"), "a?b?c");
        let long = format!("Demo/{}/end.txt", "x".repeat(400));
        let shown = display_path(&long);
        assert_eq!(shown.chars().count(), MAX_PATH_CHARS);
        assert!(shown.ends_with("end.txt"));
    }

    #[test]
    fn rows_parse_only_valid_entries_and_count_hidden_paths() {
        let mut many = row("20261220-201219-0a1b2");
        many["paths"] = json!(["A/1", "C:/abs/2", "... +7 more"]);
        many["undone"] = json!(true);
        many["op"] = json!("bad op\n");
        many["time"] = json!("<script>");
        let value =
            json!({"changes":[many, row("not-an-id"), {"paths":"x"}, row("20261220-201220-00000")]});
        let rows = parse_changes(&value);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].paths, ["A/1", "(path withheld)"]);
        assert_eq!(rows[0].more, 7);
        assert!(rows[0].undone);
        assert_eq!(rows[0].op, "change");
        assert_eq!(rows[0].time, "");
        assert_eq!(rows[0].summary(), "A/1  (+8 more)");
        assert_eq!(rows[1].summary(), "Demo/a.txt");
    }

    #[test]
    fn list_is_capped() {
        let all: Vec<_> = (0..120)
            .map(|n| row(&format!("20261220-201219-{n:05x}")))
            .collect();
        assert_eq!(parse_changes(&json!({ "changes": all })).len(), HISTORY_LIMIT);
    }

    #[test]
    fn reading_history_never_creates_it_and_never_shows_contents() {
        let f = crate::compat::testkit::Fixture::new();
        let root = f.ctx.app_root.clone();
        let read = read_history(&root, None);
        assert_eq!(read.view, Some(HistoryView::Empty));
        assert!(!root.join("history").exists());

        f.json(
            "write_text_file",
            json!({"path":"Demo/a.txt","content":"SECRET-CONTENT-123\n"}),
        );
        let read = read_history(&root, None);
        let Some(HistoryView::Rows(rows)) = &read.view else {
            panic!("expected rows");
        };
        assert!(valid_change_id(&rows[0].id));
        assert_eq!(rows[0].paths, ["Demo/a.txt"]);
        assert!(!format!("{rows:?}").contains("SECRET-CONTENT"));
        assert!(!format!("{rows:?}").contains(&*root.to_string_lossy()));

        let again = read_history(&root, read.sig);
        assert!(again.view.is_none(), "unchanged index is not reread");
    }

    #[test]
    fn mcp_config_snippet_is_valid_json_without_secret() {
        let snippet = mcp_config_snippet("https://example.invalid/mcp");
        let parsed: Value = serde_json::from_str(&snippet).unwrap();
        assert_eq!(
            parsed["mcpServers"]["gate"]["url"],
            "https://example.invalid/mcp"
        );
        let auth = parsed["mcpServers"]["gate"]["headers"]["Authorization"]
            .as_str()
            .unwrap();
        assert!(auth.starts_with("Bearer <"));
    }

    #[test]
    fn hit_testing_and_category_filtering_work() {
        let zones = vec![
            HitZone { r: rect(10, 10, 100, 40), action: Action::Tab(0), enabled: true },
            HitZone { r: rect(120, 10, 100, 40), action: Action::Tab(1), enabled: false },
        ];
        assert_eq!(hit_at(&zones, 50, 25).map(|z| z.action), Some(Action::Tab(0)));
        assert_eq!(hit_at(&zones, 150, 25).map(|z| z.enabled), Some(false));
        assert!(hit_at(&zones, 5, 5).is_none());
        assert!(filtered_groups(None).len() > filtered_groups(Some(Category::System)).len());
        assert!(!filtered_groups(Some(Category::System)).is_empty());
    }
}

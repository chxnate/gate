//! Native notification-area icon and popup. Artwork follows the original v2 tray.
use super::{CHECK, COPY, PAUSE, RESTART, RO, START, STOP, TRAY, wide};
use crate::core::Snapshot;
use std::{
    cell::{Cell, RefCell},
    mem::size_of,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Gdi::*,
    UI::{Shell::*, WindowsAndMessaging::*},
};

pub(super) const OPEN: u32 = 400;
pub(super) const LOG: u32 = 401;
pub(super) const MODULES: u32 = 402;
pub(super) const CONTROL: u32 = 403;
pub(super) const EXIT: u32 = 404;
pub(super) const PROFILE_SAFE: u32 = 405;
pub(super) const PROFILE_DEV: u32 = 406;
pub(super) const PROFILE_POWER: u32 = 407;
const ICON_ID: u32 = 4;
const SIZE: usize = 32;
const SLATE: [u8; 3] = [104, 112, 142];
const INDIGO_TOP: [u8; 3] = [110, 116, 255];
const INDIGO_BOT: [u8; 3] = [66, 72, 214];
const CYAN_DOT: [u8; 3] = [62, 227, 181];
const AMBER: [u8; 3] = [235, 168, 68];
const CORAL: [u8; 3] = [236, 92, 114];
const WHITE: [u8; 3] = [255; 3];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Glyph {
    Bridge,
    Pause,
    Lock,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Badge {
    top: [u8; 3],
    bot: [u8; 3],
    glyph: Glyph,
    working: bool,
    active_dot: bool,
}

fn badge(snapshot: &Snapshot, busy: bool, failed: bool) -> Badge {
    let glyph = if snapshot.paused {
        Glyph::Pause
    } else if snapshot.readonly {
        Glyph::Lock
    } else {
        Glyph::Bridge
    };
    let (top, bot, active_dot) = if failed {
        (CORAL, [186, 54, 78], false)
    } else if busy || snapshot.paused {
        (AMBER, [196, 126, 36], false)
    } else if !snapshot.running {
        (SLATE, [72, 78, 102], false)
    } else {
        (INDIGO_TOP, INDIGO_BOT, true)
    };
    Badge {
        top,
        bot,
        glyph,
        working: busy,
        active_dot,
    }
}

fn status(snapshot: &Snapshot, busy: bool, failed: bool) -> &'static str {
    if busy {
        "Gate MCP: working..."
    } else if failed {
        "Gate MCP: last action failed"
    } else if !snapshot.running {
        "Gate MCP: stopped"
    } else if snapshot.paused {
        "Gate MCP: paused"
    } else if snapshot.readonly {
        "Gate MCP: running (read only)"
    } else {
        "Gate MCP: running"
    }
}

fn inside(x: f32, y: f32, left: f32, top: f32, right: f32, bottom: f32) -> bool {
    x >= left && x < right && y >= top && y < bottom
}
fn disk(x: f32, y: f32, cx: f32, cy: f32, r: f32) -> bool {
    (x - cx) * (x - cx) + (y - cy) * (y - cy) <= r * r
}

fn lerp_rgb(a: [u8; 3], b: [u8; 3], t: f32) -> [u8; 3] {
    let t = t.clamp(0.0, 1.0);
    [
        (f32::from(a[0]) + (f32::from(b[0]) - f32::from(a[0])) * t) as u8,
        (f32::from(a[1]) + (f32::from(b[1]) - f32::from(a[1])) * t) as u8,
        (f32::from(a[2]) + (f32::from(b[2]) - f32::from(a[2])) * t) as u8,
    ]
}

fn sample(b: Badge, x: f32, y: f32) -> Option<[u8; 3]> {
    // 64-unit rounded squircle with diagonal indigo-violet gradient & minimalist bridge glyph.
    if !inside(x, y, 2.0, 2.0, 62.0, 62.0)
        || !disk(x, y, x.clamp(17.0, 47.0), y.clamp(17.0, 47.0), 15.0)
    {
        return None;
    }
    let t = ((x + y - 4.0) / 116.0).clamp(0.0, 1.0);
    let mut tone = lerp_rgb(b.top, b.bot, t);
    if b.working {
        tone = tone.map(|c| c + ((f32::from(255 - c) * 0.35) as u8));
    }
    // Live emerald-mint status dot on the top-right corner when running
    if b.active_dot && disk(x, y, 51.0, 13.0, 6.2) {
        return Some(if disk(x, y, 51.0, 13.0, 4.4) {
            CYAN_DOT
        } else {
            tone
        });
    }
    if b.working && disk(x, y, 51.0, 13.0, 7.5) {
        return Some(if disk(x, y, 51.0, 13.0, 4.0) {
            tone
        } else {
            WHITE
        });
    }
    let glyph_hit = match b.glyph {
        Glyph::Bridge => {
            // Minimal geometric bridge: horizontal deck + twin piers + clean curved arch + 2 link nodes
            let deck = inside(x, y, 13.0, 35.0, 51.0, 40.0);
            let piers = (inside(x, y, 17.0, 26.0, 22.0, 48.0) || inside(x, y, 42.0, 26.0, 47.0, 48.0))
                && !inside(x, y, 22.0, 40.0, 42.0, 48.0);
            let arch = (18.0..=36.0).contains(&y)
                && disk(x, y, 32.0, 36.0, 15.0)
                && !disk(x, y, 32.0, 36.0, 10.5);
            let nodes = disk(x, y, 19.5, 22.0, 4.2) || disk(x, y, 44.5, 22.0, 4.2);
            deck || piers || arch || nodes
        }
        Glyph::Pause => {
            inside(x, y, 21.0, 20.0, 28.0, 44.0) || inside(x, y, 36.0, 20.0, 43.0, 44.0)
        }
        Glyph::Lock => {
            let body = inside(x, y, 20.0, 30.0, 44.0, 47.0);
            let shackle = y <= 31.0
                && disk(x, y, 32.0, 29.0, 9.0)
                && !disk(x, y, 32.0, 29.0, 5.0);
            body || shackle
        }
    };
    Some(if glyph_hit { WHITE } else { tone })
}

pub(super) unsafe fn app_icon() -> HICON {
    icon(Badge {
        top: INDIGO_TOP,
        bot: INDIGO_BOT,
        glyph: Glyph::Bridge,
        working: false,
        active_dot: true,
    })
}

fn pixels(b: Badge) -> [u32; SIZE * SIZE] {
    let mut out = [0; SIZE * SIZE];
    for y in 0..SIZE {
        for x in 0..SIZE {
            let mut sum = [0u32; 4];
            for sy in 0..4 {
                for sx in 0..4 {
                    let px = (x * 4 + sx) as f32 * 0.5 + 0.25;
                    let py = (y * 4 + sy) as f32 * 0.5 + 0.25;
                    if let Some([r, g, b]) = sample(b, px, py) {
                        sum[0] += u32::from(b);
                        sum[1] += u32::from(g);
                        sum[2] += u32::from(r);
                        sum[3] += 255;
                    }
                }
            }
            // Win32 uses BGRA with premultiplied color for 32-bpp icons.
            out[(SIZE - 1 - y) * SIZE + x] = u32::from_le_bytes(sum.map(|c| (c / 16) as u8));
        }
    }
    out
}

unsafe fn icon(b: Badge) -> HICON {
    let rgba = pixels(b);
    let mut mask = [0u8; SIZE * SIZE / 8];
    for (i, p) in rgba.iter().enumerate() {
        if *p == 0 {
            mask[i / 8] |= 0x80 >> (i % 8);
        }
    }
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: SIZE as i32,
            biHeight: SIZE as i32,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut bits = null_mut();
    let color = CreateDIBSection(null_mut(), &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
    if color.is_null() {
        return null_mut();
    }
    if bits.is_null() {
        DeleteObject(color);
        return null_mut();
    }
    std::ptr::copy_nonoverlapping(rgba.as_ptr(), bits.cast(), rgba.len());
    let mask = CreateBitmap(SIZE as i32, SIZE as i32, 1, 1, mask.as_ptr().cast());
    if mask.is_null() {
        DeleteObject(color);
        return null_mut();
    }
    let icon = CreateIconIndirect(&ICONINFO {
        fIcon: 1,
        hbmMask: mask,
        hbmColor: color,
        ..Default::default()
    });
    DeleteObject(mask);
    DeleteObject(color);
    icon
}

fn single_line(value: &str, max_chars: usize) -> String {
    value
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .take(max_chars)
        .collect()
}

fn notification(w: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: w,
        uID: ICON_ID,
        ..Default::default()
    }
}

#[derive(Default)]
pub(super) struct Tray {
    available: Cell<bool>,
    v4_events: Cell<bool>,
    last: RefCell<Option<(Badge, String)>>,
}

impl Tray {
    pub(super) fn available(&self) -> bool {
        self.available.get()
    }

    pub(super) unsafe fn update(
        &self,
        w: HWND,
        snapshot: &Snapshot,
        busy: bool,
        failed: bool,
        readd: bool,
        meta: &str,
    ) {
        let new_badge = badge(snapshot, busy, failed);
        let activity = single_line(&snapshot.last_activity, 64);
        let head = if meta.is_empty() {
            status(snapshot, busy, failed).to_owned()
        } else {
            format!("{} ({meta})", status(snapshot, busy, failed))
        };
        let tip = if activity.is_empty() {
            head
        } else {
            format!("{head}\n{activity}")
        };
        let current = self.last.borrow();
        let add = readd || !self.available();
        if !add
            && current
                .as_ref()
                .is_some_and(|(b, t)| *b == new_badge && *t == tip)
        {
            return;
        }
        let notify_icon = add || current.as_ref().is_none_or(|(b, _)| *b != new_badge);
        drop(current);

        let custom_icon = if notify_icon {
            icon(new_badge)
        } else {
            null_mut()
        };
        let mut n = NOTIFYICONDATAW {
            uFlags: NIF_TIP
                | NIF_SHOWTIP
                | if add { NIF_MESSAGE } else { 0 }
                | if notify_icon { NIF_ICON } else { 0 },
            uCallbackMessage: TRAY,
            hIcon: if notify_icon && custom_icon.is_null() {
                LoadIconW(null_mut(), IDI_APPLICATION)
            } else {
                custom_icon
            },
            ..notification(w)
        };
        // Encode whole Unicode scalars only; leave a UTF-16 NUL at the end.
        let mut len = 0;
        for ch in tip.chars() {
            let units = ch.len_utf16();
            if len + units >= n.szTip.len() {
                break;
            }
            ch.encode_utf16(&mut n.szTip[len..len + units]);
            len += units;
        }
        let notify = Shell_NotifyIconW(if add { NIM_ADD } else { NIM_MODIFY }, &n) != 0;
        if !custom_icon.is_null() {
            DestroyIcon(custom_icon);
        }
        if notify {
            self.last.replace(Some((new_badge, tip)));
            if add {
                let version = NOTIFYICONDATAW {
                    Anonymous: NOTIFYICONDATAW_0 {
                        uVersion: NOTIFYICON_VERSION_4,
                    },
                    ..notification(w)
                };
                self.v4_events
                    .set(Shell_NotifyIconW(NIM_SETVERSION, &version) != 0);
            }
        }
        self.available.set(notify);
    }

    pub(super) unsafe fn remove(&self, w: HWND) {
        if self.available.replace(false) {
            Shell_NotifyIconW(NIM_DELETE, &notification(w));
        }
    }

    pub(super) unsafe fn event(
        &self,
        w: HWND,
        _a: WPARAM,
        b: LPARAM,
        snapshot: &Snapshot,
        busy: bool,
        failed: bool,
    ) -> u32 {
        let modern = self.v4_events.get();
        if modern && ((b as u32 >> 16) & 0xffff) != ICON_ID {
            return 0;
        }
        match b as u32 & 0xffff {
            WM_CONTEXTMENU if modern => Self::popup(w, snapshot, busy, failed),
            WM_RBUTTONUP if !modern => Self::popup(w, snapshot, busy, failed),
            NIN_SELECT | WM_LBUTTONDBLCLK | WM_LBUTTONUP => OPEN,
            key_select if key_select == (NIN_SELECT | NINF_KEY) => OPEN,
            _ => 0,
        }
    }

    unsafe fn popup(w: HWND, snapshot: &Snapshot, busy: bool, failed: bool) -> u32 {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return 0;
        }
        let disabled = MF_DISABLED | MF_GRAYED;
        let is_ready = !busy;
        let entry = |m: HMENU, id, title: &str, flags| {
            AppendMenuW(m, MF_STRING | flags, id as usize, wide(title).as_ptr())
        };
        let sep = || {
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
        };
        let connection_enabled = snapshot.running && is_ready;
        let guard = |enabled| if enabled { MF_ENABLED } else { disabled };

        entry(menu, 0u32, status(snapshot, busy, failed), disabled);
        let activity = if snapshot.last_activity.is_empty() {
            "Activity: none yet".into()
        } else {
            // Menu mnemonics do not interpret received activity as markup.
            format!(
                "Activity: {}",
                single_line(&snapshot.last_activity, 55).replace('&', "&&")
            )
        };
        entry(menu, 0u32, &activity, disabled);
        sep();
        entry(menu, OPEN, "Open Gate MCP", MF_ENABLED);
        SetMenuDefaultItem(menu, OPEN, 0);
        entry(menu, LOG, "Console: bridge activity", MF_ENABLED);
        entry(
            menu,
            CHECK,
            "Check local connection",
            guard(connection_enabled),
        );
        let connection = CreatePopupMenu();
        if !connection.is_null() {
            entry(
                connection,
                COPY,
                "Copy local address",
                guard(is_ready && !snapshot.endpoint.is_empty()),
            );
            entry(connection, 0u32, "Public pairing: see Overview", disabled);
            if AppendMenuW(
                menu,
                MF_POPUP,
                connection as usize,
                wide("MCP connection").as_ptr(),
            ) == 0
            {
                DestroyMenu(connection);
            }
        }
        sep();
        entry(
            menu,
            PAUSE,
            "Pause",
            guard(is_ready) | if snapshot.paused { MF_CHECKED } else { 0 },
        );
        entry(
            menu,
            RO,
            "Read only",
            guard(is_ready) | if snapshot.readonly { MF_CHECKED } else { 0 },
        );
        let settings = CreatePopupMenu();
        if !settings.is_null() {
            entry(settings, PROFILE_SAFE, "Safe (Lockdown)", MF_ENABLED);
            entry(settings, PROFILE_DEV, "Developer preset", MF_ENABLED);
            entry(settings, PROFILE_POWER, "Power User preset", MF_ENABLED);
            AppendMenuW(settings, MF_SEPARATOR, 0, null());
            entry(settings, MODULES, "Modules & permissions...", MF_ENABLED);
            entry(settings, CONTROL, "Bridge controls", MF_ENABLED);
            if AppendMenuW(menu, MF_POPUP, settings as usize, wide("Access & Settings").as_ptr()) == 0 {
                DestroyMenu(settings);
            }
        }
        sep();
        entry(
            menu,
            START,
            "Start bridge",
            guard(is_ready && !snapshot.running),
        );
        entry(menu, STOP, "Stop listener", guard(connection_enabled));
        entry(menu, RESTART, "Restart bridge", guard(connection_enabled));
        entry(menu, EXIT, "Stop all and exit", guard(is_ready));

        let mut point = POINT { x: -1, y: -1 };
        if point.x == -1 && point.y == -1 {
            let who = NOTIFYICONIDENTIFIER {
                cbSize: size_of::<NOTIFYICONIDENTIFIER>() as u32,
                hWnd: w,
                uID: ICON_ID,
                ..Default::default()
            };
            let mut bounds = RECT::default();
            if Shell_NotifyIconGetRect(&who, &mut bounds) >= 0 {
                point = POINT {
                    x: bounds.left + (bounds.right - bounds.left) / 2,
                    y: bounds.top + (bounds.bottom - bounds.top) / 2,
                };
            } else if GetCursorPos(&mut point) == 0 {
                DestroyMenu(menu);
                return 0;
            }
        }
        SetForegroundWindow(w);
        let id = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
            point.x,
            point.y,
            0,
            w,
            null(),
        ) as u32;
        DestroyMenu(menu); // Also destroys the attached submenus.
        PostMessageW(w, WM_NULL, 0, 0);
        if matches!(id, 0 | COPY | PAUSE | RO | START | STOP | RESTART) {
            Shell_NotifyIconW(NIM_SETFOCUS, &notification(w));
        }
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_indigo_bridge_icon_uses_transparent_corners_and_white_glyph() {
        let icon = |glyph| {
            pixels(Badge {
                top: INDIGO_TOP,
                bot: INDIGO_BOT,
                glyph,
                working: false,
                active_dot: true,
            })
        };
        let px = |bitmap: &[u32], x, y: usize| bitmap[(SIZE - 1 - y) * SIZE + x];
        let bridge = icon(Glyph::Bridge);
        assert_eq!(px(&bridge, 0, 0), 0);
        // Deck beam center is white
        assert_eq!(px(&bridge, 16, 18), 0xffffffff);
        // Pause bars & lock body render crisp white
        assert_eq!(px(&icon(Glyph::Pause), 12, 16), 0xffffffff);
        assert_eq!(px(&icon(Glyph::Lock), 16, 19), 0xffffffff);
    }
}

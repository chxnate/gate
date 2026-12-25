//! Lightweight Win32 GDI+ dynamic loader for anti-aliased vector shapes, gradients,
//! icons, toggle switches, and Apple-style grayscale-antialiased Inter typography.
//! Dynamically loads `gdiplus.dll` only when the dashboard UI opens, so headless MCP
//! server processes never map GDI+ or fonts into RAM.
#![allow(unsafe_op_in_unsafe_fn)]

use std::{ffi::c_void, mem::transmute, ptr::null_mut, sync::OnceLock};
use windows_sys::Win32::{
    Foundation::RECT,
    Graphics::Gdi::HDC,
    System::LibraryLoader::{GetProcAddress, LoadLibraryW},
};

static INTER_MEDIUM: &[u8] = include_bytes!("../assets/fonts/Inter-Medium.ttf");
static INTER_SEMIBOLD: &[u8] = include_bytes!("../assets/fonts/Inter-SemiBold.ttf");
static INTER_BOLD: &[u8] = include_bytes!("../assets/fonts/Inter-Bold.ttf");

#[repr(C)]
struct GdiplusStartupInput {
    gdiplus_version: u32,
    debug_event_callback: *const c_void,
    suppress_background_thread: i32,
    suppress_external_codecs: i32,
}

#[repr(C)]
struct GpRectF {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
}

type GpGraphics = c_void;
type GpPath = c_void;
type GpBrush = c_void;
type GpPen = c_void;
type GpFontCollection = c_void;
type GpFontFamily = c_void;
pub(super) type GpFont = c_void;
type GpStringFormat = c_void;

struct Api {
    startup: unsafe extern "system" fn(*mut usize, *const GdiplusStartupInput, *mut c_void) -> i32,
    shutdown: unsafe extern "system" fn(usize),
    create_from_hdc: unsafe extern "system" fn(HDC, *mut *mut GpGraphics) -> i32,
    delete_graphics: unsafe extern "system" fn(*mut GpGraphics) -> i32,
    set_smoothing_mode: unsafe extern "system" fn(*mut GpGraphics, i32) -> i32,
    set_pixel_offset_mode: unsafe extern "system" fn(*mut GpGraphics, i32) -> i32,
    set_text_rendering_hint: unsafe extern "system" fn(*mut GpGraphics, i32) -> i32,
    set_text_contrast: unsafe extern "system" fn(*mut GpGraphics, u32) -> i32,
    create_path: unsafe extern "system" fn(i32, *mut *mut GpPath) -> i32,
    delete_path: unsafe extern "system" fn(*mut GpPath) -> i32,
    add_path_arc: unsafe extern "system" fn(*mut GpPath, f32, f32, f32, f32, f32, f32) -> i32,
    close_path_figure: unsafe extern "system" fn(*mut GpPath) -> i32,
    create_solid_fill: unsafe extern "system" fn(u32, *mut *mut GpBrush) -> i32,
    create_line_brush:
        unsafe extern "system" fn(*const GpRectF, u32, u32, i32, i32, *mut *mut GpBrush) -> i32,
    delete_brush: unsafe extern "system" fn(*mut GpBrush) -> i32,
    create_pen1: unsafe extern "system" fn(u32, f32, i32, *mut *mut GpPen) -> i32,
    delete_pen: unsafe extern "system" fn(*mut GpPen) -> i32,
    fill_path: unsafe extern "system" fn(*mut GpGraphics, *mut GpBrush, *mut GpPath) -> i32,
    draw_path: unsafe extern "system" fn(*mut GpGraphics, *mut GpPen, *mut GpPath) -> i32,
    fill_rect: unsafe extern "system" fn(*mut GpGraphics, *mut GpBrush, f32, f32, f32, f32) -> i32,
    fill_ellipse:
        unsafe extern "system" fn(*mut GpGraphics, *mut GpBrush, f32, f32, f32, f32) -> i32,
    draw_line: unsafe extern "system" fn(*mut GpGraphics, *mut GpPen, f32, f32, f32, f32) -> i32,
    draw_ellipse: unsafe extern "system" fn(*mut GpGraphics, *mut GpPen, f32, f32, f32, f32) -> i32,
    new_private_font_collection: unsafe extern "system" fn(*mut *mut GpFontCollection) -> i32,
    delete_private_font_collection: unsafe extern "system" fn(*mut *mut GpFontCollection) -> i32,
    private_add_memory_font:
        unsafe extern "system" fn(*mut GpFontCollection, *const c_void, i32) -> i32,
    get_font_collection_family_list:
        unsafe extern "system" fn(*mut GpFontCollection, i32, *mut *mut GpFontFamily, *mut i32) -> i32,
    create_font_family_from_name:
        unsafe extern "system" fn(*const u16, *mut GpFontCollection, *mut *mut GpFontFamily) -> i32,
    delete_font_family: unsafe extern "system" fn(*mut GpFontFamily) -> i32,
    create_font:
        unsafe extern "system" fn(*const GpFontFamily, f32, i32, i32, *mut *mut GpFont) -> i32,
    delete_font: unsafe extern "system" fn(*mut GpFont) -> i32,
    create_string_format: unsafe extern "system" fn(i32, u16, *mut *mut GpStringFormat) -> i32,
    delete_string_format: unsafe extern "system" fn(*mut GpStringFormat) -> i32,
    set_string_format_align: unsafe extern "system" fn(*mut GpStringFormat, i32) -> i32,
    set_string_format_line_align: unsafe extern "system" fn(*mut GpStringFormat, i32) -> i32,
    set_string_format_trimming: unsafe extern "system" fn(*mut GpStringFormat, i32) -> i32,
    draw_string: unsafe extern "system" fn(
        *mut GpGraphics,
        *const u16,
        i32,
        *const GpFont,
        *const GpRectF,
        *const GpStringFormat,
        *const GpBrush,
    ) -> i32,
}

#[allow(clippy::missing_transmute_annotations)]
fn api() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let dll: Vec<u16> = "gdiplus.dll".encode_utf16().chain([0]).collect();
        let module = LoadLibraryW(dll.as_ptr());
        if module.is_null() {
            return None;
        }
        macro_rules! load {
            ($name:literal) => {{
                let addr = GetProcAddress(module, concat!($name, "\0").as_ptr())?;
                transmute(addr)
            }};
        }
        Some(Api {
            startup: load!("GdiplusStartup"),
            shutdown: load!("GdiplusShutdown"),
            create_from_hdc: load!("GdipCreateFromHDC"),
            delete_graphics: load!("GdipDeleteGraphics"),
            set_smoothing_mode: load!("GdipSetSmoothingMode"),
            set_pixel_offset_mode: load!("GdipSetPixelOffsetMode"),
            set_text_rendering_hint: load!("GdipSetTextRenderingHint"),
            set_text_contrast: load!("GdipSetTextContrast"),
            create_path: load!("GdipCreatePath"),
            delete_path: load!("GdipDeletePath"),
            add_path_arc: load!("GdipAddPathArc"),
            close_path_figure: load!("GdipClosePathFigure"),
            create_solid_fill: load!("GdipCreateSolidFill"),
            create_line_brush: load!("GdipCreateLineBrushFromRect"),
            delete_brush: load!("GdipDeleteBrush"),
            create_pen1: load!("GdipCreatePen1"),
            delete_pen: load!("GdipDeletePen"),
            fill_path: load!("GdipFillPath"),
            draw_path: load!("GdipDrawPath"),
            fill_rect: load!("GdipFillRectangle"),
            fill_ellipse: load!("GdipFillEllipse"),
            draw_line: load!("GdipDrawLine"),
            draw_ellipse: load!("GdipDrawEllipse"),
            new_private_font_collection: load!("GdipNewPrivateFontCollection"),
            delete_private_font_collection: load!("GdipDeletePrivateFontCollection"),
            private_add_memory_font: load!("GdipPrivateAddMemoryFont"),
            get_font_collection_family_list: load!("GdipGetFontCollectionFamilyList"),
            create_font_family_from_name: load!("GdipCreateFontFamilyFromName"),
            delete_font_family: load!("GdipDeleteFontFamily"),
            create_font: load!("GdipCreateFont"),
            delete_font: load!("GdipDeleteFont"),
            create_string_format: load!("GdipCreateStringFormat"),
            delete_string_format: load!("GdipDeleteStringFormat"),
            set_string_format_align: load!("GdipSetStringFormatAlign"),
            set_string_format_line_align: load!("GdipSetStringFormatLineAlign"),
            set_string_format_trimming: load!("GdipSetStringFormatTrimming"),
            draw_string: load!("GdipDrawString"),
        })
    })
    .as_ref()
}

pub(super) struct GdiPlusGuard {
    token: usize,
}

impl GdiPlusGuard {
    pub(super) unsafe fn start() -> Self {
        let Some(a) = api() else {
            return Self { token: 0 };
        };
        let mut token = 0usize;
        let input = GdiplusStartupInput {
            gdiplus_version: 1,
            debug_event_callback: null_mut(),
            suppress_background_thread: 0,
            suppress_external_codecs: 0,
        };
        let status = (a.startup)(&mut token, &input, null_mut());
        Self {
            token: if status == 0 { token } else { 0 },
        }
    }
}

impl Drop for GdiPlusGuard {
    fn drop(&mut self) {
        if self.token != 0
            && let Some(a) = api()
        {
            unsafe { (a.shutdown)(self.token) };
        }
    }
}

struct EmbeddedFamily {
    collection: *mut GpFontCollection,
    family: *mut GpFontFamily,
}

impl EmbeddedFamily {
    unsafe fn from_bytes(a: &Api, bytes: &[u8]) -> Self {
        let mut collection = null_mut();
        let mut family = null_mut();
        if (a.new_private_font_collection)(&mut collection) == 0 && !collection.is_null() {
            let add_ok =
                (a.private_add_memory_font)(collection, bytes.as_ptr().cast(), bytes.len() as i32)
                    == 0;
            if add_ok {
                let mut found = 0i32;
                let _ = (a.get_font_collection_family_list)(collection, 1, &mut family, &mut found);
            }
        }
        Self { collection, family }
    }
}

impl Drop for EmbeddedFamily {
    fn drop(&mut self) {
        if !self.collection.is_null()
            && let Some(a) = api()
        {
            unsafe {
                let mut col = self.collection;
                let _ = (a.delete_private_font_collection)(&mut col);
            }
        }
    }
}

/// Complete Inter 4.1 (Medium / SemiBold / Bold) + Cascadia Mono GDI+ font set
/// tuned optically for dark-mode legibility at the monitor's exact DPI.
pub(super) struct FontSet {
    _medium_col: Option<EmbeddedFamily>,
    _semibold_col: Option<EmbeddedFamily>,
    _bold_col: Option<EmbeddedFamily>,
    mono_family: *mut GpFontFamily,
    pub(super) micro: *mut GpFont,
    pub(super) small: *mut GpFont,
    pub(super) normal: *mut GpFont,
    pub(super) medium: *mut GpFont,
    pub(super) heading: *mut GpFont,
    pub(super) title: *mut GpFont,
    pub(super) mono: *mut GpFont,
}

impl FontSet {
    unsafe fn create_gp_font(
        a: &Api,
        family: *const GpFontFamily,
        px: f32,
        prefer_bold: bool,
    ) -> *mut GpFont {
        if family.is_null() {
            return null_mut();
        }
        let mut font = null_mut();
        let (first, second) = if prefer_bold { (1, 0) } else { (0, 1) };
        // UnitPixel = 2
        if (a.create_font)(family, px, first, 2, &mut font) == 0 && !font.is_null() {
            return font;
        }
        if (a.create_font)(family, px, second, 2, &mut font) == 0 && !font.is_null() {
            return font;
        }
        null_mut()
    }

    unsafe fn named_family(a: &Api, name: &str) -> *mut GpFontFamily {
        let w: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let mut fam = null_mut();
        if (a.create_font_family_from_name)(w.as_ptr(), null_mut(), &mut fam) == 0 && !fam.is_null()
        {
            fam
        } else {
            null_mut()
        }
    }

    pub(super) unsafe fn for_dpi(dpi: i32) -> Self {
        let Some(a) = api() else {
            return Self {
                _medium_col: None,
                _semibold_col: None,
                _bold_col: None,
                mono_family: null_mut(),
                micro: null_mut(),
                small: null_mut(),
                normal: null_mut(),
                medium: null_mut(),
                heading: null_mut(),
                title: null_mut(),
                mono: null_mut(),
            };
        };
        let scale = dpi as f32 / 96.0;
        let medium_col = EmbeddedFamily::from_bytes(a, INTER_MEDIUM);
        let semibold_col = EmbeddedFamily::from_bytes(a, INTER_SEMIBOLD);
        let bold_col = EmbeddedFamily::from_bytes(a, INTER_BOLD);

        let mut mono_family = Self::named_family(a, "Cascadia Mono");
        if mono_family.is_null() {
            mono_family = Self::named_family(a, "Consolas");
        }

        let med = medium_col.family;
        let semi = if !semibold_col.family.is_null() {
            semibold_col.family
        } else {
            med
        };
        let bold = if !bold_col.family.is_null() {
            bold_col.family
        } else {
            semi
        };

        Self {
            micro: Self::create_gp_font(a, semi, 11.5 * scale, false),
            small: Self::create_gp_font(a, semi, 13.25 * scale, false),
            normal: Self::create_gp_font(a, med, 14.25 * scale, false),
            medium: Self::create_gp_font(a, semi, 14.75 * scale, false),
            heading: Self::create_gp_font(a, bold, 17.5 * scale, true),
            title: Self::create_gp_font(a, bold, 27.5 * scale, true),
            mono: Self::create_gp_font(a, mono_family, 13.0 * scale, false),
            _medium_col: Some(medium_col),
            _semibold_col: Some(semibold_col),
            _bold_col: Some(bold_col),
            mono_family,
        }
    }
}

impl Drop for FontSet {
    fn drop(&mut self) {
        if let Some(a) = api() {
            unsafe {
                for f in [
                    self.micro,
                    self.small,
                    self.normal,
                    self.medium,
                    self.heading,
                    self.title,
                    self.mono,
                ] {
                    if !f.is_null() {
                        let _ = (a.delete_font)(f);
                    }
                }
                if !self.mono_family.is_null() {
                    let _ = (a.delete_font_family)(self.mono_family);
                }
            }
        }
    }
}

/// Text alignment & wrapping options for Apple-style GDI+ grayscale text rendering.
#[derive(Clone, Copy)]
pub(super) struct TextAlign {
    pub(super) h: i32, // 0 = Near (Left), 1 = Center, 2 = Far (Right)
    pub(super) v: i32, // 0 = Near (Top), 1 = Center, 2 = Far (Bottom)
    pub(super) wrap: bool,
}

pub(super) const ALIGN_LEFT: TextAlign = TextAlign {
    h: 0,
    v: 1,
    wrap: false,
};
pub(super) const ALIGN_CENTER: TextAlign = TextAlign {
    h: 1,
    v: 1,
    wrap: false,
};
pub(super) const ALIGN_RIGHT: TextAlign = TextAlign {
    h: 2,
    v: 1,
    wrap: false,
};
pub(super) const ALIGN_WRAP: TextAlign = TextAlign {
    h: 0,
    v: 0,
    wrap: true,
};

/// Convert `0xRRGGBB` + alpha (`0..=255`) into GDI+ `0xAARRGGBB`.
#[inline]
pub(super) const fn argb(rgb: u32, alpha: u8) -> u32 {
    ((alpha as u32) << 24) | (rgb & 0x00ff_ffff)
}

/// Convert `0xRRGGBB` into Win32 COLORREF (`0x00BBGGRR`).
#[inline]
pub(super) const fn bgr(rgb: u32) -> u32 {
    ((rgb & 0xff) << 16) | (rgb & 0xff00) | ((rgb >> 16) & 0xff)
}

pub(super) struct Canvas {
    api: Option<&'static Api>,
    g: *mut GpGraphics,
}

impl Canvas {
    pub(super) unsafe fn new(dc: HDC) -> Self {
        let a = api();
        let mut g = null_mut();
        if let Some(a) = a
            && (a.create_from_hdc)(dc, &mut g) == 0
            && !g.is_null()
        {
            // SmoothingModeHighQuality = 4, PixelOffsetModeHighQuality = 4
            // TextRenderingHintAntiAliasGridFit = 3 + TextContrast 0 (full, solid Apple dark-mode stems, zero RGB ClearType fringing)
            (a.set_smoothing_mode)(g, 4);
            (a.set_pixel_offset_mode)(g, 4);
            (a.set_text_rendering_hint)(g, 3);
            (a.set_text_contrast)(g, 0);
        }
        Self { api: a, g }
    }

    unsafe fn rounded_path(&self, a: &Api, r: RECT, radius: f32) -> *mut GpPath {
        let mut path = null_mut();
        if (a.create_path)(0, &mut path) != 0 || path.is_null() {
            return null_mut();
        }
        let x = r.left as f32;
        let y = r.top as f32;
        let w = (r.right - r.left).max(1) as f32;
        let h = (r.bottom - r.top).max(1) as f32;
        let rad = radius.min(w * 0.5).min(h * 0.5).max(0.5);
        let d = rad * 2.0;
        (a.add_path_arc)(path, x, y, d, d, 180.0, 90.0);
        (a.add_path_arc)(path, x + w - d, y, d, d, 270.0, 90.0);
        (a.add_path_arc)(path, x + w - d, y + h - d, d, d, 0.0, 90.0);
        (a.add_path_arc)(path, x, y + h - d, d, d, 90.0, 90.0);
        (a.close_path_figure)(path);
        path
    }

    pub(super) unsafe fn fill_rect(&self, r: RECT, color: u32) {
        let Some(a) = self.api else { return };
        if self.g.is_null() {
            return;
        }
        let mut brush = null_mut();
        if (a.create_solid_fill)(argb(color, 255), &mut brush) == 0 && !brush.is_null() {
            (a.fill_rect)(
                self.g,
                brush,
                r.left as f32,
                r.top as f32,
                (r.right - r.left) as f32,
                (r.bottom - r.top) as f32,
            );
            (a.delete_brush)(brush);
        }
    }

    pub(super) unsafe fn line_h(&self, x: i32, y: i32, w: i32, color: u32, alpha: u8) {
        let Some(a) = self.api else { return };
        if self.g.is_null() || w <= 0 {
            return;
        }
        let mut pen = null_mut();
        if (a.create_pen1)(argb(color, alpha), 1.0, 2, &mut pen) == 0 && !pen.is_null() {
            (a.draw_line)(self.g, pen, x as f32, y as f32, (x + w) as f32, y as f32);
            (a.delete_pen)(pen);
        }
    }

    pub(super) unsafe fn line_v(&self, x: i32, y: i32, h: i32, color: u32, alpha: u8) {
        let Some(a) = self.api else { return };
        if self.g.is_null() || h <= 0 {
            return;
        }
        let mut pen = null_mut();
        if (a.create_pen1)(argb(color, alpha), 1.0, 2, &mut pen) == 0 && !pen.is_null() {
            (a.draw_line)(self.g, pen, x as f32, y as f32, x as f32, (y + h) as f32);
            (a.delete_pen)(pen);
        }
    }

    pub(super) unsafe fn rounded_box(
        &self,
        r: RECT,
        radius: f32,
        fill: Option<u32>,
        border: Option<(u32, u8, f32)>,
    ) {
        let Some(a) = self.api else { return };
        if self.g.is_null() || r.right <= r.left || r.bottom <= r.top {
            return;
        }
        let path = self.rounded_path(a, r, radius);
        if path.is_null() {
            return;
        }
        if let Some(bg) = fill {
            let mut brush = null_mut();
            if (a.create_solid_fill)(argb(bg, 255), &mut brush) == 0 && !brush.is_null() {
                (a.fill_path)(self.g, brush, path);
                (a.delete_brush)(brush);
            }
        }
        if let Some((col, alpha, width)) = border {
            let mut pen = null_mut();
            if (a.create_pen1)(argb(col, alpha), width, 2, &mut pen) == 0 && !pen.is_null() {
                (a.draw_path)(self.g, pen, path);
                (a.delete_pen)(pen);
            }
        }
        (a.delete_path)(path);
    }

    pub(super) unsafe fn rounded_box_alpha(
        &self,
        r: RECT,
        radius: f32,
        fill: u32,
        alpha: u8,
        border: Option<(u32, u8)>,
    ) {
        let Some(a) = self.api else { return };
        if self.g.is_null() || r.right <= r.left || r.bottom <= r.top {
            return;
        }
        let path = self.rounded_path(a, r, radius);
        if path.is_null() {
            return;
        }
        let mut brush = null_mut();
        if (a.create_solid_fill)(argb(fill, alpha), &mut brush) == 0 && !brush.is_null() {
            (a.fill_path)(self.g, brush, path);
            (a.delete_brush)(brush);
        }
        if let Some((col, ba)) = border {
            let mut pen = null_mut();
            if (a.create_pen1)(argb(col, ba), 1.0, 2, &mut pen) == 0 && !pen.is_null() {
                (a.draw_path)(self.g, pen, path);
                (a.delete_pen)(pen);
            }
        }
        (a.delete_path)(path);
    }

    pub(super) unsafe fn gradient_box(
        &self,
        r: RECT,
        radius: f32,
        start: (u32, u8),
        end: (u32, u8),
        border: Option<(u32, u8)>,
    ) {
        let Some(a) = self.api else { return };
        if self.g.is_null() || r.right <= r.left || r.bottom <= r.top {
            return;
        }
        let path = self.rounded_path(a, r, radius);
        if path.is_null() {
            return;
        }
        let rect_f = GpRectF {
            x: r.left as f32,
            y: r.top as f32,
            w: (r.right - r.left).max(1) as f32,
            h: (r.bottom - r.top).max(1) as f32,
        };
        let mut brush = null_mut();
        if (a.create_line_brush)(
            &rect_f,
            argb(start.0, start.1),
            argb(end.0, end.1),
            2,
            3,
            &mut brush,
        ) == 0
            && !brush.is_null()
        {
            (a.fill_path)(self.g, brush, path);
            (a.delete_brush)(brush);
        }
        if let Some((col, ba)) = border {
            let mut pen = null_mut();
            if (a.create_pen1)(argb(col, ba), 1.0, 2, &mut pen) == 0 && !pen.is_null() {
                (a.draw_path)(self.g, pen, path);
                (a.delete_pen)(pen);
            }
        }
        (a.delete_path)(path);
    }

    pub(super) unsafe fn circle(&self, cx: f32, cy: f32, r: f32, color: u32, alpha: u8) {
        let Some(a) = self.api else { return };
        if self.g.is_null() {
            return;
        }
        let mut brush = null_mut();
        if (a.create_solid_fill)(argb(color, alpha), &mut brush) == 0 && !brush.is_null() {
            (a.fill_ellipse)(self.g, brush, cx - r, cy - r, r * 2.0, r * 2.0);
            (a.delete_brush)(brush);
        }
    }

    pub(super) unsafe fn toggle_switch(
        &self,
        r: RECT,
        on: bool,
        hovered: bool,
        colors: (u32, u32, u32),
    ) {
        let (accent, off_bg, knob) = colors;
        let h = (r.bottom - r.top).max(16) as f32;
        let w = (r.right - r.left).max(28) as f32;
        let rad = h * 0.5;
        if on {
            self.rounded_box(r, rad, Some(accent), None);
        } else {
            let border = if hovered { 0x5c648a } else { 0x383f5e };
            self.rounded_box(r, rad, Some(off_bg), Some((border, 255, 1.2)));
        }
        let knob_r = (h * 0.34).max(4.5);
        let cx = if on {
            r.left as f32 + w - rad
        } else {
            r.left as f32 + rad
        };
        let cy = r.top as f32 + rad;
        self.circle(cx, cy, knob_r, knob, 255);
    }

    pub(super) unsafe fn brand_bridge_glyph(&self, cx: f32, cy: f32, scale: f32, color: u32) {
        let Some(a) = self.api else { return };
        if self.g.is_null() {
            return;
        }
        let mut pen = null_mut();
        if (a.create_pen1)(argb(color, 255), (2.2 * scale).max(1.4), 2, &mut pen) != 0
            || pen.is_null()
        {
            return;
        }
        let s = scale;
        (a.draw_line)(self.g, pen, cx - 9.0 * s, cy + 3.0 * s, cx + 9.0 * s, cy + 3.0 * s);
        (a.draw_line)(self.g, pen, cx - 6.0 * s, cy - 3.5 * s, cx - 6.0 * s, cy + 8.0 * s);
        (a.draw_line)(self.g, pen, cx + 6.0 * s, cy - 3.5 * s, cx + 6.0 * s, cy + 8.0 * s);
        (a.draw_line)(self.g, pen, cx - 6.0 * s, cy - 3.5 * s, cx, cy - 7.5 * s);
        (a.draw_line)(self.g, pen, cx, cy - 7.5 * s, cx + 6.0 * s, cy - 3.5 * s);
        self.circle(cx - 6.0 * s, cy - 4.0 * s, 2.2 * s, color, 255);
        self.circle(cx + 6.0 * s, cy - 4.0 * s, 2.2 * s, color, 255);
        (a.delete_pen)(pen);
    }

    pub(super) unsafe fn nav_icon(&self, tab: usize, cx: f32, cy: f32, scale: f32, color: u32) {
        let Some(a) = self.api else { return };
        if self.g.is_null() {
            return;
        }
        let s = scale;
        let mut pen = null_mut();
        if (a.create_pen1)(argb(color, 255), (1.6 * s).max(1.2), 2, &mut pen) != 0 || pen.is_null()
        {
            return;
        }
        match tab {
            0 => {
                (a.draw_line)(self.g, pen, cx - 7.0 * s, cy - 1.0 * s, cx, cy - 7.0 * s);
                (a.draw_line)(self.g, pen, cx, cy - 7.0 * s, cx + 7.0 * s, cy - 1.0 * s);
                (a.draw_line)(self.g, pen, cx - 5.0 * s, cy - 2.0 * s, cx - 5.0 * s, cy + 6.0 * s);
                (a.draw_line)(self.g, pen, cx + 5.0 * s, cy - 2.0 * s, cx + 5.0 * s, cy + 6.0 * s);
                (a.draw_line)(self.g, pen, cx - 5.0 * s, cy + 6.0 * s, cx + 5.0 * s, cy + 6.0 * s);
            }
            1 => {
                (a.draw_line)(self.g, pen, cx, cy - 7.0 * s, cx + 6.5 * s, cy - 4.5 * s);
                (a.draw_line)(self.g, pen, cx, cy - 7.0 * s, cx - 6.5 * s, cy - 4.5 * s);
                (a.draw_line)(self.g, pen, cx - 6.5 * s, cy - 4.5 * s, cx - 5.5 * s, cy + 2.0 * s);
                (a.draw_line)(self.g, pen, cx + 6.5 * s, cy - 4.5 * s, cx + 5.5 * s, cy + 2.0 * s);
                (a.draw_line)(self.g, pen, cx - 5.5 * s, cy + 2.0 * s, cx, cy + 7.0 * s);
                (a.draw_line)(self.g, pen, cx + 5.5 * s, cy + 2.0 * s, cx, cy + 7.0 * s);
            }
            2 => {
                (a.draw_line)(self.g, pen, cx - 7.5 * s, cy + 1.0 * s, cx - 3.5 * s, cy + 1.0 * s);
                (a.draw_line)(self.g, pen, cx - 3.5 * s, cy + 1.0 * s, cx - 1.0 * s, cy - 5.5 * s);
                (a.draw_line)(self.g, pen, cx - 1.0 * s, cy - 5.5 * s, cx + 2.0 * s, cy + 5.5 * s);
                (a.draw_line)(self.g, pen, cx + 2.0 * s, cy + 5.5 * s, cx + 4.5 * s, cy + 1.0 * s);
                (a.draw_line)(self.g, pen, cx + 4.5 * s, cy + 1.0 * s, cx + 7.5 * s, cy + 1.0 * s);
            }
            _ => {
                (a.draw_ellipse)(self.g, pen, cx - 5.5 * s, cy - 5.5 * s, 11.0 * s, 11.0 * s);
                self.circle(cx, cy, 2.2 * s, color, 255);
            }
        }
        (a.delete_pen)(pen);
    }

    pub(super) unsafe fn text(
        &self,
        r: RECT,
        s: &str,
        font: *const GpFont,
        color: u32,
        align: TextAlign,
    ) {
        let Some(a) = self.api else { return };
        if self.g.is_null() || font.is_null() || s.is_empty() {
            return;
        }
        let mut fmt = null_mut();
        // StringFormatFlagsNoWrap = 0x1000
        let flags = if align.wrap { 0 } else { 0x1000 };
        if (a.create_string_format)(flags, 0, &mut fmt) != 0 || fmt.is_null() {
            return;
        }
        (a.set_string_format_align)(fmt, align.h);
        (a.set_string_format_line_align)(fmt, align.v);
        // StringTrimmingEllipsisCharacter = 3
        (a.set_string_format_trimming)(fmt, 3);

        let mut brush = null_mut();
        if (a.create_solid_fill)(argb(color, 255), &mut brush) == 0 && !brush.is_null() {
            let wide: Vec<u16> = s.encode_utf16().collect();
            let rect_f = GpRectF {
                x: r.left as f32,
                y: r.top as f32,
                w: (r.right - r.left).max(1) as f32,
                h: (r.bottom - r.top).max(1) as f32,
            };
            let _ = (a.draw_string)(
                self.g,
                wide.as_ptr(),
                wide.len() as i32,
                font,
                &rect_f,
                fmt,
                brush,
            );
            (a.delete_brush)(brush);
        }
        (a.delete_string_format)(fmt);
    }
}

impl Drop for Canvas {
    fn drop(&mut self) {
        if !self.g.is_null()
            && let Some(a) = self.api
        {
            unsafe { (a.delete_graphics)(self.g) };
        }
    }
}

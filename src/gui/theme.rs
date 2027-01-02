use eframe::egui::{self, Color32, CornerRadius, Stroke, Vec2};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};


pub(super) static LIGHT_THEME: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy)]
pub(super) struct Palette {
    pub(super) bg_canvas: Color32,
    pub(super) bg_sidebar: Color32,
    pub(super) bg_card: Color32,
    pub(super) bg_card_alt: Color32,
    pub(super) bg_input: Color32,
    pub(super) bg_btn_sec: Color32,
    pub(super) border: Color32,
    pub(super) border_control: Color32,
    pub(super) text_primary: Color32,
    pub(super) text_muted: Color32,
    pub(super) accent: Color32,
    pub(super) accent_text: Color32,
    pub(super) accent_violet: Color32,
    pub(super) accent_fg: Color32,
    pub(super) emerald: Color32,
    pub(super) amber: Color32,
    pub(super) red: Color32,
    pub(super) red_bg: Color32,
    pub(super) slate_off: Color32,
    pub(super) card_selected: Color32,
    pub(super) hover_btn: Color32,
    pub(super) active_btn: Color32,
}

impl Palette {
    pub(super) const fn dark() -> Self {
        // Midnight Slate & Sky Dark Tokens (matched to design/mockup-accounts.jpg)
        Self {
            bg_canvas: Color32::from_rgb(13, 17, 25),        // #0D1119
            bg_sidebar: Color32::from_rgb(16, 21, 31),       // #10151F
            bg_card: Color32::from_rgb(22, 29, 41),          // #161D29
            bg_card_alt: Color32::from_rgb(28, 37, 52),      // #1C2534
            bg_input: Color32::from_rgb(17, 23, 34),         // #111722
            bg_btn_sec: Color32::from_rgb(28, 37, 52),       // #1C2534
            border: Color32::from_rgb(38, 49, 68),           // #263144
            border_control: Color32::from_rgb(53, 68, 92),   // #35445C
            text_primary: Color32::from_rgb(241, 245, 249),  // #F1F5F9
            text_muted: Color32::from_rgb(148, 163, 184),    // #94A3B8
            accent: Color32::from_rgb(14, 165, 233),         // #0EA5E9 Sky
            accent_text: Color32::from_rgb(56, 189, 248),    // #38BDF8 Sky-400
            accent_violet: Color32::from_rgb(20, 184, 166),  // #14B8A6 Teal
            accent_fg: Color32::from_rgb(255, 255, 255),     // #FFFFFF
            emerald: Color32::from_rgb(34, 197, 139),        // #22C58B
            amber: Color32::from_rgb(245, 158, 11),          // #F59E0B
            red: Color32::from_rgb(239, 68, 68),             // #EF4444
            red_bg: Color32::from_rgb(185, 28, 28),          // #B91C1C
            slate_off: Color32::from_rgb(51, 65, 85),        // #334155
            card_selected: Color32::from_rgb(21, 39, 61),    // #15273D
            hover_btn: Color32::from_rgb(36, 48, 66),        // #243042
            active_btn: Color32::from_rgb(45, 60, 82),       // #2D3C52
        }
    }

    pub(super) const fn light() -> Self {
        // Dropbox Warm-Stone & Paper Light Tokens
        Self {
            bg_canvas: Color32::from_rgb(255, 255, 255),     // #FFFFFF
            bg_sidebar: Color32::from_rgb(247, 245, 242),    // #F7F5F2 Warm Stone
            bg_card: Color32::from_rgb(255, 255, 255),       // #FFFFFF
            bg_card_alt: Color32::from_rgb(247, 245, 242),   // #F7F5F2
            bg_input: Color32::from_rgb(247, 245, 242),      // #F7F5F2
            bg_btn_sec: Color32::from_rgb(255, 255, 255),    // #FFFFFF Outlined
            border: Color32::from_rgb(231, 229, 224),        // #E7E5E0
            border_control: Color32::from_rgb(214, 211, 205),// #D6D3CD
            text_primary: Color32::from_rgb(30, 25, 25),     // #1E1919 Dropbox Ink
            text_muted: Color32::from_rgb(107, 102, 98),     // #6B6662
            accent: Color32::from_rgb(0, 97, 255),           // #0061FF Dropbox Blue
            accent_text: Color32::from_rgb(0, 82, 217),      // #0052D9
            accent_violet: Color32::from_rgb(0, 128, 96),    // #008060
            accent_fg: Color32::from_rgb(255, 255, 255),     // #FFFFFF
            emerald: Color32::from_rgb(10, 135, 84),         // #0A8754
            amber: Color32::from_rgb(180, 83, 9),            // #B45309
            red: Color32::from_rgb(217, 45, 32),             // #D92D20
            red_bg: Color32::from_rgb(185, 28, 28),          // #B91C1C
            slate_off: Color32::from_rgb(214, 211, 205),     // #D6D3CD
            card_selected: Color32::from_rgb(238, 244, 255), // #EEF4FF
            hover_btn: Color32::from_rgb(242, 239, 235),
            active_btn: Color32::from_rgb(231, 227, 221),
        }
    }
}

#[inline]
pub(super) fn pal() -> Palette {
    if LIGHT_THEME.load(Ordering::Relaxed) {
        Palette::light()
    } else {
        Palette::dark()
    }
}

/// Detects whether the host OS currently prefers a light desktop theme.
pub(super) fn detect_system_light_mode() -> bool {
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("CRYPTBOX_HOME").is_some() {
            return false;
        }
        if let Ok(out) = Command::new("gsettings")
            .args(["get", "org.gnome.desktop.interface", "color-scheme"])
            .output()
            && out.status.success()
        {
            let s = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            if s.contains("prefer-dark") {
                return false;
            }
            if s.contains("prefer-light") || s.contains("default") {
                return true;
            }
        }
        if let Ok(out) = Command::new("gsettings")
            .args(["get", "org.gnome.desktop.interface", "gtk-theme"])
            .output()
            && out.status.success()
        {
            let s = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            return !s.contains("dark");
        }
        true
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(out) = Command::new("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                "/v",
                "AppsUseLightTheme",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            && out.status.success()
        {
            let s = String::from_utf8_lossy(&out.stdout);
            return s.contains("0x1");
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("defaults")
            .args(["read", "-g", "AppleInterfaceStyle"])
            .output()
        {
            let s = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            return !s.contains("dark");
        }
        true
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        false
    }
}

pub(super) fn resolve_light_mode(theme_mode: &str, legacy_light: bool) -> bool {
    match theme_mode {
        "light" => true,
        "dark" => false,
        _ => legacy_light || detect_system_light_mode(),
    }
}

// Typography & spacing design tokens
pub(super) const TYPE_H1: f32 = 24.0;
pub(super) const TYPE_H2: f32 = 16.5;
pub(super) const TYPE_BODY: f32 = 14.5;
pub(super) const TYPE_SM: f32 = 13.0;
pub(super) const TYPE_CAPTION: f32 = 12.0;

pub(super) const SPACE_XS: f32 = 4.0;
pub(super) const SPACE_SM: f32 = 8.0;
pub(super) const SPACE_MD: f32 = 16.0;
pub(super) const SPACE_LG: f32 = 24.0;

pub(super) fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "instrument_sans_regular".to_owned(),
        egui::FontData::from_static(include_bytes!(
            "../../assets/fonts/InstrumentSans-Regular.ttf"
        ))
        .into(),
    );
    fonts.font_data.insert(
        "instrument_sans_bold".to_owned(),
        egui::FontData::from_static(include_bytes!(
            "../../assets/fonts/InstrumentSans-Bold.ttf"
        ))
        .into(),
    );
    fonts.font_data.insert(
        "geist_mono_regular".to_owned(),
        egui::FontData::from_static(include_bytes!("../../assets/fonts/GeistMono-Regular.ttf"))
            .into(),
    );

    if let Some(prop) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
        prop.insert(0, "instrument_sans_regular".to_owned());
    }
    if let Some(mono) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
        mono.insert(0, "geist_mono_regular".to_owned());
    }

    let mut bold_family = vec![
        "instrument_sans_bold".to_owned(),
        "instrument_sans_regular".to_owned(),
    ];
    if let Some(prop) = fonts.families.get(&egui::FontFamily::Proportional) {
        for name in prop {
            if name != "instrument_sans_regular" {
                bold_family.push(name.clone());
            }
        }
    }
    fonts
        .families
        .insert(egui::FontFamily::Name("Bold".into()), bold_family);

    ctx.set_fonts(fonts);
}

#[inline]
pub(super) fn bold_font(size: f32) -> egui::FontId {
    egui::FontId::new(size, egui::FontFamily::Name("Bold".into()))
}

#[inline]
pub(super) fn bold_text(text: impl Into<String>, size: f32, color: Color32) -> egui::RichText {
    egui::RichText::new(text).font(bold_font(size)).color(color)
}

pub(super) fn plural(n: usize, singular: &str, plural_word: &str) -> String {
    if n == 1 {
        format!("{n} {singular}")
    } else {
        format!("{n} {plural_word}")
    }
}

pub(super) const POOL_COLORS: &[Color32] = &[
    Color32::from_rgb(14, 165, 233),  // Sky
    Color32::from_rgb(16, 185, 129),  // Emerald
    Color32::from_rgb(20, 184, 166),  // Teal
    Color32::from_rgb(245, 158, 11),  // Amber
    Color32::from_rgb(244, 63, 94),   // Rose
    Color32::from_rgb(139, 92, 246),  // Soft Violet
];

pub(super) fn apply_theme(ctx: &egui::Context, light_mode: bool) {
    LIGHT_THEME.store(light_mode, Ordering::Relaxed);
    let p = pal();
    let mut visuals = if light_mode {
        egui::Visuals::light()
    } else {
        egui::Visuals::dark()
    };
    visuals.panel_fill = p.bg_canvas;
    visuals.window_fill = p.bg_card;
    visuals.extreme_bg_color = p.bg_input;
    visuals.faint_bg_color = p.bg_card_alt;
    visuals.override_text_color = Some(p.text_primary);
    visuals.window_stroke = Stroke::new(1.0, p.border);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), 52);
    visuals.selection.stroke = Stroke::new(1.0, p.accent);

    visuals.widgets.noninteractive.bg_fill = p.bg_card;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text_primary);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = p.bg_btn_sec;
    visuals.widgets.inactive.weak_bg_fill = p.bg_btn_sec;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border_control);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text_primary);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    visuals.widgets.hovered.bg_fill = p.hover_btn;
    visuals.widgets.hovered.weak_bg_fill = p.hover_btn;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, p.accent);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text_primary);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(10);

    visuals.widgets.active.bg_fill = p.active_btn;
    visuals.widgets.active.weak_bg_fill = p.active_btn;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, p.text_primary);
    visuals.widgets.active.corner_radius = CornerRadius::same(10);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.global_style()).clone();
    style.spacing.item_spacing = Vec2::new(10.0, 8.0);
    style.spacing.button_padding = Vec2::new(14.0, 8.0);
    style.spacing.text_edit_width = 280.0;
    style.spacing.scroll = egui::style::ScrollStyle::floating();
    style.spacing.scroll.bar_width = 6.0;
    style.spacing.scroll.floating_width = 5.0;
    ctx.set_global_style(style);
}


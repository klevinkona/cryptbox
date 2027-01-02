use super::theme::*;
use super::Tab;
use chrono::{DateTime, Utc};
use eframe::egui::{self, Color32, CornerRadius, Margin, Pos2, Rect, RichText, Stroke, StrokeKind, Vec2};

pub(super) fn load_window_icon() -> Option<egui::IconData> {
    Some(egui::IconData {
        rgba: crate::tray::render_app_icon_rgba_sized(64),
        width: 64,
        height: 64,
    })
}


pub(super) fn full_card<R>(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui) -> R) -> egui::InnerResponse<R> {
    let target = (ui.available_width() - 6.0).max(240.0);
    card_frame().show(ui, |ui| {
        ui.set_width((target - 42.0).max(200.0));
        add_contents(ui)
    })
}

pub(super) fn full_mini_card<R>(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui) -> R) -> egui::InnerResponse<R> {
    let target = (ui.available_width() - 6.0).max(220.0);
    mini_card_frame().show(ui, |ui| {
        ui.set_width((target - 30.0).max(180.0));
        add_contents(ui)
    })
}

/// Single clean closed outer cloud polygon (zero interior intersecting lines on any background).
pub(super) fn cloud_contour_points(center: Pos2, scale: f32) -> Vec<Pos2> {
    let mut pts = Vec::with_capacity(32);
    let push_arc = |pts: &mut Vec<Pos2>, cx: f32, cy: f32, r: f32, start_deg: f32, end_deg: f32, steps: usize| {
        for i in 0..=steps {
            let deg = start_deg + (end_deg - start_deg) * (i as f32 / steps as f32);
            let rad = deg.to_radians();
            pts.push(Pos2::new(
                center.x + (cx + rad.cos() * r) * scale,
                center.y + (cy + rad.sin() * r) * scale,
            ));
        }
    };
    // Left lobe -> Top crown -> Right lobe -> Flat bottom baseline
    push_arc(&mut pts, -0.44, 0.12, 0.22, 95.0, 270.0, 8);
    push_arc(&mut pts, -0.05, -0.08, 0.34, 185.0, 355.0, 10);
    push_arc(&mut pts, 0.40, 0.13, 0.21, 245.0, 450.0, 8);
    pts
}

pub(super) fn paint_search_icon(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(14.0), egui::Sense::hover());
    let p = ui.painter();
    let c = Pos2::new(rect.left() + 5.8, rect.top() + 5.8);
    let st = Stroke::new(1.5, color);
    p.circle_stroke(c, 4.1, st);
    p.line_segment(
        [
            Pos2::new(c.x + 3.0, c.y + 3.0),
            Pos2::new(rect.right() - 1.4, rect.bottom() - 1.4),
        ],
        st,
    );
}

pub(super) fn paint_padlock_icon(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(16.0), egui::Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    let st = Stroke::new(1.45, color);
    let mut shackle = Vec::with_capacity(14);
    let arch_c = Pos2::new(c.x, c.y - 2.6);
    for i in 0..=10 {
        let rad = (180.0 + 18.0 * i as f32).to_radians();
        shackle.push(Pos2::new(arch_c.x + rad.cos() * 3.2, arch_c.y + rad.sin() * 3.4));
    }
    p.add(egui::Shape::line(shackle, st));
    let body = Rect::from_center_size(Pos2::new(c.x, c.y + 2.4), Vec2::new(10.5, 7.6));
    p.rect_stroke(body, CornerRadius::same(2), st, StrokeKind::Inside);
    p.circle_filled(Pos2::new(c.x, c.y + 2.3), 1.15, color);
}

pub(super) fn paint_up_icon(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(14.0), egui::Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    let st = Stroke::new(1.6, color);
    p.line_segment([Pos2::new(c.x, rect.bottom() - 2.2), Pos2::new(c.x, rect.top() + 2.6)], st);
    p.add(egui::Shape::line(
        vec![
            Pos2::new(c.x - 3.6, rect.top() + 6.0),
            Pos2::new(c.x, rect.top() + 2.4),
            Pos2::new(c.x + 3.6, rect.top() + 6.0),
        ],
        st,
    ));
}

pub(super) fn paint_folder_icon(ui: &mut egui::Ui, size: f32, color: Color32, cloud_only: bool) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    let p = ui.painter();
    let s = size / 24.0;
    let l = rect.left() + 2.0 * s;
    let r = rect.right() - 2.0 * s;
    let top_tab = rect.top() + 4.5 * s;
    let shoulder = rect.top() + 7.8 * s;
    let bot = rect.bottom() - 4.0 * s;
    let tab_r = l + 7.5 * s;
    let tab_drop = l + 10.0 * s;

    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 34);
    p.rect_filled(
        Rect::from_min_max(Pos2::new(l, top_tab), Pos2::new(tab_r + 1.2 * s, shoulder + 0.5 * s)),
        CornerRadius::same((2.0 * s).max(1.0) as u8),
        fill,
    );
    p.rect_filled(
        Rect::from_min_max(Pos2::new(l, shoulder), Pos2::new(r, bot)),
        CornerRadius::same((2.0 * s).max(1.0) as u8),
        fill,
    );
    let outline = vec![
        Pos2::new(l, bot),
        Pos2::new(l, top_tab),
        Pos2::new(tab_r, top_tab),
        Pos2::new(tab_drop, shoulder),
        Pos2::new(r, shoulder),
        Pos2::new(r, bot),
    ];
    p.add(egui::Shape::closed_line(outline, Stroke::new((1.5 * s).clamp(1.25, 2.0), color)));
    if cloud_only {
        let dot_c = Pos2::new(r - 3.6 * s, bot - 3.6 * s);
        p.circle_filled(dot_c, (2.6 * s).max(2.0), pal().bg_card);
        p.circle_filled(dot_c, (1.8 * s).max(1.5), pal().accent);
    }
}

pub(super) fn paint_rich_file_icon(ui: &mut egui::Ui, filename: &str, size: f32) {
    let ext = filename.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let color = match ext.as_str() {
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "heic" => pal().emerald,
        "pdf" => pal().red,
        "mp4" | "mov" | "mkv" | "webm" => pal().amber,
        "zip" | "tar" | "gz" | "7z" | "rar" | "cbshare" => Color32::from_rgb(139, 92, 246),
        "doc" | "docx" | "txt" | "md" | "rtf" => pal().accent,
        _ => pal().text_muted,
    };
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    let p = ui.painter();
    let s = size / 24.0;
    let l = rect.left() + 4.5 * s;
    let r = rect.right() - 4.5 * s;
    let t = rect.top() + 2.5 * s;
    let b = rect.bottom() - 2.5 * s;
    let fold = 5.0 * s;

    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 26);
    p.rect_filled(
        Rect::from_min_max(Pos2::new(l, t + fold * 0.4), Pos2::new(r, b)),
        CornerRadius::same((2.0 * s).max(1.0) as u8),
        fill,
    );
    let outline = vec![
        Pos2::new(l, b),
        Pos2::new(l, t),
        Pos2::new(r - fold, t),
        Pos2::new(r, t + fold),
        Pos2::new(r, b),
    ];
    let st = Stroke::new((1.45 * s).clamp(1.2, 1.9), color);
    p.add(egui::Shape::closed_line(outline, st));
    p.add(egui::Shape::line(
        vec![
            Pos2::new(r - fold, t),
            Pos2::new(r - fold, t + fold),
            Pos2::new(r, t + fold),
        ],
        Stroke::new((1.15 * s).clamp(1.0, 1.5), color),
    ));
    p.line_segment(
        [Pos2::new(l + 3.0 * s, t + 11.0 * s), Pos2::new(r - 3.0 * s, t + 11.0 * s)],
        Stroke::new((1.1 * s).clamp(1.0, 1.4), color),
    );
    p.line_segment(
        [Pos2::new(l + 3.0 * s, t + 14.5 * s), Pos2::new(r - 5.0 * s, t + 14.5 * s)],
        Stroke::new((1.1 * s).clamp(1.0, 1.4), color),
    );
}

pub(super) fn paint_nav_icon(ui: &mut egui::Ui, tab: Tab, color: Color32, selected: bool) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(20.0), egui::Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    let s = Stroke::new(1.6, color);
    let duo_fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), if selected { 34 } else { 0 });

    match tab {
        Tab::Dashboard => {
            // Lucide LayoutDashboard: 2x2 asymmetric bento rounded rectangles
            let r1 = Rect::from_min_size(Pos2::new(rect.left() + 2.5, rect.top() + 2.5), Vec2::new(6.2, 8.2));
            let r2 = Rect::from_min_size(Pos2::new(rect.left() + 11.3, rect.top() + 2.5), Vec2::new(6.2, 5.2));
            let r3 = Rect::from_min_size(Pos2::new(rect.left() + 2.5, rect.top() + 13.0), Vec2::new(6.2, 4.5));
            let r4 = Rect::from_min_size(Pos2::new(rect.left() + 11.3, rect.top() + 10.0), Vec2::new(6.2, 7.5));
            for r in [r1, r2, r3, r4] {
                if selected {
                    p.rect_filled(r, CornerRadius::same(2), duo_fill);
                }
                p.rect_stroke(r, CornerRadius::same(2), s, StrokeKind::Inside);
            }
        }
        Tab::Files => {
            // Single continuous closed folder contour (no overlapping borders)
            let l = rect.left() + 2.2;
            let r = rect.right() - 2.2;
            let top = rect.top() + 4.2;
            let sh = rect.top() + 7.0;
            let bot = rect.bottom() - 3.6;
            if selected {
                p.rect_filled(Rect::from_min_max(Pos2::new(l, sh), Pos2::new(r, bot)), CornerRadius::same(1), duo_fill);
            }
            let outline = vec![
                Pos2::new(l, bot),
                Pos2::new(l, top),
                Pos2::new(l + 5.8, top),
                Pos2::new(l + 7.8, sh),
                Pos2::new(r, sh),
                Pos2::new(r, bot),
            ];
            p.add(egui::Shape::closed_line(outline, s));
        }
        Tab::Photos => {
            // Spacious landscape photo frame + sun + mountain polyline
            let frame = Rect::from_center_size(c, Vec2::new(15.6, 13.0));
            if selected {
                p.rect_filled(frame, CornerRadius::same(3), duo_fill);
            }
            p.rect_stroke(frame, CornerRadius::same(3), s, StrokeKind::Inside);
            p.circle_filled(Pos2::new(frame.left() + 4.6, frame.top() + 4.0), 1.5, color);
            p.add(egui::Shape::line(
                vec![
                    Pos2::new(frame.left() + 2.2, frame.bottom() - 2.2),
                    Pos2::new(c.x - 1.2, c.y + 0.6),
                    Pos2::new(c.x + 1.8, frame.bottom() - 3.4),
                    Pos2::new(c.x + 4.2, c.y - 0.6),
                    Pos2::new(frame.right() - 2.0, frame.bottom() - 2.2),
                ],
                Stroke::new(1.45, color),
            ));
        }
        Tab::Accounts => {
            // Single clean closed outer cloud silhouette (fixes overlapping 3-ring pretzel)
            let pts = cloud_contour_points(Pos2::new(c.x + 0.1, c.y - 0.3), 12.2);
            if selected {
                p.add(egui::Shape::convex_polygon(pts.clone(), duo_fill, Stroke::NONE));
            }
            p.add(egui::Shape::closed_line(pts, s));
        }
        Tab::MultiDevice => {
            // Clean non-overlapping laptop (left) + smartphone (right)
            let screen = Rect::from_min_size(Pos2::new(rect.left() + 1.6, rect.top() + 4.0), Vec2::new(10.0, 7.6));
            if selected {
                p.rect_filled(screen, CornerRadius::same(1), duo_fill);
            }
            p.rect_stroke(screen, CornerRadius::same(2), s, StrokeKind::Inside);
            p.line_segment(
                [
                    Pos2::new(rect.left() + 0.8, screen.bottom() + 2.2),
                    Pos2::new(screen.right() + 0.6, screen.bottom() + 2.2),
                ],
                s,
            );
            let phone = Rect::from_min_size(Pos2::new(screen.right() + 2.5, rect.top() + 6.4), Vec2::new(4.8, 9.2));
            if selected {
                p.rect_filled(phone, CornerRadius::same(1), duo_fill);
            }
            p.rect_stroke(phone, CornerRadius::same(2), s, StrokeKind::Inside);
            p.circle_filled(Pos2::new(phone.center().x, phone.bottom() - 1.8), 0.7, color);
        }
        Tab::Activity => {
            // Clean clock dial
            if selected {
                p.circle_filled(c, 7.1, duo_fill);
            }
            p.circle_stroke(c, 7.1, s);
            p.add(egui::Shape::line(
                vec![
                    Pos2::new(c.x, c.y - 4.0),
                    c,
                    Pos2::new(c.x + 3.2, c.y + 1.8),
                ],
                s,
            ));
        }
        Tab::Settings => {
            // Two horizontal tuning slider tracks with offset circular knobs
            let y1 = c.y - 3.4;
            let y2 = c.y + 3.4;
            let x_l = rect.left() + 2.6;
            let x_r = rect.right() - 2.6;
            p.line_segment([Pos2::new(x_l, y1), Pos2::new(x_r, y1)], s);
            p.line_segment([Pos2::new(x_l, y2), Pos2::new(x_r, y2)], s);
            let k1 = Pos2::new(c.x + 2.6, y1);
            let k2 = Pos2::new(c.x - 2.6, y2);
            p.circle_filled(k1, 2.5, pal().bg_sidebar);
            p.circle_stroke(k1, 2.4, s);
            p.circle_filled(k2, 2.5, pal().bg_sidebar);
            p.circle_stroke(k2, 2.4, s);
        }
    }
}

pub(super) fn paint_qr_code(ui: &mut egui::Ui, size: usize, modules: &[bool], display_px: f32) {
    let quiet = 2usize;
    let total = size + quiet * 2;
    let cell = display_px / total as f32;
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(display_px), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(8), Color32::WHITE);
    for y in 0..size {
        for x in 0..size {
            if modules[y * size + x] {
                let r = Rect::from_min_size(
                    Pos2::new(
                        rect.left() + (x + quiet) as f32 * cell,
                        rect.top() + (y + quiet) as f32 * cell,
                    ),
                    Vec2::splat(cell + 0.35),
                );
                p.rect_filled(r, CornerRadius::ZERO, Color32::from_rgb(15, 23, 42));
            }
        }
    }
}

pub(super) fn card_frame() -> egui::Frame {
    egui::Frame::default()
        .fill(pal().bg_card)
        .stroke(Stroke::new(1.0, pal().border))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(22))
}

pub(super) fn mini_card_frame() -> egui::Frame {
    egui::Frame::default()
        .fill(pal().bg_card_alt)
        .stroke(Stroke::new(1.0, pal().border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(16, 13))
}

/// Smooth Blue-600 -> Violet-600 rounded diagonal gradient fill using a per-vertex Mesh.
pub(super) fn paint_gradient_rect(
    painter: &egui::Painter,
    rect: Rect,
    radius: u8,
    c_left: Color32,
    c_right: Color32,
) {
    let w = rect.width().max(1.0);
    let h = rect.height().max(1.0);
    let r = (radius as f32).min(w * 0.5).min(h * 0.5).max(0.0);
    let mix = |a: Color32, b: Color32, t: f32| -> Color32 {
        let lerp = |x: u8, y: u8| {
            (x as f32 + (y as f32 - x as f32) * t)
                .round()
                .clamp(0.0, 255.0) as u8
        };
        Color32::from_rgba_unmultiplied(
            lerp(a.r(), b.r()),
            lerp(a.g(), b.g()),
            lerp(a.b(), b.b()),
            lerp(a.a(), b.a()),
        )
    };
    let grad_at = |p: Pos2| -> Color32 {
        let tx = ((p.x - rect.left()) / w).clamp(0.0, 1.0);
        let ty = ((p.y - rect.top()) / h).clamp(0.0, 1.0);
        let t = (tx * 0.72 + ty * 0.28).clamp(0.0, 1.0);
        mix(c_left, c_right, t)
    };

    let mut ring: Vec<Pos2> = Vec::with_capacity(32);
    if r <= 0.5 {
        ring.push(rect.left_top());
        ring.push(rect.right_top());
        ring.push(rect.right_bottom());
        ring.push(rect.left_bottom());
    } else {
        let segs = 6usize;
        let corners = [
            (Pos2::new(rect.right() - r, rect.top() + r), -90.0_f32, 0.0_f32),
            (Pos2::new(rect.right() - r, rect.bottom() - r), 0.0_f32, 90.0_f32),
            (Pos2::new(rect.left() + r, rect.bottom() - r), 90.0_f32, 180.0_f32),
            (Pos2::new(rect.left() + r, rect.top() + r), 180.0_f32, 270.0_f32),
        ];
        for (cc, a0, a1) in corners {
            for i in 0..=segs {
                let rad = (a0 + (a1 - a0) * (i as f32 / segs as f32)).to_radians();
                ring.push(Pos2::new(cc.x + rad.cos() * r, cc.y + rad.sin() * r));
            }
        }
    }

    let mut mesh = egui::epaint::Mesh::default();
    let center = rect.center();
    mesh.vertices.push(egui::epaint::Vertex {
        pos: center,
        uv: egui::epaint::WHITE_UV,
        color: grad_at(center),
    });
    for pt in &ring {
        mesh.vertices.push(egui::epaint::Vertex {
            pos: *pt,
            uv: egui::epaint::WHITE_UV,
            color: grad_at(*pt),
        });
    }
    let n = ring.len() as u32;
    for i in 0..n {
        mesh.indices.push(0);
        mesh.indices.push(1 + i);
        mesh.indices.push(1 + ((i + 1) % n));
    }
    painter.add(egui::Shape::mesh(mesh));
    painter.rect_stroke(
        rect,
        CornerRadius::same(radius),
        Stroke::new(1.0, Color32::from_rgba_unmultiplied(255, 255, 255, 28)),
        StrokeKind::Inside,
    );
}

pub(super) fn full_alert<R>(
    ui: &mut egui::Ui,
    color: Color32,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    let target = (ui.available_width() - 6.0).max(240.0);
    alert_frame(color).show(ui, |ui| {
        ui.set_width((target - 30.0).max(200.0));
        add_contents(ui)
    })
}

pub(super) fn alert_frame(color: Color32) -> egui::Frame {
    egui::Frame::default()
        .fill(Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 26))
        .stroke(Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 110),
        ))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
}

fn tint_color(c: Color32, delta: i16) -> Color32 {
    let clamp = |v: u8| (v as i16 + delta).clamp(0, 255) as u8;
    Color32::from_rgba_unmultiplied(clamp(c.r()), clamp(c.g()), clamp(c.b()), c.a())
}

pub(super) fn primary_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    primary_button_wide(ui, label, 0.0)
}

pub(super) fn primary_button_wide(ui: &mut egui::Ui, label: &str, width: f32) -> egui::Response {
    let font = bold_font(TYPE_SM);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font.clone(), Color32::WHITE);
    let desired_w = (galley.size().x + 30.0).max(width).max(78.0);
    let desired_h = if width > 0.0 { 38.0 } else { 34.0 };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(desired_w, desired_h), egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let draw_rect = if resp.is_pointer_button_down_on() {
            rect.shrink(0.5)
        } else {
            rect
        };
        let fill = if resp.is_pointer_button_down_on() {
            tint_color(pal().accent, -18)
        } else if resp.hovered() {
            tint_color(pal().accent, 18)
        } else {
            pal().accent
        };
        ui.painter()
            .rect_filled(draw_rect, CornerRadius::same(10), fill);
        ui.painter().text(
            draw_rect.center(),
            egui::Align2::CENTER_CENTER,
            label,
            font,
            Color32::WHITE,
        );
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub(super) fn secondary_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let p = pal();
    let resp = ui
        .scope(|ui| {
            let w = &mut ui.visuals_mut().widgets;
            w.inactive.weak_bg_fill = p.bg_btn_sec;
            w.inactive.bg_fill = p.bg_btn_sec;
            w.inactive.bg_stroke = Stroke::new(1.0, p.border_control);
            w.hovered.weak_bg_fill = p.hover_btn;
            w.hovered.bg_fill = p.hover_btn;
            w.hovered.bg_stroke = Stroke::new(1.1, p.accent);
            w.active.weak_bg_fill = p.active_btn;
            w.active.bg_fill = p.active_btn;
            w.active.bg_stroke = Stroke::new(1.1, p.accent);
            let btn = egui::Button::new(bold_text(label, TYPE_SM, p.text_primary))
                .corner_radius(CornerRadius::same(10))
                .min_size(Vec2::new(0.0, 34.0));
            ui.add(btn)
        })
        .inner;
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub(super) fn danger_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let p = pal();
    let resp = ui
        .scope(|ui| {
            let w = &mut ui.visuals_mut().widgets;
            w.inactive.weak_bg_fill = p.red_bg;
            w.inactive.bg_fill = p.red_bg;
            w.inactive.bg_stroke = Stroke::NONE;
            w.hovered.weak_bg_fill = tint_color(p.red_bg, 22);
            w.hovered.bg_fill = tint_color(p.red_bg, 22);
            w.hovered.bg_stroke = Stroke::new(1.0, p.red);
            w.active.weak_bg_fill = tint_color(p.red_bg, -24);
            w.active.bg_fill = tint_color(p.red_bg, -24);
            w.active.bg_stroke = Stroke::NONE;
            let btn = egui::Button::new(bold_text(label, TYPE_SM, Color32::WHITE))
                .corner_radius(CornerRadius::same(10))
                .min_size(Vec2::new(0.0, 34.0));
            ui.add(btn)
        })
        .inner;
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub(super) fn pill_badge(ui: &mut egui::Ui, text: &str, color: Color32, with_dot: bool) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 22);
    let border = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 48);
    egui::Frame::default()
        .fill(bg)
        .stroke(Stroke::new(0.8, border))
        .corner_radius(CornerRadius::same(100))
        .inner_margin(Margin::symmetric(9, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                if with_dot {
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(7.0), egui::Sense::hover());
                    ui.painter().circle_filled(r.center(), 3.5, color);
                }
                ui.label(bold_text(text, 11.5, color));
            });
        });
}

pub(super) fn toggle_switch(ui: &mut egui::Ui, on: bool) -> egui::Response {
    let desired = Vec2::new(40.0, 22.0);
    let (rect, response) = ui.allocate_exact_size(desired, egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let track_color = if on { pal().emerald } else { pal().slate_off };
        ui.painter()
            .rect_filled(rect, CornerRadius::same(11), track_color);
        let knob_x = if on {
            rect.right() - 11.0
        } else {
            rect.left() + 11.0
        };
        ui.painter()
            .circle_filled(Pos2::new(knob_x, rect.center().y), 8.0, Color32::WHITE);
    }
    response
}

pub(super) fn paint_vault_logo(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    let p = ui.painter();
    let rad = (size * 0.24).clamp(4.0, 12.0) as u8;
    // Nordic Vault: Royal-Indigo (#1D4ED8) -> Cyan-Teal (#06B6D4) gradient badge
    paint_gradient_rect(
        p,
        rect,
        rad,
        Color32::from_rgb(29, 78, 216),
        Color32::from_rgb(6, 182, 212),
    );
    let pt = |nx: f32, ny: f32| Pos2::new(rect.left() + nx * size, rect.top() + ny * size);
    // White Cloud Vault silhouette
    p.circle_filled(pt(0.36, 0.56), size * 0.145, Color32::WHITE);
    p.circle_filled(pt(0.49, 0.45), size * 0.175, Color32::WHITE);
    p.circle_filled(pt(0.65, 0.55), size * 0.13, Color32::WHITE);
    p.rect_filled(
        Rect::from_min_max(pt(0.30, 0.52), pt(0.71, 0.69)),
        CornerRadius::same((size * 0.08).clamp(2.0, 6.0) as u8),
        Color32::WHITE,
    );
    // Deep-indigo padlock keyhole
    let keyhole_col = Color32::from_rgb(30, 58, 138);
    p.circle_filled(pt(0.50, 0.52), size * 0.048, keyhole_col);
    p.rect_filled(
        Rect::from_center_size(pt(0.50, 0.59), Vec2::new(size * 0.046, size * 0.095)),
        CornerRadius::same(2),
        keyhole_col,
    );
    // Emerald security dot
    p.circle_filled(pt(0.74, 0.28), size * 0.062, Color32::from_rgb(52, 211, 153));
}

pub(super) fn paint_wizard_choice_icon(ui: &mut egui::Ui, is_new_vault: bool, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(40.0), egui::Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    p.rect_filled(
        rect,
        CornerRadius::same(11),
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 28),
    );
    p.rect_stroke(
        rect,
        CornerRadius::same(11),
        Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 85),
        ),
        StrokeKind::Inside,
    );
    let st = Stroke::new(1.8, color);
    if is_new_vault {
        // Minimal shield + plus icon
        p.rect_stroke(
            Rect::from_center_size(c, Vec2::new(15.0, 17.0)),
            CornerRadius::same(4),
            st,
            StrokeKind::Inside,
        );
        p.line_segment([Pos2::new(c.x - 3.5, c.y), Pos2::new(c.x + 3.5, c.y)], st);
        p.line_segment([Pos2::new(c.x, c.y - 3.5), Pos2::new(c.x, c.y + 3.5)], st);
    } else {
        // Linked devices icon
        p.rect_stroke(
            Rect::from_center_size(Pos2::new(c.x - 4.0, c.y - 2.0), Vec2::new(11.0, 9.0)),
            CornerRadius::same(2),
            st,
            StrokeKind::Inside,
        );
        p.rect_stroke(
            Rect::from_center_size(Pos2::new(c.x + 5.5, c.y + 3.0), Vec2::new(8.0, 11.0)),
            CornerRadius::same(2),
            st,
            StrokeKind::Inside,
        );
    }
}

pub(super) fn paint_provider_badge(ui: &mut egui::Ui, rclone_type: &str) {
    let (glyph, bg) = match rclone_type.to_ascii_lowercase().as_str() {
        "mega" => ("M", Color32::from_rgb(217, 39, 46)),        // MEGA Crimson
        "drive" => ("G", Color32::from_rgb(26, 115, 232)),      // Google Drive Blue
        "google photos" | "gphotos" => ("GP", Color32::from_rgb(234, 67, 53)), // Google Photos
        "dropbox" => ("D", Color32::from_rgb(0, 97, 255)),      // Dropbox Blue
        "onedrive" => ("O", Color32::from_rgb(0, 120, 212)),    // Microsoft OneDrive
        "pcloud" => ("p", Color32::from_rgb(23, 190, 207)),     // pCloud Teal
        "protondrive" => ("P", Color32::from_rgb(109, 74, 255)),// Proton Purple
        "box" => ("B", Color32::from_rgb(0, 97, 213)),          // Box Blue
        "webdav" => ("W", Color32::from_rgb(0, 130, 201)),      // Nextcloud/WebDAV
        "s3" => ("S3", Color32::from_rgb(217, 119, 6)),         // S3 Amber
        "b2" => ("B2", Color32::from_rgb(220, 38, 38)),         // Backblaze Red
        "local" => ("L", Color32::from_rgb(16, 185, 129)),      // Local/NAS Emerald
        "crypt" => ("C", Color32::from_rgb(245, 158, 11)),      // Existing Crypt Amber
        "union" | "combine" => ("U", Color32::from_rgb(129, 140, 248)),
        _ => ("C", Color32::from_rgb(100, 116, 139)),
    };
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(26.0), egui::Sense::hover());
    let is_light = LIGHT_THEME.load(std::sync::atomic::Ordering::Relaxed);
    let fill = Color32::from_rgba_unmultiplied(bg.r(), bg.g(), bg.b(), if is_light { 28 } else { 48 });
    let stroke = Color32::from_rgba_unmultiplied(bg.r(), bg.g(), bg.b(), if is_light { 110 } else { 140 });
    let fg = if is_light {
        bg
    } else {
        Color32::from_rgb(
            bg.r().saturating_add(72),
            bg.g().saturating_add(72),
            bg.b().saturating_add(72),
        )
    };
    ui.painter().rect_filled(rect, CornerRadius::same(8), fill);
    ui.painter().rect_stroke(rect, CornerRadius::same(8), Stroke::new(1.0, stroke), StrokeKind::Inside);
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        glyph,
        bold_font(if glyph.len() > 1 { 10.5 } else { 13.0 }),
        fg,
    );
}

pub(super) fn paint_file_type_badge(ui: &mut egui::Ui, filename: &str) {
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let (label, color) = match ext.as_str() {
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "heic" => ("IMG", pal().emerald),
        "pdf" => ("PDF", pal().red),
        "mp4" | "mov" | "mkv" | "webm" => ("VID", pal().amber),
        "zip" | "tar" | "gz" | "7z" | "rar" | "cbshare" => ("ARC", Color32::from_rgb(192, 132, 252)),
        "doc" | "docx" | "txt" | "md" | "rtf" => ("DOC", pal().accent),
        _ => ("FILE", pal().text_muted),
    };
    egui::Frame::default()
        .fill(Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 24))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(label).color(color).size(10.0).strong());
        });
}

pub(super) fn paint_mini_bar(ui: &mut egui::Ui, fraction: f32, color: Color32) {
    let desired_w = ui.available_width().max(60.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(desired_w, 6.0), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(3), pal().border);
    let frac = fraction.clamp(0.0, 1.0);
    if frac > 0.0 {
        let fill_w = (rect.width() * frac).max(4.0);
        let fill_rect = Rect::from_min_size(rect.min, Vec2::new(fill_w, rect.height()));
        p.rect_filled(fill_rect, CornerRadius::same(3), color);
    }
}

pub(super) fn relative_time(ts: DateTime<Utc>) -> String {
    let secs = Utc::now().signed_duration_since(ts).num_seconds().max(0);
    if secs < 5 {
        "just now".to_string()
    } else if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86400)
    }
}

pub(super) fn password_strength_label(pw: &str) -> (&'static str, Color32) {
    if pw.is_empty() {
        return ("Auto-generate 32-char random key", pal().emerald);
    }
    let has_upper = pw.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = pw.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = pw.chars().any(|c| c.is_ascii_digit());
    let has_sym = pw.chars().any(|c| !c.is_ascii_alphanumeric());
    let variety = [has_upper, has_lower, has_digit, has_sym]
        .iter()
        .filter(|&&b| b)
        .count();
    if pw.len() >= 16 && variety >= 3 {
        ("Strong", pal().emerald)
    } else if pw.len() >= 10 && variety >= 2 {
        ("Moderate", pal().amber)
    } else {
        ("Weak — consider 12+ chars or auto-generate", pal().red)
    }
}

pub(super) fn paint_chevron(ui: &mut egui::Ui, expanded: bool, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(12.0, 12.0), egui::Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    let s = Stroke::new(1.6, color);
    if expanded {
        p.line_segment([Pos2::new(c.x - 4.0, c.y - 2.0), Pos2::new(c.x, c.y + 2.5)], s);
        p.line_segment([Pos2::new(c.x, c.y + 2.5), Pos2::new(c.x + 4.0, c.y - 2.0)], s);
    } else {
        p.line_segment([Pos2::new(c.x - 2.0, c.y - 4.0), Pos2::new(c.x + 2.5, c.y)], s);
        p.line_segment([Pos2::new(c.x + 2.5, c.y), Pos2::new(c.x - 2.0, c.y + 4.0)], s);
    }
}

pub(super) fn paint_radio_dot(ui: &mut egui::Ui, selected: bool) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(16.0), egui::Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    let stroke_col = if selected { pal().accent } else { pal().text_muted };
    p.circle_stroke(c, 7.0, Stroke::new(1.6, stroke_col));
    if selected {
        p.circle_filled(c, 3.8, pal().accent);
    }
}

pub(super) fn paint_status_dot(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
}


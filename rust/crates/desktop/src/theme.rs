// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! The light theme and the few components every tab and overlay is built from.
//!
//! The palette is crates/gui's and the web page's, so the three front ends read
//! as one product. gpui-component's own theme is pointed at it in [`install`],
//! so its buttons, checkboxes and inputs match without per-widget styling; the
//! constants and helpers here cover what that theme has no slot for (soft tints,
//! pills, cards). The danger colour is kept for actions that change the
//! machine, so it means something when it appears.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::theme::{Theme, ThemeMode};
use gpui_kit::*;

pub const BG: u32 = 0xF4F6FA;
pub const SURFACE: u32 = 0xFFFFFF;
pub const SIDEBAR: u32 = 0xECEFF5;
pub const NEUTRAL_SOFT: u32 = 0xEEF1F6;
pub const HOVER: u32 = 0xE3E8F1;
pub const BORDER: u32 = 0xDDE2EA;
pub const TEXT: u32 = 0x1B2333;
pub const MUTED: u32 = 0x646E80;
pub const ACCENT: u32 = 0x1D4ED8;
pub const ACCENT_HOVER: u32 = 0x1E40AF;
pub const ACCENT_SOFT: u32 = 0xE6EEFD;
pub const SUCCESS: u32 = 0x166534;
pub const SUCCESS_SOFT: u32 = 0xE5F6EA;
pub const WARNING: u32 = 0xB45309;
pub const WARNING_SOFT: u32 = 0xFDF2E1;
pub const DANGER: u32 = 0xC52222;
pub const DANGER_HOVER: u32 = 0xA51B1B;
pub const DANGER_SOFT: u32 = 0xFCE8E8;
/// Behind a modal: the page stays legible, so it is clear the dialog is about it.
pub const SCRIM: u32 = 0x1B233366;

pub const RADIUS: f32 = 10.;
pub const GAP: f32 = 12.;

/// A palette constant as a colour.
pub fn c(hex: u32) -> Hsla {
    rgb(hex).into()
}

/// A palette constant with an alpha byte (`0xRRGGBBAA`) as a colour.
pub fn ca(hex: u32) -> Hsla {
    rgba(hex).into()
}

/// The meaning of a pill, callout or stat. Plain data so the snapshot-to-pill
/// mapping in `status.rs` is testable without a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Accent,
    Success,
    Warning,
    Danger,
}

impl Tone {
    pub fn fg(self) -> Hsla {
        c(match self {
            Tone::Neutral => MUTED,
            Tone::Accent => ACCENT,
            Tone::Success => SUCCESS,
            Tone::Warning => WARNING,
            Tone::Danger => DANGER,
        })
    }

    pub fn bg(self) -> Hsla {
        c(match self {
            Tone::Neutral => NEUTRAL_SOFT,
            Tone::Accent => ACCENT_SOFT,
            Tone::Success => SUCCESS_SOFT,
            Tone::Warning => WARNING_SOFT,
            Tone::Danger => DANGER_SOFT,
        })
    }
}

/// Point gpui-component's light theme at the palette. Call once, after
/// `gpui_kit::init`.
pub fn install(cx: &mut App) {
    Theme::change(ThemeMode::Light, None, cx);
    Theme::update(cx, |t| {
        t.radius = px(8.);
        t.radius_lg = px(RADIUS);
        t.background = c(BG);
        t.foreground = c(TEXT);
        t.border = c(BORDER);
        t.input = c(BORDER);
        t.muted = c(SIDEBAR);
        t.muted_foreground = c(MUTED);
        t.ring = c(ACCENT);
        t.caret = c(ACCENT);
        t.link = c(ACCENT);
        t.selection = c(ACCENT_SOFT);
        t.primary = c(ACCENT);
        t.primary_hover = c(ACCENT_HOVER);
        t.primary_active = c(ACCENT_HOVER);
        t.primary_foreground = c(SURFACE);
        t.button_primary = c(ACCENT);
        t.button_primary_hover = c(ACCENT_HOVER);
        t.button_primary_active = c(ACCENT_HOVER);
        t.button_primary_foreground = c(SURFACE);
        t.secondary = c(SURFACE);
        t.secondary_hover = c(HOVER);
        t.secondary_active = c(BORDER);
        t.secondary_foreground = c(TEXT);
        t.danger = c(DANGER);
        t.danger_hover = c(DANGER_HOVER);
        t.danger_active = c(DANGER_HOVER);
        t.danger_foreground = c(SURFACE);
        t.button_danger = c(DANGER);
        t.button_danger_hover = c(DANGER_HOVER);
        t.button_danger_active = c(DANGER_HOVER);
        t.button_danger_foreground = c(SURFACE);
        t.success = c(SUCCESS);
        t.success_foreground = c(SURFACE);
        t.warning = c(WARNING);
        t.accent = c(ACCENT_SOFT);
        t.accent_foreground = c(ACCENT);
        t.popover = c(SURFACE);
        t.popover_foreground = c(TEXT);
        t.sidebar = c(SIDEBAR);
        t.sidebar_border = c(BORDER);
        t.sidebar_foreground = c(TEXT);
        t.list_active = c(ACCENT_SOFT);
        t.list_hover = c(HOVER);
    });
}

/// A small rounded label: status in the top bar, badges in the sidebar.
pub fn pill(text: impl Into<SharedString>, tone: Tone) -> Div {
    div()
        .flex_none()
        .px(px(9.))
        .py(px(2.))
        .rounded_full()
        .bg(tone.bg())
        .text_color(tone.fg())
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .child(text.into())
}

/// The white, bordered box content sits in.
pub fn card() -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(GAP))
        .p(px(16.))
        .bg(c(SURFACE))
        .border_1()
        .border_color(c(BORDER))
        .rounded(px(RADIUS))
}

/// A tinted box for a message: an error, a warning, a hint.
pub fn callout(tone: Tone) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(GAP))
        .px(px(14.))
        .py(px(10.))
        .bg(tone.bg())
        .border_1()
        .border_color(tone.fg().opacity(0.35))
        .rounded(px(RADIUS))
        .text_color(tone.fg())
}

/// A page's heading and the sentence under it.
pub fn page_title(title: impl Into<SharedString>, sub: Option<SharedString>) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(4.))
        .child(
            div()
                .text_2xl()
                .font_weight(FontWeight::BOLD)
                .text_color(c(TEXT))
                .child(title.into()),
        )
        .children(sub.map(|s| div().text_sm().text_color(c(MUTED)).child(s)))
}

/// The heading of a section inside a card.
pub fn section_title(text: impl Into<SharedString>) -> Div {
    div()
        .text_base()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(c(TEXT))
        .child(text.into())
}

/// Muted secondary text.
pub fn muted(text: impl Into<SharedString>) -> Div {
    div().text_sm().text_color(c(MUTED)).child(text.into())
}

/// A number with a label under it, for summaries.
pub fn stat_tile(
    label: impl Into<SharedString>,
    value: impl Into<SharedString>,
    tone: Tone,
) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(2.))
        .min_w(px(110.))
        .px(px(14.))
        .py(px(10.))
        .bg(tone.bg())
        .rounded(px(RADIUS))
        .child(
            div()
                .text_2xl()
                .font_weight(FontWeight::BOLD)
                .text_color(tone.fg())
                .child(value.into()),
        )
        .child(div().text_xs().text_color(c(MUTED)).child(label.into()))
}

/// The card a modal overlay draws itself in; the app supplies the scrim.
pub fn dialog(width: f32) -> Div {
    card()
        .w(px(width))
        .max_h(relative(0.85))
        .p(px(22.))
        .shadow_lg()
}

/// The main action on a screen.
pub fn primary_button(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Button {
    Button::new(id).primary().label(label)
}

/// Any other action.
pub fn secondary_button(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Button {
    Button::new(id).outline().label(label)
}

/// An action that changes the machine. Nothing else is red.
pub fn danger_button(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Button {
    Button::new(id).danger().label(label)
}

/// `1:05`: elapsed time as the web page shows it.
pub fn duration(secs: f64) -> String {
    let whole = secs.max(0.) as u64;
    format!("{}:{:02}", whole / 60, whole % 60)
}

#[cfg(test)]
mod tests {
    // Not `super::*`: that brings in gpui's `test` macro, which shadows
    // Rust's own.
    use super::duration;

    #[test]
    fn durations_read_as_minutes_and_padded_seconds() {
        assert_eq!(duration(5.9), "0:05");
        assert_eq!(duration(65.2), "1:05");
        assert_eq!(duration(-1.), "0:00");
    }
}

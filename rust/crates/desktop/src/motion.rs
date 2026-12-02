// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! Motion: the timing tokens and the one-line helpers every view animates
//! with. `tabs/mod.rs` documents which helper goes with which state change.
//!
//! Everything here is built on GPUI's own `with_animation` / `with_spring`,
//! which consult [`App::reduce_motion`] and render the end state with no
//! frames scheduled when it is set. That is the whole reduced-motion story:
//! [`install`] decides the flag once, and no helper checks it again. (A
//! repeating animation under reduced motion renders its *start* state, so
//! [`pulse`] and [`shimmer`] are written to start fully opaque.)
//!
//! **No idle work.** A one-shot animation requests frames only until it ends,
//! and its state lives under its element id while the element keeps being
//! drawn, so later snapshots do not replay it. To replay one on a change, put
//! the changed value in the id ([`keyed`]); a new id is a new animation. The
//! two loops ([`pulse`], [`shimmer`]) are for live state only and are capped
//! at 15 frames a second; each one on screen redraws the whole window that
//! often, so a view shows at most one besides the top bar's run pill.

// The tabs adopt these helpers one file at a time; until each has, some are
// used only by the tests. Remove this once every helper has a caller.
#![allow(dead_code, reason = "helpers for the tabs; see tabs/mod.rs")]

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::theme::{self, Tone};

// ---- Tokens -----------------------------------------------------------------

/// A press: short enough to read as the click itself.
pub const INSTANT: Duration = Duration::from_millis(80);
/// Hover and toggles.
pub const FAST: Duration = Duration::from_millis(140);
/// Entering content and switching tabs.
pub const BASE: Duration = Duration::from_millis(220);
/// Dialogs and page reveals.
pub const SLOW: Duration = Duration::from_millis(320);
/// Numbers counting up and progress settling: long enough to be read as motion.
pub const EMPHASIS: Duration = Duration::from_millis(450);
/// The gap between siblings entering one after another.
pub const STAGGER: Duration = Duration::from_millis(30);
/// Siblings past this many enter with the last staggered one, so a long list
/// is never still arriving after the person has started reading it.
pub const STAGGER_CAP: usize = 8;
/// How far cards rise as they enter.
pub const RISE: f32 = 8.;
/// How far a tab's content rises when it is switched to.
pub const TAB_RISE: f32 = 6.;
/// How long "Copied" / "Saved" stays up.
pub const FEEDBACK_HOLD: Duration = Duration::from_millis(1500);

/// Repeating loops render at most this often. Each loop frame redraws the
/// window, which on the software renderer (llvmpipe) cost about half a core
/// at 30 fps; a slow opacity breath looks the same at 15.
const LOOP_FPS: f32 = 15.;
const PULSE_PERIOD: Duration = Duration::from_millis(1600);
const SHIMMER_PERIOD: Duration = Duration::from_millis(1200);

// ---- Easing -------------------------------------------------------------------

/// A CSS `cubic-bezier(x1, y1, x2, y2)` timing function.
pub fn cubic_bezier(x1: f32, y1: f32, x2: f32, y2: f32) -> impl Fn(f32) -> f32 + Copy {
    // Each axis of a bezier through (0,0) and (1,1) is a cubic in t.
    let axis = |a: f32, b: f32, t: f32| {
        let u = 1. - t;
        3. * u * u * t * a + 3. * u * t * t * b + t * t * t
    };
    let slope = |a: f32, b: f32, t: f32| {
        let u = 1. - t;
        3. * u * u * a + 6. * u * t * (b - a) + 3. * t * t * (1. - b)
    };
    move |x: f32| {
        let x = x.clamp(0., 1.);
        // Newton converges in a few steps on these monotone curves; bisection
        // covers the flat ends where the slope vanishes.
        let mut t = x;
        for _ in 0..8 {
            let d = slope(x1, x2, t);
            if d.abs() < 1e-6 {
                break;
            }
            let next = t - (axis(x1, x2, t) - x) / d;
            if !(0. ..=1.).contains(&next) {
                break;
            }
            t = next;
        }
        if (axis(x1, x2, t) - x).abs() > 1e-4 {
            let (mut lo, mut hi) = (0f32, 1f32);
            for _ in 0..30 {
                t = (lo + hi) / 2.;
                if axis(x1, x2, t) < x {
                    lo = t;
                } else {
                    hi = t;
                }
            }
        }
        axis(y1, y2, t)
    }
}

/// The standard curve for anything entering: fast start, long settle.
pub fn ease_out(t: f32) -> f32 {
    cubic_bezier(0.2, 0., 0., 1.)(t)
}

/// For anything leaving: it gathers speed and is gone.
pub fn ease_in(t: f32) -> f32 {
    cubic_bezier(0.4, 0., 1., 1.)(t)
}

/// A gentle spring for small affordances (a pill appearing): overshoots by
/// about 3 % and settles. Never for anything that changes the machine.
pub fn gentle_spring(t: f32) -> f32 {
    const S: f32 = 0.8;
    let u = t.clamp(0., 1.) - 1.;
    1. + (S + 1.) * u * u * u + S * u * u
}

/// Opacity of the live-state breath at phase `t` of a cycle: 1 at the start
/// (so reduced motion, which shows the start, shows it fully), `low` halfway.
pub fn breathe(t: f32, low: f32) -> f32 {
    let mid = (1. + low) / 2.;
    mid + (1. - mid) * (t * std::f32::consts::TAU).cos()
}

// ---- Timing -----------------------------------------------------------------

/// When the `index`th sibling starts, capped at [`STAGGER_CAP`].
pub fn stagger_delay(index: usize) -> Duration {
    STAGGER * index.min(STAGGER_CAP - 1) as u32
}

/// Progress through an animation of `duration` that starts after `delay`,
/// given progress `t` through the whole `delay + duration`. GPUI's
/// animations have no delay of their own, so a delay is the head of a longer
/// one held at 0.
pub fn delayed_progress(t: f32, delay: Duration, duration: Duration) -> f32 {
    let total = (delay + duration).as_secs_f32();
    if duration.is_zero() || total <= 0. {
        return 1.;
    }
    ((t * total - delay.as_secs_f32()) / duration.as_secs_f32()).clamp(0., 1.)
}

/// A one-shot animation of `duration` after `delay`, its value eased by `easing`.
pub fn delayed(delay: Duration, duration: Duration, easing: fn(f32) -> f32) -> Animation {
    Animation::new(delay + duration)
        .with_easing(move |t| easing(delayed_progress(t, delay, duration)))
}

/// The number a counter shows at eased progress `t` towards `target`, rounded
/// to `decimals` places so the digits do not jitter.
pub fn count_at(target: f64, t: f32, decimals: u32) -> f64 {
    let scale = 10f64.powi(decimals as i32);
    let raw = target * f64::from(t.clamp(0., 1.));
    (raw * scale).round() / scale
}

/// A critically damped spring that settles in about `duration`: no
/// overshoot, so it suits progress and indicators, and it retargets from
/// wherever it is when the value changes mid-flight.
pub fn spring_for(duration: Duration) -> SpringConfig {
    // A critically damped spring is within ~1.7 % of its target after
    // 6 / omega seconds.
    let omega = 6. / duration.as_secs_f32().max(0.01);
    SpringConfig::new(omega * omega, 2. * omega, 1.)
}

// ---- Reduced motion ---------------------------------------------------------

/// The reduced-motion choice from the environment: `Some(true)` to reduce,
/// `Some(false)` to animate, `None` to follow the operating system.
///
/// `PINNACLE_GUI_REDUCED_MOTION=1` reduces and `=0` animates whatever else is
/// set. Otherwise any screenshot hook (`hooks.rs`) reduces, so a capture is
/// the end state and the same every time.
pub fn reduced_motion_choice(var: impl Fn(&str) -> Option<String>) -> Option<bool> {
    match var("PINNACLE_GUI_REDUCED_MOTION").as_deref() {
        Some("1") => return Some(true),
        Some("0") => return Some(false),
        _ => {}
    }
    crate::hooks::Plan::parse(&var).any().then_some(true)
}

/// Apply the environment's choice. Call once, after `gpui_kit::init` (which
/// reads the operating system's preference first).
pub fn install(cx: &mut App) {
    use gpui_kit::base::{ReduceMotionPreference, set_reduce_motion_preference};
    let choice = reduced_motion_choice(|name| std::env::var(name).ok());
    match choice {
        Some(true) => set_reduce_motion_preference(ReduceMotionPreference::Reduce, cx),
        Some(false) => set_reduce_motion_preference(ReduceMotionPreference::Allow, cx),
        None => {}
    }
}

// ---- Ids ------------------------------------------------------------------------

/// An element id that changes when `value` does: `keyed("run-pill", &text)`.
/// Animating under it replays the animation on every change and only then.
pub fn keyed(name: &'static str, value: impl Hash) -> ElementId {
    let mut h = DefaultHasher::new();
    value.hash(&mut h);
    ElementId::NamedInteger(name.into(), h.finish())
}

// ---- Element helpers --------------------------------------------------------

/// Fade in and rise [`RISE`] px, the `index`th of a group (staggered, capped).
/// For cards on a page and items of a short list, on first show.
pub fn enter<E: IntoElement + Styled + 'static>(
    el: E,
    id: impl Into<ElementId>,
    index: usize,
) -> AnimationElement<E> {
    rise(el, id, stagger_delay(index), BASE, RISE)
}

/// A fade and rise of `distance` px over `duration` after `delay`. `enter`
/// and the shell's tab switch are this with fixed numbers.
pub fn rise<E: IntoElement + Styled + 'static>(
    el: E,
    id: impl Into<ElementId>,
    delay: Duration,
    duration: Duration,
    distance: f32,
) -> AnimationElement<E> {
    el.with_animation(id, delayed(delay, duration, ease_out), move |el, v| {
        el.opacity(v).top(px(distance * (1. - v)))
    })
}

/// Fade in over [`BASE`]: empty states, new log lines, anything that should
/// arrive without moving.
pub fn fade_in<E: IntoElement + Styled + 'static>(
    el: E,
    id: impl Into<ElementId>,
) -> AnimationElement<E> {
    fade_in_after(el, id, Duration::ZERO)
}

/// [`fade_in`] that starts after `delay`; the apply dialog's danger callout
/// uses it to arrive just after the panel.
pub fn fade_in_after<E: IntoElement + Styled + 'static>(
    el: E,
    id: impl Into<ElementId>,
    delay: Duration,
) -> AnimationElement<E> {
    el.with_animation(id, delayed(delay, BASE, ease_out), |el, v| el.opacity(v))
}

/// A badge or pill appearing: fades in and drops 3 px into place on a gentle
/// spring. Key the id on the value (`keyed`) so it pops when the value changes.
pub fn pop<E: IntoElement + Styled + 'static>(
    el: E,
    id: impl Into<ElementId>,
) -> AnimationElement<E> {
    el.with_animation(
        id,
        Animation::new(BASE).with_easing(gentle_spring),
        |el, v| el.opacity(v.min(1.)).top(px(-3. * (1. - v))),
    )
}

/// A soft breathing opacity (1 down to 0.65 and back, 1.6 s) for live state:
/// a run in progress, the running task's pill. Loops only while drawn.
pub fn pulse<E: IntoElement + Styled + 'static>(
    el: E,
    id: impl Into<ElementId>,
) -> AnimationElement<E> {
    el.with_animation(
        id,
        Animation::new(PULSE_PERIOD).repeat().with_max_fps(LOOP_FPS),
        |el, t| el.opacity(breathe(t, 0.65)),
    )
}

/// A number that counts up from 0 over [`EMPHASIS`] the first time it is
/// shown, then shows each new value in place. Tabular figures, so the width
/// does not jump while it counts. Style the result with `map_element`.
pub fn count_up(id: impl Into<ElementId>, value: f64, decimals: u32) -> AnimationElement<Div> {
    theme::tabular(div()).with_animation(
        id,
        Animation::new(EMPHASIS).with_easing(ease_out),
        move |el, t| {
            el.child(format!(
                "{:.*}",
                decimals as usize,
                count_at(value, t, decimals)
            ))
        },
    )
}

/// A progress bar's fill: its width eases to `fraction` (0..=1) of the track
/// over about [`EMPHASIS`], from wherever it was. Starts at `fraction` when
/// first drawn.
pub fn ease_width<E: IntoElement + Styled + 'static>(
    el: E,
    id: impl Into<ElementId>,
    fraction: f32,
) -> SpringAnimationElement<E> {
    toward(el, id, fraction.clamp(0., 1.), EMPHASIS, |el, v| {
        el.w(relative(v.clamp(0., 1.)))
    })
}

/// Any value that should glide to a new target instead of jumping: `apply`
/// gets the in-between value each frame. Settles in about `duration`, no
/// overshoot; starts at `target` when first drawn, so nothing moves on mount.
pub fn toward<E: IntoElement + 'static>(
    el: E,
    id: impl Into<ElementId>,
    target: f32,
    duration: Duration,
    apply: impl FnOnce(E, f32) -> E + 'static,
) -> SpringAnimationElement<E> {
    // Settling is judged on the value's own scale: a thousandth of a pixel or
    // of a fraction is invisible either way, and stopping sooner saves frames.
    el.with_spring(
        id,
        SpringAnimation::new(spring_for(duration))
            .to(AnimationPhase(target))
            .with_epsilon(0.002),
        move |el, phase| apply(el, phase.0),
    )
}

/// A one-shot background flash in `tone`'s soft colour that fades over
/// [`EMPHASIS`] — a task turning Done (success) or Failed (danger).
/// `generation` comes from [`Changes::observe`]; 0 (never changed since first
/// seen) draws no flash, so a row does not flash just for being shown.
pub fn flash<E: IntoElement + Styled + 'static>(
    el: E,
    id: impl Into<ElementId>,
    generation: u32,
    tone: Tone,
) -> AnimationElement<E> {
    let id = ElementId::NamedChild(Arc::new(id.into()), format!("flash-{generation}").into());
    let bg = tone.bg();
    el.with_animation(
        id,
        Animation::new(EMPHASIS).with_easing(ease_in),
        move |el, v| {
            // At the end the row's own background must show again, so the last
            // frame sets nothing rather than a transparent background.
            el.when(generation > 0 && v < 1., |el| el.bg(bg.opacity(1. - v)))
        },
    )
}

/// A grey placeholder bar shaped like the text or tile to come. Static: put
/// the blocks of one skeleton inside a single [`shimmer`].
pub fn skeleton_block(width: impl Into<Length> + Clone, height: f32) -> Div {
    div()
        .w(width)
        .h(px(height))
        .rounded(px(6.))
        .bg(theme::c(theme::HOVER))
}

/// A skeleton that breathes while content loads (README parsing, discovery)
/// instead of a bare spinner. One loop for the whole skeleton, so its blocks
/// breathe together and the window redraws once per frame, not once per
/// block: `shimmer(theme::card().child(skeleton_block(relative(0.6), 14.)), "skel")`.
pub fn shimmer<E: IntoElement + Styled + 'static>(
    el: E,
    id: impl Into<ElementId>,
) -> AnimationElement<E> {
    el.with_animation(
        id,
        Animation::new(SHIMMER_PERIOD)
            .repeat()
            .with_max_fps(LOOP_FPS),
        |el, t| el.opacity(breathe(t, 0.45)),
    )
}

/// Wrap a button so it lifts 1 px with a deeper shadow on hover and settles
/// back on press. GPUI-component's `Button` sets its own hover style, so the
/// lift lives on a wrapper. `enabled: false` (a disabled button) does not move.
pub fn pressable(
    id: impl Into<ElementId>,
    button: impl IntoElement,
    enabled: bool,
) -> Stateful<Div> {
    div()
        .id(id)
        .flex_none()
        .rounded(px(8.))
        .when(enabled, |d| {
            d.hover(|s| s.top(px(-1.)).shadow_md())
                .active(|s| s.top(px(0.)).shadow_xs())
        })
        .child(button)
}

/// A card that rises on hover (deeper shadow, stronger border). For cards that
/// are themselves clickable or invite a closer look; not for every card.
pub fn hover_lift(card: Div) -> Div {
    card.hover(|s| s.shadow_md().border_color(theme::c(theme::BORDER_STRONG)))
}

// ---- State helpers ------------------------------------------------------------

/// "Copied" / "Saved" feedback: [`trigger`](Self::trigger) it on the click and
/// read [`on`](Self::on) in `render`; it turns itself off after
/// [`FEEDBACK_HOLD`] and re-renders the view then.
#[derive(Debug, Default, Clone)]
pub struct Feedback {
    until: Option<Instant>,
}

impl Feedback {
    pub fn trigger<T: 'static>(&mut self, cx: &mut Context<T>) {
        self.until = Some(Instant::now() + FEEDBACK_HOLD);
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(FEEDBACK_HOLD).await;
            this.update(cx, |_, cx| cx.notify()).ok();
        })
        .detach();
    }

    pub fn on(&self) -> bool {
        self.on_at(Instant::now())
    }

    pub fn on_at(&self, now: Instant) -> bool {
        self.until.is_some_and(|u| now < u)
    }

    /// `idle` normally, `done` while the feedback is up.
    pub fn label(&self, idle: &'static str, done: &'static str) -> &'static str {
        if self.on() { done } else { idle }
    }
}

/// Notices when a keyed value changes between renders, for effects that mark
/// a change (a [`flash`]) and must not fire just because something is shown.
/// Keep one on the view; call [`observe`](Self::observe) in `render`.
#[derive(Debug)]
pub struct Changes<K, V> {
    seen: HashMap<K, (V, u32)>,
}

impl<K, V> Default for Changes<K, V> {
    fn default() -> Self {
        Self {
            seen: HashMap::new(),
        }
    }
}

impl<K: Hash + Eq, V: PartialEq + Clone> Changes<K, V> {
    /// How many times `key`'s value has changed since it was first seen: 0 on
    /// first sight and while it holds, then 1, 2, ... after each change.
    pub fn observe(&mut self, key: K, value: &V) -> u32 {
        match self.seen.get_mut(&key) {
            Some((old, generation)) => {
                if old != value {
                    *old = value.clone();
                    *generation += 1;
                }
                *generation
            }
            None => {
                self.seen.insert(key, (value.clone(), 0));
                0
            }
        }
    }

    /// Forget everything, e.g. when a new run starts.
    pub fn clear(&mut self) {
        self.seen.clear();
    }
}

/// A hand-driven exit (a toast leaving, the outgoing tab): GPUI draws an
/// element only while it is in the tree, so something leaving is kept in the
/// tree by its owner for `duration` and drawn at [`progress`](Self::progress).
#[derive(Debug, Clone, Copy)]
pub struct Exit {
    since: Instant,
    duration: Duration,
}

impl Exit {
    pub fn new(duration: Duration) -> Self {
        Self::starting_at(Instant::now(), duration)
    }

    pub fn starting_at(since: Instant, duration: Duration) -> Self {
        Self { since, duration }
    }

    /// 0 at the start, 1 when gone, eased in.
    pub fn progress_at(&self, now: Instant) -> f32 {
        if self.duration.is_zero() {
            return 1.;
        }
        let t =
            now.saturating_duration_since(self.since).as_secs_f32() / self.duration.as_secs_f32();
        ease_in(t.min(1.))
    }

    pub fn progress(&self) -> f32 {
        self.progress_at(Instant::now())
    }

    pub fn done_at(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.since) >= self.duration
    }

    pub fn done(&self) -> bool {
        self.done_at(Instant::now())
    }
}

#[cfg(test)]
mod tests {
    // Not `super::*`: that brings in gpui's `test` macro, which shadows
    // Rust's own.
    use super::{
        Changes, Exit, FEEDBACK_HOLD, Feedback, STAGGER, STAGGER_CAP, breathe, count_at,
        cubic_bezier, delayed_progress, ease_in, ease_out, gentle_spring, reduced_motion_choice,
        spring_for, stagger_delay,
    };
    use std::time::{Duration, Instant};

    fn close(a: f32, b: f32) -> bool {
        (a - b).abs() < 1e-3
    }

    #[test]
    fn easing_curves_start_at_zero_end_at_one_and_never_go_back() {
        for f in [ease_out as fn(f32) -> f32, ease_in] {
            assert!(close(f(0.), 0.) && close(f(1.), 1.));
            let mut last = 0.;
            for i in 0..=100 {
                let v = f(i as f32 / 100.);
                assert!(v + 1e-4 >= last, "not monotone at {i}");
                last = v;
            }
        }
    }

    #[test]
    fn ease_out_front_loads_the_motion_and_ease_in_holds_it_back() {
        assert!(
            ease_out(0.25) > 0.5,
            "ease-out is mostly there a quarter in"
        );
        assert!(
            ease_in(0.25) < 0.15,
            "ease-in has barely moved a quarter in"
        );
    }

    #[test]
    fn a_linear_bezier_is_the_identity() {
        let f = cubic_bezier(0.25, 0.25, 0.75, 0.75);
        for i in 0..=10 {
            let t = i as f32 / 10.;
            assert!(close(f(t), t));
        }
    }

    #[test]
    fn the_gentle_spring_overshoots_a_little_and_settles_on_one() {
        let peak = (0..=100)
            .map(|i| gentle_spring(i as f32 / 100.))
            .fold(0f32, f32::max);
        assert!(peak > 1. && peak < 1.05, "peak {peak}");
        assert!(close(gentle_spring(1.), 1.) && close(gentle_spring(0.), 0.));
    }

    #[test]
    fn the_breath_starts_fully_opaque_and_dips_to_its_low_halfway() {
        assert!(close(breathe(0., 0.65), 1.));
        assert!(close(breathe(0.5, 0.65), 0.65));
        assert!(close(breathe(1., 0.65), 1.));
    }

    #[test]
    fn siblings_stagger_by_thirty_ms_until_the_cap() {
        assert_eq!(stagger_delay(0), Duration::ZERO);
        assert_eq!(stagger_delay(1), STAGGER);
        assert_eq!(stagger_delay(STAGGER_CAP - 1), STAGGER * 7);
        assert_eq!(stagger_delay(STAGGER_CAP), stagger_delay(STAGGER_CAP - 1));
        assert_eq!(stagger_delay(500), STAGGER * 7);
    }

    #[test]
    fn a_delayed_animation_holds_at_zero_then_runs_its_own_duration() {
        let (d, run) = (Duration::from_millis(100), Duration::from_millis(100));
        assert_eq!(delayed_progress(0.25, d, run), 0.);
        assert_eq!(delayed_progress(0.5, d, run), 0.);
        assert!(close(delayed_progress(0.75, d, run), 0.5));
        assert_eq!(delayed_progress(1., d, run), 1.);
        assert_eq!(delayed_progress(0.3, Duration::ZERO, run), 0.3);
    }

    #[test]
    fn counting_up_runs_from_zero_to_exactly_the_value_without_jitter() {
        assert_eq!(count_at(42., 0., 0), 0.);
        assert_eq!(count_at(42., 1., 0), 42.);
        assert_eq!(count_at(42., 0.5, 0), 21.);
        assert_eq!(count_at(9.87, 1., 1), 9.9);
        let mut last = 0.;
        for i in 0..=50 {
            let v = count_at(137., ease_out(i as f32 / 50.), 0);
            assert_eq!(v, v.round());
            assert!(v >= last);
            last = v;
        }
    }

    #[test]
    fn the_spring_is_critically_damped_so_nothing_overshoots() {
        let (_, zeta) = spring_for(Duration::from_millis(450)).canonical();
        assert!(close(zeta, 1.));
    }

    #[test]
    fn reduced_motion_is_forced_by_any_screenshot_hook_and_the_variable_wins() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        assert_eq!(reduced_motion_choice(env(&[])), None);
        assert_eq!(
            reduced_motion_choice(env(&[("PINNACLE_GUI_REDUCED_MOTION", "1")])),
            Some(true)
        );
        assert_eq!(
            reduced_motion_choice(env(&[("PINNACLE_GUI_README", "/r.html")])),
            Some(true)
        );
        assert_eq!(
            reduced_motion_choice(env(&[("PINNACLE_GUI_SCREENSHOT", "1")])),
            Some(true)
        );
        assert_eq!(
            reduced_motion_choice(env(&[
                ("PINNACLE_GUI_README", "/r.html"),
                ("PINNACLE_GUI_REDUCED_MOTION", "0"),
            ])),
            Some(false)
        );
    }

    #[test]
    fn a_change_counts_only_after_the_first_sighting() {
        let mut c = Changes::<usize, &str>::default();
        assert_eq!(c.observe(1, &"pending"), 0);
        assert_eq!(c.observe(1, &"pending"), 0);
        assert_eq!(c.observe(1, &"done"), 1);
        assert_eq!(c.observe(1, &"done"), 1);
        assert_eq!(
            c.observe(2, &"done"),
            0,
            "first seen already done: no change"
        );
        c.clear();
        assert_eq!(c.observe(1, &"failed"), 0);
    }

    #[test]
    fn feedback_shows_for_the_hold_then_turns_itself_off() {
        let now = Instant::now();
        let f = Feedback {
            until: Some(now + FEEDBACK_HOLD),
        };
        assert!(f.on_at(now));
        assert!(!f.on_at(now + FEEDBACK_HOLD));
        assert!(!Feedback::default().on_at(now));
    }

    #[test]
    fn an_exit_eases_from_zero_to_one_and_reports_done() {
        let t0 = Instant::now();
        let e = Exit::starting_at(t0, Duration::from_millis(140));
        assert_eq!(e.progress_at(t0), 0.);
        assert!(!e.done_at(t0 + Duration::from_millis(70)));
        assert!(close(e.progress_at(t0 + Duration::from_millis(140)), 1.));
        assert!(e.done_at(t0 + Duration::from_millis(140)));
    }
}

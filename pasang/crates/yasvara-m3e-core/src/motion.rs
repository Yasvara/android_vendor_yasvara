// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Material 3 Expressive (M3E), Material 3 Standard, and iOS spring physics.
//!
//! Spring `damping_ratio` and `stiffness` constants for `expressive()` and
//! `standard()` match upstream AndroidX Compose Material 3 tokens verbatim
//! (`ExpressiveMotionTokens.kt` and `StandardMotionTokens.kt`, version 41.1.19).

/// Parameters for a damped harmonic oscillator spring (`m = 1`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpringSpec {
    /// Dimensionless damping ratio (`zeta`).
    /// - `< 1.0`: underdamped (bouncy / overshoot)
    /// - `== 1.0`: critically damped (fastest settling without overshoot)
    /// - `> 1.0`: overdamped (sluggish, no overshoot)
    pub damping_ratio: f32,
    /// Spring stiffness constant (`k = omega_0^2`).
    pub stiffness: f32,
}

impl SpringSpec {
    /// Creates a new [`SpringSpec`] from a damping ratio and stiffness.
    pub const fn new(damping_ratio: f32, stiffness: f32) -> Self {
        Self {
            damping_ratio,
            stiffness,
        }
    }
}

/// Complete set of spatial and effects spring tokens for a UI motion scheme.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MotionScheme {
    pub fast_spatial: SpringSpec,
    pub default_spatial: SpringSpec,
    pub slow_spatial: SpringSpec,
    pub fast_effects: SpringSpec,
    pub default_effects: SpringSpec,
    pub slow_effects: SpringSpec,
}

impl MotionScheme {
    /// Upstream AndroidX Material 3 Expressive motion tokens
    /// (`ExpressiveMotionTokens.kt`, VERSION 41.1.19).
    pub const fn expressive() -> Self {
        Self {
            fast_spatial: SpringSpec::new(0.6, 800.0),
            default_spatial: SpringSpec::new(0.8, 380.0),
            slow_spatial: SpringSpec::new(0.8, 200.0),
            fast_effects: SpringSpec::new(1.0, 3800.0),
            default_effects: SpringSpec::new(1.0, 1600.0),
            slow_effects: SpringSpec::new(1.0, 800.0),
        }
    }

    /// Upstream AndroidX Material 3 Standard motion tokens
    /// (`StandardMotionTokens.kt`, VERSION 41.1.19).
    pub const fn standard() -> Self {
        Self {
            fast_spatial: SpringSpec::new(0.9, 1400.0),
            default_spatial: SpringSpec::new(0.9, 700.0),
            slow_spatial: SpringSpec::new(0.9, 300.0),
            fast_effects: SpringSpec::new(1.0, 3800.0),
            default_effects: SpringSpec::new(1.0, 1600.0),
            slow_effects: SpringSpec::new(1.0, 800.0),
        }
    }

    /// iOS UIKit / SwiftUI snappy & smooth spring feel.
    pub const fn ios() -> Self {
        Self {
            fast_spatial: SpringSpec::new(0.86, 500.0),
            default_spatial: SpringSpec::new(0.86, 380.0),
            slow_spatial: SpringSpec::new(0.92, 260.0),
            fast_effects: SpringSpec::new(1.0, 500.0),
            default_effects: SpringSpec::new(1.0, 380.0),
            slow_effects: SpringSpec::new(1.0, 260.0),
        }
    }
}

/// Stateful 1D damped harmonic oscillator animation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpringAnim {
    pub value: f32,
    pub velocity: f32,
    pub target: f32,
    pub spec: SpringSpec,
}

impl SpringAnim {
    /// Creates a new spring animation initially settled at `initial`.
    pub const fn new(initial: f32, spec: SpringSpec) -> Self {
        Self {
            value: initial,
            velocity: 0.0,
            target: initial,
            spec,
        }
    }

    /// Creates a new spring animation moving from `initial` toward `target`
    /// with zero initial velocity.
    pub const fn with_target(initial: f32, target: f32, spec: SpringSpec) -> Self {
        Self {
            value: initial,
            velocity: 0.0,
            target,
            spec,
        }
    }

    /// Updates the target value while preserving instantaneous `value` and
    /// `velocity` for smooth mid-flight retargeting and reversal.
    pub fn set_target(&mut self, new_target: f32) {
        self.target = new_target;
    }

    /// Advances the spring by `dt_secs` seconds using the exact closed-form
    /// solution to `x'' + 2 * zeta * omega_0 * x' + omega_0^2 * x = 0`
    /// evaluated in `f64` for stability across all stiffness and timestep regimes.
    ///
    /// Handles underdamped (`zeta < 1`), critically damped (`zeta == 1`),
    /// and overdamped (`zeta > 1`) regimes seamlessly.
    pub fn step(&mut self, dt_secs: f32) {
        if !dt_secs.is_finite() || dt_secs <= 0.0 {
            return;
        }
        let stiffness = self.spec.stiffness as f64;
        if !stiffness.is_finite() || stiffness <= 0.0 {
            return;
        }

        let t = dt_secs as f64;
        let omega_0 = stiffness.sqrt();
        let zeta = (self.spec.damping_ratio as f64).max(0.0);

        let target = self.target as f64;
        let x0 = (self.value as f64) - target;
        let v0 = self.velocity as f64;

        const CRIT_EPS: f64 = 1e-6;

        let (x, v) = if (zeta - 1.0).abs() <= CRIT_EPS {
            // Critically damped: x(t) = e^(-w0*t) * (A + B*t)
            let a = x0;
            let b = v0 + omega_0 * x0;
            let decay = (-omega_0 * t).exp();
            let pos = decay * (a + b * t);
            let vel = decay * (b - omega_0 * (a + b * t));
            (pos, vel)
        } else if zeta < 1.0 {
            // Underdamped: x(t) = e^(-zeta*w0*t) * (A*cos(wd*t) + B*sin(wd*t))
            let omega_d = omega_0 * (1.0 - zeta * zeta).sqrt();
            let a = x0;
            let b = (v0 + zeta * omega_0 * x0) / omega_d;
            let decay = (-zeta * omega_0 * t).exp();
            let (s, c) = (omega_d * t).sin_cos();
            let pos = decay * (a * c + b * s);
            let vel = decay * ((b * omega_d - zeta * omega_0 * a) * c - (a * omega_d + zeta * omega_0 * b) * s);
            (pos, vel)
        } else {
            // Overdamped: x(t) = c1*e^(r1*t) + c2*e^(r2*t)
            let gamma = omega_0 * (zeta * zeta - 1.0).sqrt();
            let r1 = -omega_0 * zeta + gamma;
            let r2 = -omega_0 * zeta - gamma;
            let c1 = (v0 - r2 * x0) / (2.0 * gamma);
            let c2 = (r1 * x0 - v0) / (2.0 * gamma);
            let e1 = (r1 * t).exp();
            let e2 = (r2 * t).exp();
            let pos = c1 * e1 + c2 * e2;
            let vel = c1 * r1 * e1 + c2 * r2 * e2;
            (pos, vel)
        };

        self.value = (target + x) as f32;
        self.velocity = v as f32;
    }

    /// Returns `true` when both displacement from `target` and instantaneous
    /// velocity are within `threshold`.
    pub fn is_settled(&self, threshold: f32) -> bool {
        let eps = threshold.abs();
        (self.value - self.target).abs() <= eps && self.velocity.abs() <= eps
    }
}

/// Samples a unit step response (`0.0 -> 1.0`, zero initial velocity) for
/// `spec` at each timestamp in `times_ms` (milliseconds).
pub fn sample_curve(spec: SpringSpec, times_ms: &[f32]) -> Vec<f32> {
    let mut out = Vec::with_capacity(times_ms.len());
    for &t_ms in times_ms {
        let mut anim = SpringAnim::with_target(0.0, 1.0, spec);
        if t_ms > 0.0 {
            anim.step(t_ms * 0.001);
        }
        out.push(anim.value);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expressive_tokens_match_androidx_verbatim() {
        let m = MotionScheme::expressive();
        assert_eq!(m.fast_spatial, SpringSpec::new(0.6, 800.0));
        assert_eq!(m.default_spatial, SpringSpec::new(0.8, 380.0));
        assert_eq!(m.slow_spatial, SpringSpec::new(0.8, 200.0));
        assert_eq!(m.fast_effects, SpringSpec::new(1.0, 3800.0));
        assert_eq!(m.default_effects, SpringSpec::new(1.0, 1600.0));
        assert_eq!(m.slow_effects, SpringSpec::new(1.0, 800.0));
    }

    #[test]
    fn standard_tokens_match_androidx_verbatim() {
        let m = MotionScheme::standard();
        assert_eq!(m.fast_spatial, SpringSpec::new(0.9, 1400.0));
        assert_eq!(m.default_spatial, SpringSpec::new(0.9, 700.0));
        assert_eq!(m.slow_spatial, SpringSpec::new(0.9, 300.0));
        assert_eq!(m.fast_effects, SpringSpec::new(1.0, 3800.0));
        assert_eq!(m.default_effects, SpringSpec::new(1.0, 1600.0));
        assert_eq!(m.slow_effects, SpringSpec::new(1.0, 800.0));
    }

    #[test]
    fn ios_scheme_tokens() {
        let m = MotionScheme::ios();
        assert_eq!(m.fast_spatial, SpringSpec::new(0.86, 500.0));
        assert_eq!(m.default_spatial, SpringSpec::new(0.86, 380.0));
        assert_eq!(m.slow_spatial, SpringSpec::new(0.92, 260.0));
        assert_eq!(m.fast_effects, SpringSpec::new(1.0, 500.0));
        assert_eq!(m.default_effects, SpringSpec::new(1.0, 380.0));
        assert_eq!(m.slow_effects, SpringSpec::new(1.0, 260.0));
    }

    #[test]
    fn all_damping_regimes_settle_to_target() {
        let specs = [
            MotionScheme::expressive().fast_spatial,    // underdamped (0.6)
            MotionScheme::expressive().default_effects, // critically damped (1.0)
            SpringSpec::new(1.5, 400.0),                // overdamped (1.5)
        ];

        for spec in specs {
            let mut anim = SpringAnim::with_target(0.0, 1.0, spec);
            assert!(!anim.is_settled(1e-3));
            for _ in 0..240 {
                anim.step(1.0 / 120.0); // 2.0 seconds total
            }
            assert!(
                anim.is_settled(1e-3),
                "spec {:?} failed to settle: val={}, vel={}",
                spec,
                anim.value,
                anim.velocity
            );
            assert!((anim.value - 1.0).abs() < 1e-3);
        }
    }

    #[test]
    fn expressive_spatial_spring_overshoots_while_effects_does_not() {
        let expressive = MotionScheme::expressive();
        let times_ms: Vec<f32> = (0..=400).map(|ms| ms as f32).collect();

        let spatial_curve = sample_curve(expressive.fast_spatial, &times_ms);
        let spatial_peak = spatial_curve
            .iter()
            .copied()
            .fold(f32::NEG_INFINITY, f32::max);
        // For zeta = 0.6, theoretical peak overshoot is 1 + exp(-pi*0.6/0.8) ~= 1.0948.
        assert!(
            spatial_peak > 1.08 && spatial_peak < 1.11,
            "expected ~9.5% overshoot for expressive fast_spatial, got peak {}",
            spatial_peak
        );

        let effects_curve = sample_curve(expressive.default_effects, &times_ms);
        let effects_peak = effects_curve
            .iter()
            .copied()
            .fold(f32::NEG_INFINITY, f32::max);
        assert!(
            effects_peak <= 1.0 + 1e-5,
            "critically damped effects spring must not overshoot, got {}",
            effects_peak
        );
    }

    #[test]
    fn mid_flight_reversal_at_80ms_preserves_velocity_and_reverses_smoothly() {
        let spec = MotionScheme::expressive().default_spatial;
        let mut anim = SpringAnim::with_target(0.0, 1.0, spec);

        // Advance 80ms at 120Hz (or exact 1ms steps for precision).
        for _ in 0..80 {
            anim.step(0.001);
        }
        let val_at_80ms = anim.value;
        let vel_at_80ms = anim.velocity;
        assert!(val_at_80ms > 0.1 && val_at_80ms < 1.0);
        assert!(vel_at_80ms > 0.0, "should still have positive velocity at 80ms");

        // Reverse target back to 0.0 mid-flight.
        anim.set_target(0.0);
        assert_eq!(anim.value, val_at_80ms);
        assert_eq!(anim.velocity, vel_at_80ms);

        // Immediately after reversal (1ms later), momentum carries it slightly further
        // before decelerating and turning around — no discontinuous position jump!
        anim.step(0.001);
        assert!(
            anim.value > val_at_80ms,
            "positive velocity should carry animation smoothly past reversal point"
        );
        assert!(
            anim.velocity < vel_at_80ms,
            "restoring force toward 0.0 should decelerate velocity"
        );

        // Run for 2 seconds and verify it settles cleanly back to 0.0.
        for _ in 0..2000 {
            anim.step(0.001);
        }
        assert!(anim.is_settled(1e-3));
        assert!(anim.value.abs() < 1e-3);
    }

    #[test]
    fn closed_form_matches_multi_step_integration() {
        // Exact closed-form stepping should be invariant to step size!
        let specs = [
            MotionScheme::expressive().fast_spatial,
            MotionScheme::expressive().default_effects,
            SpringSpec::new(1.4, 300.0),
        ];
        for spec in specs {
            let mut single = SpringAnim::with_target(0.0, 1.0, spec);
            single.step(0.25);

            let mut multi = SpringAnim::with_target(0.0, 1.0, spec);
            for _ in 0..25 {
                multi.step(0.01);
            }

            assert!((single.value - multi.value).abs() < 1e-5);
            assert!((single.velocity - multi.velocity).abs() < 1e-4);
        }
    }
}

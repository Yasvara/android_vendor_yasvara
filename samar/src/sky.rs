// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! A plausible satellite view to accompany simulated fixes: multi-constellation, slowly
//! drifting geometry, signal strength that follows elevation.

use crate::rng::Rng;

pub const GPS: u8 = 1;
pub const GLONASS: u8 = 3;
pub const QZSS: u8 = 4;
pub const BEIDOU: u8 = 5;
pub const GALILEO: u8 = 6;

const L1_HZ: f32 = 1_575_420_000.0;
const L5_HZ: f32 = 1_176_450_000.0;
const B1I_HZ: f32 = 1_561_098_000.0;
/// GLONASS FDMA: each satellite transmits on 1602 MHz + k * 562.5 kHz.
const G1_BASE_HZ: f64 = 1_602_000_000.0;
const G1_STEP_HZ: f64 = 562_500.0;
/// Frequency channel by orbital slot; antipodal pairs share one.
const GLONASS_FCN: [i8; 24] = [
    1, -4, 5, 6, 1, -4, 5, 6, -2, -7, 0, -1, -2, -7, 0, -1, 4, -3, 3, 2, 4, -3, 3, 2,
];
const MASK_DEG: f32 = 7.0;
const HORIZON_DIP_DEG: f32 = 30.0;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SatView {
    pub constellation: u8,
    pub svid: u16,
    pub cn0: f32,
    pub elevation: f32,
    pub azimuth: f32,
    pub carrier_hz: f32,
    pub used_in_fix: bool,
}

#[derive(Clone, Debug, Default)]
struct Orbits {
    constellation: Vec<u8>,
    svid: Vec<u16>,
    carrier_hz: Vec<f32>,
    az0: Vec<f32>,
    el_peak: Vec<f32>,
    phase: Vec<f32>,
    /// Radians of pass phase per second; 0 for a geostationary satellite.
    rate: Vec<f32>,
    az_rate: Vec<f32>,
    cn0_bias: Vec<f32>,
}

impl Orbits {
    fn len(&self) -> usize {
        self.constellation.len()
    }

    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        constellation: u8,
        svid: u16,
        carrier_hz: f32,
        az0: f32,
        el_peak: f32,
        phase: f32,
        rate: f32,
        az_rate: f32,
        cn0_bias: f32,
    ) {
        self.constellation.push(constellation);
        self.svid.push(svid);
        self.carrier_hz.push(carrier_hz);
        self.az0.push(az0);
        self.el_peak.push(el_peak);
        self.phase.push(phase);
        self.rate.push(rate);
        self.az_rate.push(az_rate);
        self.cn0_bias.push(cn0_bias);
    }
}

#[derive(Clone, Debug)]
pub struct Sky {
    orbits: Orbits,
    rng: Rng,
}

impl Sky {
    /// A full constellation set, as a multi-band receiver near the equator in Asia tracks it.
    pub fn new(seed: u64) -> Sky {
        let mut rng = Rng::new(seed ^ 0x5A7E_11);
        let mut orbits = Orbits::default();
        let push_medium = |orbits: &mut Orbits, rng: &mut Rng, constellation: u8, svid: u16, carrier_hz: f32| {
            let az0 = rng.range(0.0, 360.0) as f32;
            let el_peak = rng.range(30.0, 88.0) as f32;
            let phase = rng.range(-core::f64::consts::PI, core::f64::consts::PI) as f32;
            let rate = (rng.range(1.0, 1.6) * core::f64::consts::PI / (5.5 * 3600.0)) as f32;
            let az_rate = rng.range(-0.004, 0.004) as f32;
            let cn0_bias = rng.range(-3.0, 3.0) as f32;
            orbits.push(constellation, svid, carrier_hz, az0, el_peak, phase, rate, az_rate, cn0_bias);
        };
        let push_parked = |orbits: &mut Orbits, rng: &mut Rng, constellation: u8, svid: u16, carrier_hz: f32, el: (f64, f64)| {
            let az0 = rng.range(0.0, 360.0) as f32;
            let el_peak = rng.range(el.0, el.1) as f32;
            let az_rate = rng.range(-0.0005, 0.0005) as f32;
            let cn0_bias = rng.range(-2.0, 2.0) as f32;
            orbits.push(constellation, svid, carrier_hz, az0, el_peak, 0.0, 0.0, az_rate, cn0_bias);
        };
        for svid in 1..=31 {
            push_medium(&mut orbits, &mut rng, GPS, svid, L1_HZ);
        }
        for svid in 1..=24u16 {
            let hz = G1_BASE_HZ + GLONASS_FCN[svid as usize - 1] as f64 * G1_STEP_HZ;
            push_medium(&mut orbits, &mut rng, GLONASS, svid, hz as f32);
        }
        for svid in [1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13, 15, 19, 21, 24, 25, 26, 27, 30, 31, 33, 34, 36] {
            push_medium(&mut orbits, &mut rng, GALILEO, svid, L1_HZ);
        }
        // BeiDou GEO and IGSO satellites sit over Asia and stay up all day.
        for svid in [1, 2, 3, 4, 5, 59, 60] {
            push_parked(&mut orbits, &mut rng, BEIDOU, svid, B1I_HZ, (25.0, 80.0));
        }
        for svid in [6, 7, 8, 9, 10, 13, 16, 38, 39, 40] {
            push_parked(&mut orbits, &mut rng, BEIDOU, svid, B1I_HZ, (15.0, 75.0));
        }
        for svid in (19..=37).chain(41..=46) {
            push_medium(&mut orbits, &mut rng, BEIDOU, svid, B1I_HZ);
        }
        for svid in [193, 194, 195, 199] {
            push_parked(&mut orbits, &mut rng, QZSS, svid, L1_HZ, (10.0, 60.0));
        }
        // Second band: L5 on newer GPS blocks and QZSS, E5a on Galileo, B1C/B2a on BeiDou-3.
        let base_len = orbits.len();
        for i in 0..base_len {
            let constellation = orbits.constellation[i];
            let svid = orbits.svid[i];
            let rate = orbits.rate[i];
            let (chance, hz, loss) = match constellation {
                GPS => (0.35, L5_HZ, 2.0f32),
                GALILEO => (0.3, L5_HZ, 2.5f32),
                QZSS => (1.0, L5_HZ, 2.0f32),
                BEIDOU if svid >= 19 && rate != 0.0 => (
                    0.2,
                    if rng.range(0.0, 1.0) < 0.5 { L5_HZ } else { L1_HZ },
                    3.0f32,
                ),
                _ => continue,
            };
            if rng.range(0.0, 1.0) < chance {
                let az0 = orbits.az0[i];
                let el_peak = orbits.el_peak[i];
                let phase = orbits.phase[i];
                let az_rate = orbits.az_rate[i];
                let cn0_bias = orbits.cn0_bias[i] - loss;
                orbits.push(constellation, svid, hz, az0, el_peak, phase, rate, az_rate, cn0_bias);
            }
        }
        Sky { orbits, rng }
    }

    /// Satellites above the mask at `now_ns`; at most `max_used` are flagged as in the fix.
    pub fn view(&mut self, now_ns: i64, max_used: usize) -> Vec<SatView> {
        let mut out = Vec::with_capacity(self.orbits.len());
        self.view_into(now_ns, max_used, &mut out);
        out
    }

    /// Populates `out` in-place with satellites above the mask at `now_ns`.
    pub fn view_into(&mut self, now_ns: i64, max_used: usize, out: &mut Vec<SatView>) {
        out.clear();
        let n = self.orbits.len();
        if out.capacity() < n {
            out.reserve(n - out.capacity());
        }
        let t = (now_ns as f64 / 1e9) as f32;
        let az_t = t * 57.3;

        #[cfg(target_arch = "aarch64")]
        {
            let chunks = n & !3;
            let mut i = 0;
            while i < chunks {
                // SAFETY: `i + 4 <= n` and all SoA columns share length `n`; NEON is baseline on aarch64.
                unsafe {
                    self.eval_quad_neon(i, t, az_t, out);
                }
                i += 4;
            }
            for i in chunks..n {
                self.eval_scalar(i, t, az_t, out);
            }
        }

        #[cfg(not(target_arch = "aarch64"))]
        {
            for i in 0..n {
                self.eval_scalar(i, t, az_t, out);
            }
        }

        if max_used > 0 {
            if out.len() > max_used {
                out.select_nth_unstable_by(max_used - 1, |a, b| b.cn0.total_cmp(&a.cn0));
            }
            for s in out.iter_mut().take(max_used) {
                if s.cn0 >= 22.0 {
                    s.used_in_fix = true;
                }
            }
        }
    }

    #[inline]
    fn eval_scalar(&mut self, i: usize, t: f32, az_t: f32, out: &mut Vec<SatView>) {
        let rate = self.orbits.rate[i];
        let p = self.orbits.phase[i] + rate * t;
        // Each pass rises and sets on a cosine; wrap so the sky never empties.
        let tau = core::f32::consts::TAU;
        let wrapped = p - (p * (1.0 / tau)).round() * tau;
        // The horizon cuts each pass below its midpoint, so a medium orbit is up about a third
        // of the time; a parked satellite holds its elevation.
        let el_peak = self.orbits.el_peak[i];
        let el = if rate == 0.0 {
            el_peak
        } else {
            (el_peak + HORIZON_DIP_DEG) * wrapped.cos() - HORIZON_DIP_DEG
        };
        if el < MASK_DEG {
            return;
        }
        let az_raw = self.orbits.az0[i] + self.orbits.az_rate[i] * az_t + wrapped * 40.0;
        let mut az = az_raw - (az_raw * (1.0 / 360.0)).floor() * 360.0;
        if az >= 360.0 {
            az = 0.0;
        }
        let cn0 = (20.0 + 0.26 * el + self.orbits.cn0_bias[i] + self.rng.gauss() as f32 * 0.8)
            .clamp(12.0, 48.0);
        out.push(SatView {
            constellation: self.orbits.constellation[i],
            svid: self.orbits.svid[i],
            cn0,
            elevation: el,
            azimuth: az,
            carrier_hz: self.orbits.carrier_hz[i],
            used_in_fix: false,
        });
    }

    #[cfg(target_arch = "aarch64")]
    #[inline]
    unsafe fn eval_quad_neon(&mut self, i: usize, t: f32, az_t: f32, out: &mut Vec<SatView>) {
        use core::arch::aarch64::*;

        let phase = vld1q_f32(self.orbits.phase.as_ptr().add(i));
        let rate = vld1q_f32(self.orbits.rate.as_ptr().add(i));
        let el_peak = vld1q_f32(self.orbits.el_peak.as_ptr().add(i));

        let p = vfmaq_f32(phase, rate, vdupq_n_f32(t));
        let tau = vdupq_n_f32(core::f32::consts::TAU);
        let inv_tau = vdupq_n_f32(1.0 / core::f32::consts::TAU);
        let wrapped = vfmsq_f32(p, vrndnq_f32(vmulq_f32(p, inv_tau)), tau);

        let dip = vdupq_n_f32(HORIZON_DIP_DEG);
        let cos_w = cos_f32x4(wrapped);
        let el_med = vsubq_f32(vmulq_f32(vaddq_f32(el_peak, dip), cos_w), dip);
        let is_parked = vceqq_f32(rate, vdupq_n_f32(0.0));
        let el = vbslq_f32(is_parked, el_peak, el_med);

        let vis = vcgeq_f32(el, vdupq_n_f32(MASK_DEG));
        if vmaxvq_u32(vis) == 0 {
            return;
        }

        let az0 = vld1q_f32(self.orbits.az0.as_ptr().add(i));
        let az_rate = vld1q_f32(self.orbits.az_rate.as_ptr().add(i));
        let az_raw = vfmaq_f32(
            vfmaq_f32(az0, az_rate, vdupq_n_f32(az_t)),
            wrapped,
            vdupq_n_f32(40.0),
        );
        let v360 = vdupq_n_f32(360.0);
        let az_mod = vfmsq_f32(
            az_raw,
            vrndmq_f32(vmulq_f32(az_raw, vdupq_n_f32(1.0 / 360.0))),
            v360,
        );
        let az = vbslq_f32(vcgeq_f32(az_mod, v360), vdupq_n_f32(0.0), az_mod);

        let mut mask_arr = [0u32; 4];
        vst1q_u32(mask_arr.as_mut_ptr(), vis);
        let mut noise_arr = [0.0f32; 4];
        for lane in 0..4 {
            if mask_arr[lane] != 0 {
                noise_arr[lane] = self.rng.gauss() as f32;
            }
        }
        let bias = vld1q_f32(self.orbits.cn0_bias.as_ptr().add(i));
        let noise = vld1q_f32(noise_arr.as_ptr());
        let cn0_raw = vfmaq_f32(
            vfmaq_f32(vaddq_f32(vdupq_n_f32(20.0), bias), el, vdupq_n_f32(0.26)),
            noise,
            vdupq_n_f32(0.8),
        );
        let cn0 = vminq_f32(vmaxq_f32(cn0_raw, vdupq_n_f32(12.0)), vdupq_n_f32(48.0));

        let mut el_arr = [0.0f32; 4];
        let mut az_arr = [0.0f32; 4];
        let mut cn0_arr = [0.0f32; 4];
        vst1q_f32(el_arr.as_mut_ptr(), el);
        vst1q_f32(az_arr.as_mut_ptr(), az);
        vst1q_f32(cn0_arr.as_mut_ptr(), cn0);

        for lane in 0..4 {
            if mask_arr[lane] != 0 {
                let idx = i + lane;
                out.push(SatView {
                    constellation: self.orbits.constellation[idx],
                    svid: self.orbits.svid[idx],
                    cn0: cn0_arr[lane],
                    elevation: el_arr[lane],
                    azimuth: az_arr[lane],
                    carrier_hz: self.orbits.carrier_hz[idx],
                    used_in_fix: false,
                });
            }
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn cos_f32x4(x: core::arch::aarch64::float32x4_t) -> core::arch::aarch64::float32x4_t {
    use core::arch::aarch64::*;
    let pi = vdupq_n_f32(core::f32::consts::PI);
    let half_pi = vdupq_n_f32(core::f32::consts::FRAC_PI_2);
    let ax = vabsq_f32(x);
    let over = vcgtq_f32(ax, half_pi);
    let xr = vbslq_f32(over, vsubq_f32(pi, ax), ax);
    let x2 = vmulq_f32(xr, xr);
    let mut y = vdupq_n_f32(2.476_09e-5);
    y = vfmaq_f32(vdupq_n_f32(-1.388_839_7e-3), y, x2);
    y = vfmaq_f32(vdupq_n_f32(4.166_664_2e-2), y, x2);
    y = vfmaq_f32(vdupq_n_f32(-0.5), y, x2);
    y = vfmaq_f32(vdupq_n_f32(1.0), y, x2);
    vbslq_f32(over, vnegq_f32(y), y)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sky_is_plausible_all_day() {
        for seed in 0..32 {
            let mut sky = Sky::new(seed);
            check_day(&mut sky);
        }
    }

    fn check_day(sky: &mut Sky) {
        for minute in (0..(24 * 60)).step_by(3) {
            let v = sky.view(minute * 60 * 1_000_000_000, 28);
            let used = v.iter().filter(|s| s.used_in_fix).count();
            assert!((45..=100).contains(&v.len()), "{} visible at minute {minute}", v.len());
            assert!((14..=28).contains(&used), "{used} used at minute {minute}");
            for s in &v {
                assert!((MASK_DEG as f32..=90.0).contains(&s.elevation));
                if s.constellation == GLONASS {
                    assert!((1_598e6..1_606e6).contains(&s.carrier_hz));
                }
                assert!((0.0..360.0).contains(&s.azimuth));
                assert!(s.svid >= 1);
            }
        }
    }

    #[test]
    fn geometry_drifts_slowly() {
        let mut sky = Sky::new(3);
        let a = sky.view(0, 14);
        let b = sky.view(1_000_000_000, 14);
        for s in &a {
            if let Some(t) = b.iter().find(|t| t.svid == s.svid && t.constellation == s.constellation && t.carrier_hz == s.carrier_hz) {
                assert!((s.elevation - t.elevation).abs() < 0.1);
            }
        }
    }
}

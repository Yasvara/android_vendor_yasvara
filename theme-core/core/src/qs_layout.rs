// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! HyperOS 4 (`OS4.0.4.0.XOLCNXM`) 1:1 4-column universal grid geometry & Folme→Compose springs.
//!
//! All dimensions match `lab/qs-hyperos-research/tokens.json` directly so SystemUI and Laras
//! previews share identical metrics.

use core::f32::consts::PI;

/// Exact HyperOS 4 universal grid metrics (in dp).
pub const HYPEROS4_COLS_PORTRAIT: u32 = 4;
pub const HYPEROS4_PANEL_WIDTH_DP: f32 = 325.0;
pub const HYPEROS4_UNIVERSAL_MARGIN_DP: f32 = 6.0;
pub const HYPEROS4_GUTTER_H_DP: f32 = 12.0;
pub const HYPEROS4_GUTTER_V_DP: f32 = 14.0;
pub const HYPEROS4_CORNER_RADIUS_DP: f32 = 24.0;
pub const HYPEROS4_ROW1_HEIGHT_DP: f32 = 71.5;
pub const HYPEROS4_ROW2_HEIGHT_DP: f32 = 157.0; // 71.5 * 2 + 14.0
pub const HYPEROS4_HEADER_HEIGHT_DP: f32 = 125.0;
pub const HYPEROS4_HEADER_TOP_PAD_DP: f32 = 51.27;
pub const HYPEROS4_TILE_CIRCLE_DP: f32 = 68.0;
pub const HYPEROS4_TILE_ICON_DP: f32 = 34.0;
pub const HYPEROS4_SLIDER_ICON_DP: f32 = 34.0;
pub const HYPEROS4_SLIDER_ICON_BOTTOM_DP: f32 = 17.0;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ComposeSpring {
    pub damping_ratio: f32,
    pub stiffness: f32,
}

/// Converts a Xiaomi Folme `spring(damping, response)` into a Jetpack Compose `SpringSpec`.
/// Formula: `omega_n = 2*pi / response`, `stiffness = omega_n^2`.
pub fn folme_to_compose_spring(damping: f32, response: f32) -> ComposeSpring {
    let r = response.clamp(0.05, 5.0);
    let omega = (2.0 * PI) / r;
    ComposeSpring {
        damping_ratio: damping.clamp(0.2, 2.0),
        stiffness: omega * omega,
    }
}

/// Staggered row reveal spring for HyperOS 4 pull-down (`AnimatorConfigHelper`).
/// `row_index` in `0..=4` interpolates `(damping: 1.0 -> 1.3, response: 0.37 -> 0.70)`.
pub fn hyperos4_row_reveal_spring(row_index: u32) -> ComposeSpring {
    let t = (row_index.min(4) as f32) / 4.0;
    let damping = 1.0 + 0.30 * t;
    let response = 0.37 + 0.33 * t;
    folme_to_compose_spring(damping, response)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GridMetrics {
    pub content_width_dp: f32,
    pub side_padding_dp: f32,
    pub col_width_dp: f32,
    pub row1_height_dp: f32,
    pub row2_height_dp: f32,
}

/// Solves responsive 4-column portrait panel geometry preserving HyperOS 4 aspect ratios.
pub fn solve_hyperos4_portrait_grid(screen_width_dp: f32) -> GridMetrics {
    let min_side = 16.0f32;
    let avail = (screen_width_dp - 2.0 * min_side).max(260.0);
    let content_width = avail.min(HYPEROS4_PANEL_WIDTH_DP.max(avail.min(368.0)));
    let side_padding = ((screen_width_dp - content_width) * 0.5).max(min_side);
    let col_width = (content_width - 3.0 * HYPEROS4_GUTTER_H_DP) / 4.0;
    let scale = (content_width / HYPEROS4_PANEL_WIDTH_DP).clamp(0.85, 1.15);
    let row1 = HYPEROS4_ROW1_HEIGHT_DP * scale;
    let row2 = row1 * 2.0 + HYPEROS4_GUTTER_V_DP;
    GridMetrics {
        content_width_dp: content_width,
        side_padding_dp: side_padding,
        col_width_dp: col_width,
        row1_height_dp: row1,
        row2_height_dp: row2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folme_springs_match_hyperos4_tokens() {
        let blur = folme_to_compose_spring(0.90, 0.35);
        assert!((blur.stiffness - 322.27).abs() < 0.5);
        let switch_trans = folme_to_compose_spring(1.0, 0.20);
        assert!((switch_trans.stiffness - 986.96).abs() < 0.5);
        let top = hyperos4_row_reveal_spring(0);
        let bot = hyperos4_row_reveal_spring(4);
        assert!(top.stiffness > bot.stiffness);
    }

    #[test]
    fn grid_preserves_2row_invariant() {
        let g = solve_hyperos4_portrait_grid(411.0);
        assert!((g.row2_height_dp - (g.row1_height_dp * 2.0 + HYPEROS4_GUTTER_V_DP)).abs() < 1e-4);
        assert!(g.side_padding_dp >= 16.0);
    }
}

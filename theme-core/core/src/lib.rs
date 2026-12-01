// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara Theme Core — zero-dependency Rust SSOT for:
//! - `yasvara_theme` v2 schema & v1 migration (`schema`)
//! - HyperOS 4 (1:1 `OS4.0.4.0.XOLCNXM`) 4-column universal grid & Folme→Compose springs (`qs_layout`)
//! - Single-pass SFNT font & color-emoji validator + `head.fontRevision` re-stamper (`sfnt`)
//! - `.ytheme` v2 ZIP validator & SHA-256 (`ytheme`)
//! - `healthd` offline charger `animation.txt` & multi-frame PNG validator (`charger_pack`)
//! - `bootanimation.zip` & `desc.txt` validator (`bootanim_pack`)

pub mod bootanim_pack;
pub mod charger_pack;
pub mod qs_layout;
pub mod schema;
pub mod sfnt;
pub mod ytheme;

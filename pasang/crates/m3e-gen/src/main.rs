// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `m3e-gen` — Zero-dependency Pure Rust Kotlin-to-Rust Material 3 Expressive (M3E)
//! token, shape, and icon code generator.

pub mod lexer;
pub mod shape_icon_emitter;
pub mod shape_icon_parser;
pub mod token_emitter;
pub mod token_parser;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

fn print_usage() {
    eprintln!(
        "m3e-gen — Kotlin M3E -> Pure Rust codegen\n\
         USAGE:\n\
           m3e-gen --tokens-dir <dir> [--shapes <MaterialShapes.kt>] [--icons-dir <dir>] --out <out_dir>"
    );
}

fn collect_files_with_ext(dir: &Path, ext: &str) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    if !dir.is_dir() {
        return Ok(out);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() {
            if let Some(e) = path.extension().and_then(|s| s.to_str()) {
                if e.eq_ignore_ascii_case(ext) {
                    out.push(path);
                }
            }
        }
    }
    out.sort();
    Ok(out)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut tokens_dir: Option<PathBuf> = None;
    let mut shapes_file: Option<PathBuf> = None;
    let mut icons_dir: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tokens-dir" if i + 1 < args.len() => {
                tokens_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--shapes" if i + 1 < args.len() => {
                shapes_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--icons-dir" if i + 1 < args.len() => {
                icons_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--out" if i + 1 < args.len() => {
                out_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-h" | "--help" => {
                print_usage();
                return;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                print_usage();
                process::exit(2);
            }
        }
    }

    let tokens_dir = match tokens_dir {
        Some(p) => p,
        None => {
            eprintln!("Error: --tokens-dir is required");
            print_usage();
            process::exit(2);
        }
    };
    let out_dir = match out_dir {
        Some(p) => p,
        None => {
            eprintln!("Error: --out is required");
            print_usage();
            process::exit(2);
        }
    };

    if let Err(e) = fs::create_dir_all(&out_dir) {
        eprintln!("Failed to create output dir {}: {e}", out_dir.display());
        process::exit(1);
    }

    // 1. Parse and emit all Kotlin *Tokens.kt files
    let kt_files = match collect_files_with_ext(&tokens_dir, "kt") {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Failed to read tokens dir {}: {e}", tokens_dir.display());
            process::exit(1);
        }
    };
    let mut parsed_files = Vec::with_capacity(kt_files.len());
    for path in &kt_files {
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown.kt");
        let src = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Failed to read {}: {e}", path.display());
                process::exit(1);
            }
        };
        let _tok_count = lexer::tokenize(&src).len();
        parsed_files.push(token_parser::parse_token_file(fname, &src));
    }

    let out_tokens_dir = out_dir.join("tokens");
    let token_stats = match token_emitter::emit_tokens(&parsed_files, &out_tokens_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to emit tokens: {e}");
            process::exit(1);
        }
    };

    // 2. Parse and emit MaterialShapes.kt
    let parsed_shapes = if let Some(sf) = &shapes_file {
        match fs::read_to_string(sf) {
            Ok(src) => shape_icon_parser::parse_material_shapes(&src),
            Err(e) => {
                eprintln!("Failed to read shapes file {}: {e}", sf.display());
                process::exit(1);
            }
        }
    } else {
        Vec::new()
    };
    let shapes_count =
        match shape_icon_emitter::emit_shapes(&parsed_shapes, &out_dir.join("shapes.rs")) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("Failed to emit shapes.rs: {e}");
                process::exit(1);
            }
        };

    // 3. Parse and emit Icons (builtin Material Symbols + optional external .kt / .xml icons)
    let mut parsed_icons = shape_icon_emitter::builtin_recovery_icons();
    if let Some(idir) = &icons_dir {
        if let Ok(kt_icons) = collect_files_with_ext(idir, "kt") {
            for p in kt_icons {
                if let Ok(src) = fs::read_to_string(&p) {
                    let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("icon.kt");
                    if let Some(ic) = shape_icon_parser::parse_kotlin_icon(fname, &src) {
                        parsed_icons.push(ic);
                    }
                }
            }
        }
        if let Ok(xml_icons) = collect_files_with_ext(idir, "xml") {
            for p in xml_icons {
                if let Ok(src) = fs::read_to_string(&p) {
                    let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("icon.xml");
                    if let Some(ic) = shape_icon_parser::parse_xml_vector_icon(fname, &src) {
                        parsed_icons.push(ic);
                    }
                }
            }
        }
    }
    let icons_count =
        match shape_icon_emitter::emit_icons(&parsed_icons, &out_dir.join("icons.rs")) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("Failed to emit icons.rs: {e}");
                process::exit(1);
            }
        };

    // 4. Emit generated/mod.rs
    let mod_rs = "// SPDX-FileCopyrightText: The Yasvara Project\n\
                  // SPDX-License-Identifier: Apache-2.0\n\n\
                  //! Auto-generated Material 3 Expressive tokens, shapes, and icons from upstream AndroidX Kotlin.\n\
                  //! Regenerate with `m3e-gen`.\n\n\
                  #![allow(dead_code, clippy::all)]\n\n\
                  pub mod icons;\n\
                  pub mod shapes;\n\
                  pub mod tokens;\n";
    if let Err(e) = fs::write(out_dir.join("mod.rs"), mod_rs) {
        eprintln!("Failed to write generated/mod.rs: {e}");
        process::exit(1);
    }

    println!(
        "m3e-gen complete:\n  tokens: {} files, {} enums, {} consts ({} skipped)\n  shapes: {}\n  icons:  {}\n  out:    {}",
        token_stats.files_emitted,
        token_stats.enums_emitted,
        token_stats.consts_emitted,
        token_stats.skipped_entries,
        shapes_count,
        icons_count,
        out_dir.display()
    );
}

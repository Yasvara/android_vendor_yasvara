// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Single-pass parsers for Linux/Android kernel module metadata files:
//! - `modules.dep`
//! - `modules.load`
//! - `modules.blocklist` / `modules.audio.{ar,legacy}.blocklist` / `system_dlkm.modules.blocklist`
//! - `modules.softdep`
//! - `modules.options` (including Android's `load_sequential` marker and inline `softdep`)
//! - `/proc/cmdline` (`<module>.<param>=<value>`)
//! - `modules.alias` (lazy-loaded on alias miss with non-backtracking glob matching)
//!
//! All parsers are zero-panic on arbitrary, truncated, malformed, or binary input.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::simd::{
    canonicalize_module_name, find_byte, find_colon_or_ws, find_newline, find_ws, is_ascii_ws,
    is_horizontal_ws, skip_horizontal_ws,
};

/// Android `libmodprobe` special options marker requesting serialized `finit_module`.
pub const LOAD_SEQUENTIAL_OPT: &str = "load_sequential";

/// A single parsed line from `modules.dep`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepEntry {
    /// Canonical module name (basename without `.ko`, `-` normalized to `_`).
    pub name: String,
    /// Full path to the `.ko` file (resolved against `base_dir` if relative).
    pub path: String,
    /// Canonical names of dependencies listed after `:` (in file order).
    pub dep_names: Vec<String>,
    /// Full paths of dependencies listed after `:` (in file order).
    pub dep_paths: Vec<String>,
}

/// A soft dependency rule parsed from `modules.softdep` or `modules.options`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftdepRule {
    /// Canonical name of the module owning the softdep rule.
    pub module: String,
    /// Canonical names of `pre:` soft dependencies.
    pub pre: Vec<String>,
    /// Canonical names of `post:` soft dependencies.
    pub post: Vec<String>,
}

/// Parsed module parameters and flags from `modules.options` and `/proc/cmdline`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModuleOptions {
    /// Parameter string passed to `finit_module(2)` (with `load_sequential` stripped).
    pub params: String,
    /// True if Android's `load_sequential` marker was present in `modules.options`.
    pub load_sequential: bool,
}

impl ModuleOptions {
    /// Appends an option token (e.g. `foo=bar`), stripping `load_sequential` into the flag.
    pub fn push_token(&mut self, token: &str) {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return;
        }
        if trimmed == LOAD_SEQUENTIAL_OPT {
            self.load_sequential = true;
            return;
        }
        if !self.params.is_empty() {
            self.params.push(' ');
        }
        self.params.push_str(trimmed);
    }
}

/// Complete in-memory module configuration for one module directory.
#[derive(Debug, Clone, Default)]
pub struct ModuleConfig {
    /// Base directory containing `modules.load` / `modules.dep`.
    pub base_dir: PathBuf,
    /// Deduplicated, order-preserving canonical module names from `modules.load`.
    pub load_list: Vec<String>,
    /// Parsed `modules.dep` entries.
    pub deps: Vec<DepEntry>,
    /// Blocklisted canonical module names (merged from all active blocklist files).
    pub blocklist: HashSet<String>,
    /// Soft dependency rules (`pre:` and `post:`).
    pub softdeps: Vec<SoftdepRule>,
    /// Per-module options (merged `modules.options` + `/proc/cmdline`).
    pub options: HashMap<String, ModuleOptions>,
    /// Lazily parsed `modules.alias` entries (`(pattern, canonical_module_name)`).
    pub aliases: Option<Vec<(String, String)>>,
    /// Path to `modules.alias` on disk for lazy loading on unresolved lookup.
    pub alias_path: Option<PathBuf>,
}

impl ModuleConfig {
    /// Loads and parses all module metadata files in `dir` in a single pass per file.
    ///
    /// - `extra_blocklists`: additional blocklist paths (e.g. `modules.audio.ar.blocklist` or
    ///   `/vendor_dlkm/lib/modules/system_dlkm.modules.blocklist`). Missing files are ignored.
    /// - `cmdline_path`: path to kernel cmdline (`Some(Path::new("/proc/cmdline"))` on device,
    ///   or custom path / `None` in tests).
    pub fn load_from_dir(
        dir: &Path,
        extra_blocklists: &[PathBuf],
        cmdline_path: Option<&Path>,
    ) -> io::Result<Self> {
        let base_str = dir.to_string_lossy();
        let mut cfg = Self {
            base_dir: dir.to_path_buf(),
            alias_path: Some(dir.join("modules.alias")),
            ..Self::default()
        };

        // 1. modules.load (required)
        let load_bytes = fs::read(dir.join("modules.load"))?;
        cfg.load_list = parse_modules_load(&load_bytes);

        // 2. modules.dep
        if let Ok(dep_bytes) = fs::read(dir.join("modules.dep")) {
            cfg.deps = parse_modules_dep(&dep_bytes, &base_str);
        }

        // 3. modules.blocklist + extra blocklists (audio / system_dlkm)
        if let Ok(bl_bytes) = fs::read(dir.join("modules.blocklist")) {
            parse_blocklist(&bl_bytes, &mut cfg.blocklist);
        }
        for extra in extra_blocklists {
            if let Ok(extra_bytes) = fs::read(extra) {
                parse_blocklist(&extra_bytes, &mut cfg.blocklist);
            }
        }

        // 4. modules.softdep
        if let Ok(softdep_bytes) = fs::read(dir.join("modules.softdep")) {
            cfg.softdeps = parse_modules_softdep(&softdep_bytes);
        }

        // 5. modules.options
        if let Ok(opt_bytes) = fs::read(dir.join("modules.options")) {
            parse_modules_options(&opt_bytes, &mut cfg.options, &mut cfg.softdeps);
        }

        // 6. /proc/cmdline module options (appended after modules.options, matching libmodprobe)
        if let Some(cmdline) = cmdline_path {
            if let Ok(cmd_bytes) = fs::read(cmdline) {
                parse_kernel_cmdline_options(&cmd_bytes, &mut cfg.options);
            }
        }

        Ok(cfg)
    }

    /// Resolves `name` against `modules.alias` (loading `modules.alias` lazily once if needed).
    pub fn resolve_aliases(&mut self, raw_name: &str) -> Vec<String> {
        if self.aliases.is_none() {
            let parsed = self
                .alias_path
                .as_ref()
                .and_then(|p| fs::read(p).ok())
                .map(|bytes| parse_modules_alias(&bytes))
                .unwrap_or_default();
            self.aliases = Some(parsed);
        }
        let Some(ref aliases) = self.aliases else {
            return Vec::new();
        };

        let mut matches = Vec::new();
        for (pattern, target) in aliases {
            if glob_match(pattern, raw_name) {
                matches.push(target.clone());
            }
        }
        matches
    }
}

/// Iterator over non-empty, non-comment trimmed lines using NEON `\n` scanning.
struct LineIter<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> LineIter<'a> {
    #[inline]
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
}

impl<'a> Iterator for LineIter<'a> {
    type Item = &'a [u8];

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        while self.pos < self.data.len() {
            let start = self.pos;
            let line_end = match find_newline(self.data, start) {
                Some(nl) => {
                    self.pos = nl + 1;
                    nl
                }
                None => {
                    self.pos = self.data.len();
                    self.data.len()
                }
            };

            let mut line = &self.data[start..line_end];
            // Strip trailing CR/spaces/tabs
            while let Some(&last) = line.last() {
                if is_horizontal_ws(last) {
                    line = &line[..line.len() - 1];
                } else {
                    break;
                }
            }

            let trimmed_start = skip_horizontal_ws(line, 0);
            line = &line[trimmed_start..];
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            return Some(line);
        }
        None
    }
}

/// Splits a trimmed line slice into whitespace-delimited byte tokens using NEON ws scanning.
struct TokenIter<'a> {
    line: &'a [u8],
    pos: usize,
}

impl<'a> TokenIter<'a> {
    #[inline]
    fn new(line: &'a [u8]) -> Self {
        Self { line, pos: 0 }
    }
}

impl<'a> Iterator for TokenIter<'a> {
    type Item = &'a [u8];

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let start = skip_horizontal_ws(self.line, self.pos);
        if start >= self.line.len() {
            self.pos = self.line.len();
            return None;
        }
        let end = find_ws(self.line, start).unwrap_or(self.line.len());
        self.pos = end;
        Some(&self.line[start..end])
    }
}

/// Resolves a module path from `modules.dep` against `base_dir` if relative.
fn resolve_dep_path(base_dir: &str, raw_path: &str) -> String {
    if raw_path.starts_with('/') || base_dir.is_empty() {
        raw_path.to_owned()
    } else if base_dir.ends_with('/') {
        let mut s = String::with_capacity(base_dir.len() + raw_path.len());
        s.push_str(base_dir);
        s.push_str(raw_path);
        s
    } else {
        let mut s = String::with_capacity(base_dir.len() + 1 + raw_path.len());
        s.push_str(base_dir);
        s.push('/');
        s.push_str(raw_path);
        s
    }
}

/// Parses `modules.dep` in a single linear pass using NEON `\n`, `:`, and whitespace scanning.
pub fn parse_modules_dep(data: &[u8], base_dir: &str) -> Vec<DepEntry> {
    let mut entries = Vec::new();
    // Map canonical name -> index in `entries` so duplicate lines overwrite cleanly (last wins,
    // matching `libmodprobe`'s `module_deps[canonical_name] = deps`).
    let mut seen: HashMap<String, usize> = HashMap::new();

    for line in LineIter::new(data) {
        // Expect `<module_path>: [dep1 dep2 ...]`
        let Some(delim) = find_colon_or_ws(line, 0) else {
            continue;
        };
        if line[delim] != b':' {
            // Malformed line: no ':' directly after first path token; try scanning for ':'
            // only if there is no whitespace before it, otherwise skip safely.
            continue;
        }
        let target_raw = &line[..delim];
        let Ok(target_str) = core::str::from_utf8(target_raw) else {
            continue;
        };
        if target_str.is_empty() || find_byte(target_raw, 0, 0).is_some() {
            continue;
        }
        let Some(canonical) = canonicalize_module_name(target_raw) else {
            continue;
        };

        let full_path = resolve_dep_path(base_dir, target_str);
        let mut dep_names = Vec::new();
        let mut dep_paths = Vec::new();

        for dep_tok in TokenIter::new(&line[delim + 1..]) {
            if dep_tok.starts_with(b"#") {
                break;
            }
            let Ok(dep_str) = core::str::from_utf8(dep_tok) else {
                continue;
            };
            let Some(dep_canon) = canonicalize_module_name(dep_tok) else {
                continue;
            };
            dep_names.push(dep_canon);
            dep_paths.push(resolve_dep_path(base_dir, dep_str));
        }

        let entry = DepEntry {
            name: canonical.clone(),
            path: full_path,
            dep_names,
            dep_paths,
        };
        if let Some(&existing_idx) = seen.get(&canonical) {
            entries[existing_idx] = entry;
        } else {
            seen.insert(canonical, entries.len());
            entries.push(entry);
        }
    }

    entries
}

/// Parses `modules.load`, canonicalizing `-` → `_` and deduplicating while preserving
/// exact first-seen order.
pub fn parse_modules_load(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for line in LineIter::new(data) {
        let Some(first_tok) = TokenIter::new(line).next() else {
            continue;
        };
        if let Some(canon) = canonicalize_module_name(first_tok) {
            if seen.insert(canon.clone()) {
                out.push(canon);
            }
        }
    }

    out
}

/// Parses a `modules.blocklist` (or audio / `system_dlkm.modules.blocklist`) file into `out`.
///
/// Recognizes `blocklist <module>` lines, canonicalizing `-` → `_`.
pub fn parse_blocklist(data: &[u8], out: &mut HashSet<String>) {
    for line in LineIter::new(data) {
        let mut toks = TokenIter::new(line);
        let Some(keyword) = toks.next() else {
            continue;
        };
        if keyword != b"blocklist" {
            continue;
        }
        let Some(mod_tok) = toks.next() else {
            continue;
        };
        if mod_tok.starts_with(b"#") {
            continue;
        }
        if let Some(canon) = canonicalize_module_name(mod_tok) {
            out.insert(canon);
        }
    }
}

/// Parses `pre:` / `post:` softdep token stream for `module`.
fn parse_softdep_params<'a>(
    module: String,
    toks: impl Iterator<Item = &'a [u8]>,
) -> Option<SoftdepRule> {
    enum Mode {
        None,
        Pre,
        Post,
    }
    let mut mode = Mode::None;
    let mut pre = Vec::new();
    let mut post = Vec::new();

    for tok in toks {
        if tok.starts_with(b"#") {
            break;
        }
        if tok == b"pre:" {
            mode = Mode::Pre;
            continue;
        }
        if tok == b"post:" {
            mode = Mode::Post;
            continue;
        }
        let Some(canon) = canonicalize_module_name(tok) else {
            continue;
        };
        match mode {
            Mode::Pre => pre.push(canon),
            Mode::Post => post.push(canon),
            Mode::None => return None,
        }
    }

    if pre.is_empty() && post.is_empty() {
        return None;
    }
    Some(SoftdepRule { module, pre, post })
}

/// Parses `modules.softdep` (`softdep <mod> pre: <a...> post: <b...>`).
pub fn parse_modules_softdep(data: &[u8]) -> Vec<SoftdepRule> {
    let mut rules = Vec::new();
    for line in LineIter::new(data) {
        let mut toks = TokenIter::new(line);
        let Some(keyword) = toks.next() else {
            continue;
        };
        if keyword != b"softdep" {
            continue;
        }
        let Some(mod_tok) = toks.next() else {
            continue;
        };
        let Some(module) = canonicalize_module_name(mod_tok) else {
            continue;
        };
        if let Some(rule) = parse_softdep_params(module, toks) {
            rules.push(rule);
        }
    }
    rules
}

/// Parses `modules.options` (`options <mod> <k=v ...>` and `options <mod> softdep ...`).
pub fn parse_modules_options(
    data: &[u8],
    options_out: &mut HashMap<String, ModuleOptions>,
    softdeps_out: &mut Vec<SoftdepRule>,
) {
    for line in LineIter::new(data) {
        let mut toks = TokenIter::new(line);
        let Some(keyword) = toks.next() else {
            continue;
        };
        if keyword != b"options" {
            continue;
        }
        let Some(mod_tok) = toks.next() else {
            continue;
        };
        let Some(module) = canonicalize_module_name(mod_tok) else {
            continue;
        };

        let mut peek = toks.peekable();
        if peek.peek().copied() == Some(b"softdep".as_slice()) {
            let _ = peek.next();
            if let Some(rule) = parse_softdep_params(module, peek) {
                softdeps_out.push(rule);
            }
            continue;
        }

        let entry = options_out.entry(module).or_default();
        for tok in peek {
            if tok.starts_with(b"#") {
                break;
            }
            if let Ok(s) = core::str::from_utf8(tok) {
                entry.push_token(s);
            }
        }
    }
}

/// Parses `/proc/cmdline` for `<module>.<option>=<value>` entries with exact
/// Android `libmodprobe` parity (respecting double quotes and normalizing `-` → `_`).
pub fn parse_kernel_cmdline_options(
    data: &[u8],
    options_out: &mut HashMap<String, ModuleOptions>,
) {
    // Trim trailing newline / whitespace so the last token never captures `\n`.
    let mut end = data.len();
    while end > 0 && is_ascii_ws(data[end - 1]) {
        end -= 1;
    }
    let slice = &data[..end];

    let mut in_quotes = false;
    let mut in_module = true;
    let mut in_option = false;
    let mut in_value = false;
    let mut start = 0usize;
    let mut mod_slice: &[u8] = b"";
    let mut opt_slice: &[u8] = b"";

    let mut commit = |mod_raw: &[u8], opt_raw: &[u8], val_raw: &[u8]| {
        if mod_raw.is_empty() || opt_raw.is_empty() {
            return;
        }
        let Some(canon_mod) = canonicalize_module_name(mod_raw) else {
            return;
        };
        let (Ok(opt_str), Ok(val_str)) =
            (core::str::from_utf8(opt_raw), core::str::from_utf8(val_raw))
        else {
            return;
        };
        if opt_str.contains('\0') || val_str.contains('\0') {
            return;
        }
        let mut kv = String::with_capacity(opt_str.len() + 1 + val_str.len());
        kv.push_str(opt_str);
        kv.push('=');
        kv.push_str(val_str);
        options_out.entry(canon_mod).or_default().push_token(&kv);
    };

    for (i, &b) in slice.iter().enumerate() {
        if b == b'"' {
            in_quotes = !in_quotes;
        }
        if in_quotes {
            continue;
        }
        if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' {
            if in_value {
                commit(mod_slice, opt_slice, &slice[start..i]);
            }
            mod_slice = b"";
            opt_slice = b"";
            in_value = false;
            in_option = false;
            in_module = true;
            start = i + 1;
            continue;
        }
        if b == b'.' && !in_value {
            if in_module {
                mod_slice = &slice[start..i];
                start = i + 1;
                in_module = false;
            }
            in_option = true;
            continue;
        }
        if b == b'=' && !in_value && in_option {
            opt_slice = &slice[start..i];
            start = i + 1;
            in_option = false;
            in_value = true;
        }
    }

    if in_value && !in_quotes {
        commit(mod_slice, opt_slice, &slice[start..]);
    }
}

/// Parses `modules.alias` (`alias <pattern> <module_name>`).
pub fn parse_modules_alias(data: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in LineIter::new(data) {
        let mut toks = TokenIter::new(line);
        let Some(keyword) = toks.next() else {
            continue;
        };
        if keyword != b"alias" {
            continue;
        }
        let Some(pat_tok) = toks.next() else {
            continue;
        };
        let Some(mod_tok) = toks.next() else {
            continue;
        };
        let Ok(pat_str) = core::str::from_utf8(pat_tok) else {
            continue;
        };
        let Some(canon_mod) = canonicalize_module_name(mod_tok) else {
            continue;
        };
        out.push((pat_str.to_owned(), canon_mod));
    }
    out
}

/// Iterative linear-time POSIX `fnmatch`-compatible glob matcher (`*`, `?`, `[...]`, `\x`).
/// Safe against pathological wildcard patterns (no exponential backtracking).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() {
            match p[pi] {
                b'*' => {
                    star_pi = Some(pi);
                    star_ti = ti;
                    pi += 1;
                    continue;
                }
                b'?' => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                b'\\' if pi + 1 < p.len() && p[pi + 1] == t[ti] => {
                    pi += 2;
                    ti += 1;
                    continue;
                }
                b'[' => {
                    if let Some((matched, next_pi)) = match_bracket(p, pi + 1, t[ti]) {
                        if matched {
                            pi = next_pi;
                            ti += 1;
                            continue;
                        }
                    } else if p[pi] == t[ti] {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
                c if c == t[ti] => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                _ => {}
            }
        }

        if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Evaluates a POSIX bracket expression `[...]` starting immediately after `[`.
/// Returns `Some((matched, index_after_closing_bracket))` or `None` if unclosed.
fn match_bracket(p: &[u8], start: usize, ch: u8) -> Option<(bool, usize)> {
    if start >= p.len() {
        return None;
    }
    let mut i = start;
    let negate = p[i] == b'!' || p[i] == b'^';
    if negate {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < p.len() {
        if p[i] == b']' && !first {
            return Some((if negate { !matched } else { matched }, i + 1));
        }
        first = false;
        let lo = p[i];
        if i + 2 < p.len() && p[i + 1] == b'-' && p[i + 2] != b']' {
            let hi = p[i + 2];
            if lo <= ch && ch <= hi {
                matched = true;
            }
            i += 3;
        } else {
            if lo == ch {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

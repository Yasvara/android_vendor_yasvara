//! Pure-Rust parser for AndroidX Compose Material 3 Expressive (`material3/tokens/*.kt`) files.
//!
//! Zero external crate dependencies. Self-contained scanner and recursive-descent parser
//! supporting `object`, `class` (e.g. `TypographyTokens`), and `enum class` token definitions.

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedTokenFile {
    pub file_name: String,
    pub version: Option<String>,
    pub objects: Vec<TokenObject>,
    pub enums: Vec<TokenEnum>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenEnum {
    pub name: String,
    pub variants: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TokenObject {
    pub name: String,
    pub entries: Vec<TokenEntry>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TokenEntry {
    pub name: String,
    pub ty_hint: Option<String>,
    pub value: TokenValue,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TokenValue {
    Dp(f64),
    Sp(f64),
    Float(f64),
    Int(i64),
    ColorArgb(u32),
    Bool(bool),
    Ref { object: String, field: String },
    RoundedCornerDp(f64),
    RoundedCornerPercent(f64),
    CircleShape,
    Unparsed(String),
}

/// Parses a Kotlin Material 3 token source file into a [`ParsedTokenFile`].
pub fn parse_token_file(filename: &str, src: &str) -> ParsedTokenFile {
    let version = extract_version(src);
    let tokens = tokenize(src);
    let mut parser = Parser::new(&tokens);
    let (objects, enums) = parser.parse_file();

    ParsedTokenFile {
        file_name: filename.to_string(),
        version,
        objects,
        enums,
    }
}

/// Extracts `// VERSION: <ver>` or `VERSION: <ver>` from header comments.
fn extract_version(src: &str) -> Option<String> {
    for line in src.lines() {
        let trimmed = line.trim();
        let rest = if let Some(r) = trimmed.strip_prefix("//") {
            r.trim()
        } else if let Some(r) = trimmed.strip_prefix('*') {
            r.trim()
        } else {
            continue;
        };
        if let Some(ver) = rest.strip_prefix("VERSION:") {
            let ver = ver.trim();
            if !ver.is_empty() {
                return Some(ver.to_string());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Internal lexer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Ident(String),
    Number(String),
    StringLit(String),
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Colon,
    Equals,
    Dot,
    Comma,
    Semicolon,
    At,
    Minus,
    Question,
    Other(char),
}

#[derive(Debug, Clone)]
struct Tok {
    kind: TokKind,
    line: usize,
}

fn tokenize(src: &str) -> Vec<Tok> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out = Vec::new();

    while i < len {
        let b = bytes[i];

        // Whitespace
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Line comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Block comment (Kotlin supports nested /* /* ... */ */)
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                    i += 1;
                } else if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }

        // Triple-quoted string literal
        if b == b'"' && i + 2 < len && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
            let start = i;
            let start_line = line;
            i += 3;
            while i < len {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'"' && i + 2 < len && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
                    i += 3;
                    break;
                }
                i += 1;
            }
            out.push(Tok {
                kind: TokKind::StringLit(src[start..i].to_string()),
                line: start_line,
            });
            continue;
        }

        // Regular string literal
        if b == b'"' {
            let start = i;
            let start_line = line;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        line += 1;
                    }
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(Tok {
                kind: TokKind::StringLit(src[start..i].to_string()),
                line: start_line,
            });
            continue;
        }

        // Backtick-escaped identifier
        if b == b'`' {
            let start_line = line;
            i += 1;
            let ident_start = i;
            while i < len && bytes[i] != b'`' && bytes[i] != b'\n' {
                i += 1;
            }
            let text = src[ident_start..i].to_string();
            if i < len && bytes[i] == b'`' {
                i += 1;
            }
            out.push(Tok {
                kind: TokKind::Ident(text),
                line: start_line,
            });
            continue;
        }

        // Identifier
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(Tok {
                kind: TokKind::Ident(src[start..i].to_string()),
                line,
            });
            continue;
        }

        // Number literal: hex (0x...), decimal/float (12, 12.0, 12.0f, 1_000)
        if b.is_ascii_digit() {
            let start = i;
            if b == b'0' && i + 1 < len && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                i += 2;
                while i < len && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                    i += 1;
                }
                // Optional integer suffix (L, u, U, uL, UL)
                while i < len && matches!(bytes[i], b'l' | b'L' | b'u' | b'U') {
                    i += 1;
                }
            } else {
                while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                    i += 1;
                }
                // Decimal part only when '.' is followed by a digit (so `16.sp` keeps `.sp` separate)
                if i + 1 < len && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
                    i += 1;
                    while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                        i += 1;
                    }
                }
                // Optional exponent
                if i < len && (bytes[i] == b'e' || bytes[i] == b'E') {
                    let save = i;
                    i += 1;
                    if i < len && (bytes[i] == b'+' || bytes[i] == b'-') {
                        i += 1;
                    }
                    if i < len && bytes[i].is_ascii_digit() {
                        while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                            i += 1;
                        }
                    } else {
                        i = save;
                    }
                }
                // Optional float/long suffix (f, F, d, D, l, L)
                if i < len && matches!(bytes[i], b'f' | b'F' | b'd' | b'D' | b'l' | b'L') {
                    i += 1;
                }
            }
            out.push(Tok {
                kind: TokKind::Number(src[start..i].to_string()),
                line,
            });
            continue;
        }

        // Single-character punctuation
        let kind = match b {
            b'{' => TokKind::LBrace,
            b'}' => TokKind::RBrace,
            b'(' => TokKind::LParen,
            b')' => TokKind::RParen,
            b'[' => TokKind::LBracket,
            b']' => TokKind::RBracket,
            b':' => TokKind::Colon,
            b'=' => TokKind::Equals,
            b'.' => TokKind::Dot,
            b',' => TokKind::Comma,
            b';' => TokKind::Semicolon,
            b'@' => TokKind::At,
            b'-' => TokKind::Minus,
            b'?' => TokKind::Question,
            _ => {
                // Handle UTF-8 char safely
                let ch = src[i..].chars().next().unwrap();
                i += ch.len_utf8();
                out.push(Tok {
                    kind: TokKind::Other(ch),
                    line,
                });
                continue;
            }
        };
        out.push(Tok { kind, line });
        i += 1;
    }

    out
}

// ---------------------------------------------------------------------------
// Recursive-descent parser
// ---------------------------------------------------------------------------

struct Parser<'a> {
    toks: &'a [Tok],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(toks: &'a [Tok]) -> Self {
        Self { toks, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.toks.len()
    }

    fn peek(&self) -> Option<&'a Tok> {
        self.toks.get(self.pos)
    }

    fn peek_n(&self, offset: usize) -> Option<&'a Tok> {
        self.toks.get(self.pos + offset)
    }

    fn advance(&mut self) -> Option<&'a Tok> {
        let t = self.toks.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }

    fn peek_ident(&self) -> Option<&'a str> {
        match &self.peek()?.kind {
            TokKind::Ident(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn peek_ident_n(&self, offset: usize) -> Option<&'a str> {
        match &self.peek_n(offset)?.kind {
            TokKind::Ident(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn eat_kind(&mut self, expected: &TokKind) -> bool {
        if let Some(t) = self.peek() {
            if &t.kind == expected {
                self.pos += 1;
                return true;
            }
        }
        false
    }

    fn eat_ident(&mut self, expected: &str) -> bool {
        if self.peek_ident() == Some(expected) {
            self.pos += 1;
            return true;
        }
        false
    }

    fn skip_balanced(&mut self, open: TokKind, close: TokKind) {
        if !self.eat_kind(&open) {
            return;
        }
        let mut depth = 1usize;
        while let Some(t) = self.advance() {
            if t.kind == open {
                depth += 1;
            } else if t.kind == close {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
        }
    }

    fn skip_annotations_and_modifiers(&mut self) {
        loop {
            if self.eat_kind(&TokKind::At) {
                // Consume annotation target/name: @file:Suppress(...) or @JvmInline
                while let Some(t) = self.peek() {
                    match &t.kind {
                        TokKind::Ident(_) | TokKind::Dot | TokKind::Colon => {
                            self.pos += 1;
                        }
                        TokKind::LParen => {
                            self.skip_balanced(TokKind::LParen, TokKind::RParen);
                            break;
                        }
                        _ => break,
                    }
                }
                continue;
            }
            if let Some(id) = self.peek_ident() {
                if is_modifier(id) {
                    self.pos += 1;
                    continue;
                }
            }
            break;
        }
    }

    fn parse_file(&mut self) -> (Vec<TokenObject>, Vec<TokenEnum>) {
        let mut objects = Vec::new();
        let mut enums = Vec::new();

        while !self.is_eof() {
            // Skip package / import directives
            if matches!(self.peek_ident(), Some("package" | "import")) {
                let start_line = self.peek().unwrap().line;
                self.pos += 1;
                while let Some(t) = self.peek() {
                    if t.line != start_line {
                        break;
                    }
                    if t.kind == TokKind::Semicolon {
                        self.pos += 1;
                        break;
                    }
                    self.pos += 1;
                }
                continue;
            }

            let saved = self.pos;
            self.skip_annotations_and_modifiers();

            match self.peek_ident() {
                Some("enum") if self.peek_ident_n(1) == Some("class") => {
                    self.pos += 2; // consume `enum class`
                    if let Some(en) = self.parse_enum() {
                        enums.push(en);
                    }
                }
                Some("object") => {
                    self.pos += 1;
                    if let Some(obj) = self.parse_object_or_class() {
                        objects.push(obj);
                    }
                }
                Some("class") => {
                    self.pos += 1;
                    if let Some(obj) = self.parse_object_or_class() {
                        objects.push(obj);
                    }
                }
                Some("val" | "var") => {
                    // Top-level property (e.g. DefaultLineHeightStyle, DefaultTextStyle) — skip cleanly
                    self.pos += 1;
                    self.skip_property_decl();
                }
                Some("fun") => {
                    self.pos += 1;
                    self.skip_fun_decl();
                }
                _ => {
                    if self.pos == saved {
                        self.pos += 1;
                    }
                }
            }
        }

        (objects, enums)
    }

    fn parse_enum(&mut self) -> Option<TokenEnum> {
        let name = match &self.advance()?.kind {
            TokKind::Ident(s) => s.clone(),
            _ => return None,
        };

        // Skip optional primary constructor / supertypes up to `{`
        while let Some(t) = self.peek() {
            match t.kind {
                TokKind::LBrace => break,
                TokKind::LParen => self.skip_balanced(TokKind::LParen, TokKind::RParen),
                TokKind::Semicolon => {
                    self.pos += 1;
                    return Some(TokenEnum {
                        name,
                        variants: Vec::new(),
                    });
                }
                _ => self.pos += 1,
            }
        }

        if !self.eat_kind(&TokKind::LBrace) {
            return Some(TokenEnum {
                name,
                variants: Vec::new(),
            });
        }

        let mut variants = Vec::new();
        while !self.is_eof() {
            if self.eat_kind(&TokKind::RBrace) {
                break;
            }
            if self.eat_kind(&TokKind::Semicolon) {
                // Skip remaining enum members until matching `}`
                let mut depth = 1usize;
                while let Some(t) = self.advance() {
                    if t.kind == TokKind::LBrace {
                        depth += 1;
                    } else if t.kind == TokKind::RBrace {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                }
                break;
            }
            // Skip annotations on enum entry
            while self.eat_kind(&TokKind::At) {
                while let Some(t) = self.peek() {
                    match &t.kind {
                        TokKind::Ident(_) | TokKind::Dot | TokKind::Colon => self.pos += 1,
                        TokKind::LParen => {
                            self.skip_balanced(TokKind::LParen, TokKind::RParen);
                            break;
                        }
                        _ => break,
                    }
                }
            }

            if let Some(TokKind::Ident(v)) = self.peek().map(|t| &t.kind) {
                variants.push(v.clone());
                self.pos += 1;
                // Optional constructor args or anonymous body on enum entry
                if matches!(self.peek().map(|t| &t.kind), Some(TokKind::LParen)) {
                    self.skip_balanced(TokKind::LParen, TokKind::RParen);
                }
                if matches!(self.peek().map(|t| &t.kind), Some(TokKind::LBrace)) {
                    self.skip_balanced(TokKind::LBrace, TokKind::RBrace);
                }
                self.eat_kind(&TokKind::Comma);
            } else {
                self.pos += 1;
            }
        }

        Some(TokenEnum { name, variants })
    }

    fn parse_object_or_class(&mut self) -> Option<TokenObject> {
        let name = match &self.advance()?.kind {
            TokKind::Ident(s) => s.clone(),
            _ => return None,
        };

        let decl_line = self.toks[self.pos - 1].line;

        // Skip optional type params, primary constructor `(...)`, and `: SuperType`
        // Stop if we hit `{` or a new top-level declaration on a later line without `{`
        // (e.g. `@JvmInline internal value class ColorToken(val id: Int)`).
        while let Some(t) = self.peek() {
            match &t.kind {
                TokKind::LBrace => break,
                TokKind::LParen => self.skip_balanced(TokKind::LParen, TokKind::RParen),
                TokKind::Semicolon => {
                    self.pos += 1;
                    return None;
                }
                TokKind::At => return None,
                TokKind::Ident(id) if t.line > decl_line && is_top_level_starter(id) => {
                    return None;
                }
                _ => self.pos += 1,
            }
        }

        if !self.eat_kind(&TokKind::LBrace) {
            return None;
        }

        let mut entries = Vec::new();
        while !self.is_eof() {
            if self.eat_kind(&TokKind::RBrace) {
                break;
            }
            if self.eat_kind(&TokKind::Semicolon) {
                continue;
            }

            let saved = self.pos;
            self.skip_annotations_and_modifiers();

            match self.peek_ident() {
                Some("val" | "var") => {
                    self.pos += 1;
                    if let Some(entry) = self.parse_property(&name) {
                        entries.push(entry);
                    }
                }
                Some("fun") => {
                    self.pos += 1;
                    self.skip_fun_decl();
                }
                Some("companion") => {
                    self.pos += 1;
                    self.eat_ident("object");
                    if let Some(TokKind::Ident(_)) = self.peek().map(|t| &t.kind) {
                        self.pos += 1;
                    }
                    if matches!(self.peek().map(|t| &t.kind), Some(TokKind::LBrace)) {
                        self.skip_balanced(TokKind::LBrace, TokKind::RBrace);
                    }
                }
                Some("object" | "class" | "enum" | "init") => {
                    // Skip nested declarations inside an object
                    while let Some(t) = self.peek() {
                        if t.kind == TokKind::LBrace {
                            self.skip_balanced(TokKind::LBrace, TokKind::RBrace);
                            break;
                        }
                        if t.kind == TokKind::RBrace {
                            break;
                        }
                        self.pos += 1;
                    }
                }
                _ => {
                    if self.pos == saved {
                        self.pos += 1;
                    }
                }
            }
        }

        Some(TokenObject { name, entries })
    }

    fn parse_property(&mut self, current_object: &str) -> Option<TokenEntry> {
        let prop_name = match &self.advance()?.kind {
            TokKind::Ident(s) => s.clone(),
            _ => return None,
        };

        // Optional `: Type`
        let ty_hint = if self.eat_kind(&TokKind::Colon) {
            Some(self.collect_type_hint())
        } else {
            None
        };

        // Either `= <expr>` or `[inline] get() = <expr>`
        if self.eat_kind(&TokKind::Equals) {
            let expr_toks = self.collect_expr_tokens();
            let value = parse_value_tokens(expr_toks, current_object);
            return Some(TokenEntry {
                name: prop_name,
                ty_hint,
                value,
            });
        }

        // Handle getter: `[inline] get() = <expr>` or `[inline] get() { ... }`
        self.eat_ident("inline");
        if self.eat_ident("get") {
            if matches!(self.peek().map(|t| &t.kind), Some(TokKind::LParen)) {
                self.skip_balanced(TokKind::LParen, TokKind::RParen);
            }
            if self.eat_kind(&TokKind::Equals) {
                let expr_toks = self.collect_expr_tokens();
                let value = parse_value_tokens(expr_toks, current_object);
                return Some(TokenEntry {
                    name: prop_name,
                    ty_hint,
                    value,
                });
            } else if matches!(self.peek().map(|t| &t.kind), Some(TokKind::LBrace)) {
                let start = self.pos;
                self.skip_balanced(TokKind::LBrace, TokKind::RBrace);
                let raw = format_tokens(&self.toks[start..self.pos]);
                return Some(TokenEntry {
                    name: prop_name,
                    ty_hint,
                    value: TokenValue::Unparsed(raw),
                });
            }
        }

        None
    }

    fn collect_type_hint(&mut self) -> String {
        let mut out = String::new();
        let mut angle_depth = 0usize;
        let mut paren_depth = 0usize;

        while let Some(t) = self.peek() {
            if angle_depth == 0 && paren_depth == 0 {
                match &t.kind {
                    TokKind::Equals | TokKind::RBrace | TokKind::Semicolon => break,
                    TokKind::Ident(id)
                        if matches!(id.as_str(), "get" | "inline" | "val" | "var" | "const") =>
                    {
                        break;
                    }
                    _ => {}
                }
            }
            match &t.kind {
                TokKind::Ident(s) => out.push_str(s),
                TokKind::Dot => out.push('.'),
                TokKind::Question => out.push('?'),
                TokKind::Comma => out.push_str(", "),
                TokKind::LParen => {
                    paren_depth += 1;
                    out.push('(');
                }
                TokKind::RParen => {
                    paren_depth = paren_depth.saturating_sub(1);
                    out.push(')');
                }
                TokKind::Other('<') => {
                    angle_depth += 1;
                    out.push('<');
                }
                TokKind::Other('>') => {
                    angle_depth = angle_depth.saturating_sub(1);
                    out.push('>');
                }
                TokKind::Other(c) => out.push(*c),
                TokKind::Colon => out.push(':'),
                TokKind::Minus => out.push('-'),
                TokKind::Number(n) => out.push_str(n),
                _ => break,
            }
            self.pos += 1;
        }
        out.trim().to_string()
    }

    fn collect_expr_tokens(&mut self) -> &'a [Tok] {
        let start = self.pos;
        let mut paren_depth = 0usize;
        let mut bracket_depth = 0usize;
        let mut brace_depth = 0usize;

        while let Some(t) = self.peek() {
            let at_top = paren_depth == 0 && bracket_depth == 0 && brace_depth == 0;

            if at_top {
                match &t.kind {
                    TokKind::RBrace => break,
                    TokKind::Semicolon => {
                        let end = self.pos;
                        self.pos += 1;
                        return &self.toks[start..end];
                    }
                    TokKind::At if self.pos > start => break,
                    TokKind::Ident(id) if self.pos > start && is_member_starter(id) => {
                        // Only stop if previous token is not a continuation operator (like `.` or `=`)
                        let prev = &self.toks[self.pos - 1];
                        if !is_continuation_prev(&prev.kind) {
                            break;
                        }
                    }
                    _ => {}
                }
            }

            match t.kind {
                TokKind::LParen => paren_depth += 1,
                TokKind::RParen => {
                    if paren_depth == 0 {
                        break;
                    }
                    paren_depth -= 1;
                }
                TokKind::LBracket => bracket_depth += 1,
                TokKind::RBracket => {
                    if bracket_depth == 0 {
                        break;
                    }
                    bracket_depth -= 1;
                }
                TokKind::LBrace => brace_depth += 1,
                TokKind::RBrace => brace_depth = brace_depth.saturating_sub(1),
                _ => {}
            }
            self.pos += 1;
        }

        &self.toks[start..self.pos]
    }

    fn skip_property_decl(&mut self) {
        // Consume name
        self.advance();
        if self.eat_kind(&TokKind::Colon) {
            let _ = self.collect_type_hint();
        }
        if self.eat_kind(&TokKind::Equals) {
            let _ = self.collect_expr_tokens();
            return;
        }
        self.eat_ident("inline");
        if self.eat_ident("get") {
            if matches!(self.peek().map(|t| &t.kind), Some(TokKind::LParen)) {
                self.skip_balanced(TokKind::LParen, TokKind::RParen);
            }
            if self.eat_kind(&TokKind::Equals) {
                let _ = self.collect_expr_tokens();
            } else if matches!(self.peek().map(|t| &t.kind), Some(TokKind::LBrace)) {
                self.skip_balanced(TokKind::LBrace, TokKind::RBrace);
            }
        }
    }

    fn skip_fun_decl(&mut self) {
        while let Some(t) = self.peek() {
            match t.kind {
                TokKind::LBrace => {
                    self.skip_balanced(TokKind::LBrace, TokKind::RBrace);
                    break;
                }
                TokKind::Equals => {
                    self.pos += 1;
                    let _ = self.collect_expr_tokens();
                    break;
                }
                TokKind::LParen => self.skip_balanced(TokKind::LParen, TokKind::RParen),
                TokKind::RBrace => break,
                _ => self.pos += 1,
            }
        }
    }
}

fn is_modifier(id: &str) -> bool {
    matches!(
        id,
        "public"
            | "internal"
            | "private"
            | "protected"
            | "const"
            | "inline"
            | "override"
            | "open"
            | "final"
            | "abstract"
            | "sealed"
            | "data"
            | "value"
            | "expect"
            | "actual"
            | "lateinit"
            | "external"
    )
}

fn is_top_level_starter(id: &str) -> bool {
    is_modifier(id) || matches!(id, "object" | "class" | "enum" | "interface" | "fun" | "val" | "var")
}

fn is_member_starter(id: &str) -> bool {
    is_modifier(id) || matches!(id, "val" | "var" | "fun" | "object" | "class" | "enum" | "companion" | "init")
}

fn is_continuation_prev(kind: &TokKind) -> bool {
    matches!(
        kind,
        TokKind::Dot | TokKind::Equals | TokKind::Colon | TokKind::Question | TokKind::Minus | TokKind::Comma
    )
}

// ---------------------------------------------------------------------------
// Value expression parsing
// ---------------------------------------------------------------------------

fn parse_value_tokens(toks: &[Tok], current_object: &str) -> TokenValue {
    if toks.is_empty() {
        return TokenValue::Unparsed(String::new());
    }

    // 1. Boolean literals
    if toks.len() == 1 {
        if let TokKind::Ident(s) = &toks[0].kind {
            match s.as_str() {
                "true" => return TokenValue::Bool(true),
                "false" => return TokenValue::Bool(false),
                "CircleShape" => return TokenValue::CircleShape,
                "RectangleShape" => return TokenValue::Unparsed("RectangleShape".to_string()),
                _ => {
                    // Unqualified sibling token reference inside the same object
                    // (e.g. `SurfaceTint` -> `get() = Primary` in ColorDarkTokens / ColorLightTokens)
                    if !current_object.is_empty() && s.starts_with(|c: char| c.is_ascii_uppercase()) {
                        return TokenValue::Ref {
                            object: current_object.to_string(),
                            field: s.clone(),
                        };
                    }
                    return TokenValue::Unparsed(s.clone());
                }
            }
        }
    }

    // 2. Qualified CircleShape (e.g. androidx.compose.foundation.shape.CircleShape)
    if ends_with_ident_chain(toks, "CircleShape") {
        return TokenValue::CircleShape;
    }

    // 3. Numeric literals with optional leading `-` and optional `.dp` / `.sp`
    if let Some(val) = try_parse_number_or_unit(toks) {
        return val;
    }

    // 4. `Color(...)` or `androidx.compose.ui.graphics.Color(...)`
    if let Some(arg_toks) = match_call_tokens(toks, "Color") {
        if let Some(argb) = try_parse_color_args(arg_toks) {
            return TokenValue::ColorArgb(argb);
        }
    }

    // 5. `RoundedCornerShape(...)`
    if let Some(arg_toks) = match_call_tokens(toks, "RoundedCornerShape") {
        if let Some(shape_val) = try_parse_rounded_corner(arg_toks) {
            return shape_val;
        }
    }

    // 6. Simple `Object.Field` reference (2 segments separated by `.`)
    if toks.len() == 3 {
        if let (TokKind::Ident(obj), TokKind::Dot, TokKind::Ident(field)) =
            (&toks[0].kind, &toks[1].kind, &toks[2].kind)
        {
            return TokenValue::Ref {
                object: obj.clone(),
                field: field.clone(),
            };
        }
    }

    // 7. Fallback: normalized string representation
    TokenValue::Unparsed(format_tokens(toks))
}

fn ends_with_ident_chain(toks: &[Tok], target: &str) -> bool {
    if toks.len() < 3 || toks.len() % 2 == 0 {
        return false;
    }
    for (idx, tok) in toks.iter().enumerate() {
        if idx % 2 == 0 {
            if !matches!(tok.kind, TokKind::Ident(_)) {
                return false;
            }
        } else if tok.kind != TokKind::Dot {
            return false;
        }
    }
    matches!(&toks[toks.len() - 1].kind, TokKind::Ident(s) if s == target)
}

fn try_parse_number_or_unit(toks: &[Tok]) -> Option<TokenValue> {
    let (neg, rest) = match toks.first()?.kind {
        TokKind::Minus => (true, &toks[1..]),
        _ => (false, toks),
    };
    let num_str = match &rest.first()?.kind {
        TokKind::Number(s) => s.as_str(),
        _ => return None,
    };

    // `<num>.dp` or `<num>.sp`
    if rest.len() == 3 && rest[1].kind == TokKind::Dot {
        if let TokKind::Ident(unit) = &rest[2].kind {
            if unit == "dp" || unit == "sp" {
                let v = parse_f64_literal(num_str, neg)?;
                return if unit == "dp" {
                    Some(TokenValue::Dp(v))
                } else {
                    Some(TokenValue::Sp(v))
                };
            }
        }
        return None;
    }

    // Plain numeric literal
    if rest.len() == 1 {
        let clean = num_str.replace('_', "");
        let lower = clean.to_ascii_lowercase();
        if lower.ends_with('f') || lower.ends_with('d') || lower.contains('.') || lower.contains('e')
        {
            let v = parse_f64_literal(&clean, neg)?;
            return Some(TokenValue::Float(v));
        }
        let v = parse_i64_literal(&clean, neg)?;
        return Some(TokenValue::Int(v));
    }

    None
}

fn parse_f64_literal(raw: &str, neg: bool) -> Option<f64> {
    let clean = raw.replace('_', "");
    let trimmed = clean
        .trim_end_matches(|c: char| matches!(c, 'f' | 'F' | 'd' | 'D'));
    let v: f64 = trimmed.parse().ok()?;
    Some(if neg { -v } else { v })
}

fn parse_i64_literal(raw: &str, neg: bool) -> Option<i64> {
    let clean = raw.replace('_', "");
    let trimmed = clean
        .trim_end_matches(|c: char| matches!(c, 'l' | 'L' | 'u' | 'U'));
    let v = if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()?
    } else {
        trimmed.parse::<i64>().ok()?
    };
    Some(if neg { -v } else { v })
}

/// Matches `Name(<args>)` or `pkg.path.Name(<args>)` and returns `<args>` slice.
fn match_call_tokens<'a>(toks: &'a [Tok], fn_name: &str) -> Option<&'a [Tok]> {
    if toks.len() < 3 || toks.last()?.kind != TokKind::RParen {
        return None;
    }
    let lparen_idx = toks.iter().position(|t| t.kind == TokKind::LParen)?;
    if lparen_idx == 0 {
        return None;
    }
    // Verify the LParen matches the final RParen (not an earlier call)
    let mut depth = 0usize;
    for (idx, t) in toks.iter().enumerate().skip(lparen_idx) {
        match t.kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => {
                depth -= 1;
                if depth == 0 && idx != toks.len() - 1 {
                    return None;
                }
            }
            _ => {}
        }
    }

    let prefix = &toks[..lparen_idx];
    let matches_name = if prefix.len() == 1 {
        matches!(&prefix[0].kind, TokKind::Ident(s) if s == fn_name)
    } else {
        ends_with_ident_chain(prefix, fn_name)
    };

    if matches_name {
        Some(&toks[lparen_idx + 1..toks.len() - 1])
    } else {
        None
    }
}

/// Splits top-level comma-separated argument slices inside `(...)`.
fn split_call_args<'a>(arg_toks: &'a [Tok]) -> Vec<&'a [Tok]> {
    let mut args = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;

    for (i, t) in arg_toks.iter().enumerate() {
        match t.kind {
            TokKind::LParen | TokKind::LBracket | TokKind::LBrace => depth += 1,
            TokKind::RParen | TokKind::RBracket | TokKind::RBrace => {
                depth = depth.saturating_sub(1);
            }
            TokKind::Comma if depth == 0 => {
                if start < i {
                    args.push(&arg_toks[start..i]);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < arg_toks.len() {
        args.push(&arg_toks[start..]);
    }
    args
}

fn try_parse_color_args(arg_toks: &[Tok]) -> Option<u32> {
    let args = split_call_args(arg_toks);
    if args.is_empty() {
        return None;
    }

    // Single hex arg: `Color(0xFF000000)` or `Color(color = 0xFF000000)`
    if args.len() == 1 {
        let val_toks = strip_named_arg(args[0]).1;
        if val_toks.len() == 1 {
            if let TokKind::Number(n) = &val_toks[0].kind {
                let clean = n
                    .replace('_', "")
                    .trim_end_matches(|c: char| matches!(c, 'l' | 'L' | 'u' | 'U'))
                    .to_string();
                let hex = clean
                    .strip_prefix("0x")
                    .or_else(|| clean.strip_prefix("0X"))?;
                let parsed = u32::from_str_radix(hex, 16).ok()?;
                let argb = if hex.len() <= 6 {
                    0xFF00_0000 | parsed
                } else {
                    parsed
                };
                return Some(argb);
            }
        }
        return None;
    }

    // 3 or 4 channel args: `Color(red = ..., green = ..., blue = ..., alpha = ...)` or positional
    if args.len() == 3 || args.len() == 4 {
        let mut r: Option<u8> = None;
        let mut g: Option<u8> = None;
        let mut b: Option<u8> = None;
        let mut a: Option<u8> = None;

        for (idx, arg) in args.iter().enumerate() {
            let (name, val_toks) = strip_named_arg(arg);
            let ch = parse_color_channel(val_toks)?;
            match name {
                Some("red") => r = Some(ch),
                Some("green") => g = Some(ch),
                Some("blue") => b = Some(ch),
                Some("alpha") => a = Some(ch),
                Some(_) => return None,
                None => match idx {
                    0 => r = Some(ch),
                    1 => g = Some(ch),
                    2 => b = Some(ch),
                    3 => a = Some(ch),
                    _ => return None,
                },
            }
        }

        let r = r? as u32;
        let g = g? as u32;
        let b = b? as u32;
        let a = a.unwrap_or(255) as u32;
        return Some((a << 24) | (r << 16) | (g << 8) | b);
    }

    None
}

fn strip_named_arg<'a>(arg: &'a [Tok]) -> (Option<&'a str>, &'a [Tok]) {
    if arg.len() >= 3 && arg[1].kind == TokKind::Equals {
        if let TokKind::Ident(name) = &arg[0].kind {
            return (Some(name.as_str()), &arg[2..]);
        }
    }
    (None, arg)
}

fn parse_color_channel(toks: &[Tok]) -> Option<u8> {
    if toks.len() != 1 {
        return None;
    }
    let TokKind::Number(raw) = &toks[0].kind else {
        return None;
    };
    let clean = raw.replace('_', "");
    let lower = clean.to_ascii_lowercase();
    if lower.ends_with('f') || lower.ends_with('d') || lower.contains('.') {
        let v = parse_f64_literal(&clean, false)?;
        let clamped = (v.clamp(0.0, 1.0) * 255.0).round() as u8;
        Some(clamped)
    } else {
        let v = parse_i64_literal(&clean, false)?;
        Some(v.clamp(0, 255) as u8)
    }
}

fn try_parse_rounded_corner(arg_toks: &[Tok]) -> Option<TokenValue> {
    let args = split_call_args(arg_toks);
    if args.len() != 1 {
        // Multi-corner `RoundedCornerShape(28.0.dp, 28.0.dp, 0.0.dp, 0.0.dp)` falls through to Unparsed
        return None;
    }
    let (name, val_toks) = strip_named_arg(args[0]);
    match try_parse_number_or_unit(val_toks)? {
        TokenValue::Dp(v) => {
            if matches!(name, None | Some("size")) {
                Some(TokenValue::RoundedCornerDp(v))
            } else {
                None
            }
        }
        TokenValue::Int(v) => {
            if matches!(name, None | Some("percent")) {
                Some(TokenValue::RoundedCornerPercent(v as f64))
            } else {
                None
            }
        }
        TokenValue::Float(v) => {
            if matches!(name, None | Some("percent")) {
                Some(TokenValue::RoundedCornerPercent(v))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn format_tokens(toks: &[Tok]) -> String {
    let mut out = String::new();
    for (i, tok) in toks.iter().enumerate() {
        let prev = if i > 0 { Some(&toks[i - 1].kind) } else { None };
        let need_space = match (prev, &tok.kind) {
            (None, _) => false,
            (Some(TokKind::Dot | TokKind::LParen | TokKind::LBracket | TokKind::At | TokKind::Minus), _) => false,
            (_, TokKind::Dot | TokKind::LParen | TokKind::RParen | TokKind::LBracket | TokKind::RBracket | TokKind::Comma | TokKind::Semicolon | TokKind::Colon) => false,
            (Some(TokKind::Comma), _) => true,
            (Some(TokKind::Equals), _) | (_, TokKind::Equals) => true,
            (Some(TokKind::Colon), _) => true,
            (Some(TokKind::Ident(_)), TokKind::Ident(_)) => true,
            (Some(TokKind::Ident(_)), TokKind::Number(_)) => true,
            (Some(TokKind::Number(_)), TokKind::Ident(_)) => true,
            (Some(TokKind::Question), _) => true,
            (_, TokKind::Question) => true,
            _ => false,
        };
        if need_space {
            out.push(' ');
        }
        match &tok.kind {
            TokKind::Ident(s) | TokKind::Number(s) | TokKind::StringLit(s) => out.push_str(s),
            TokKind::LBrace => out.push('{'),
            TokKind::RBrace => out.push('}'),
            TokKind::LParen => out.push('('),
            TokKind::RParen => out.push(')'),
            TokKind::LBracket => out.push('['),
            TokKind::RBracket => out.push(']'),
            TokKind::Colon => out.push(':'),
            TokKind::Equals => out.push('='),
            TokKind::Dot => out.push('.'),
            TokKind::Comma => out.push(','),
            TokKind::Semicolon => out.push(';'),
            TokKind::At => out.push('@'),
            TokKind::Minus => out.push('-'),
            TokKind::Question => out.push('?'),
            TokKind::Other(c) => out.push(*c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_inline_val_dp_and_refs_with_version() {
        let src = r#"
/*
 * Copyright 2024 The Android Open Source Project
 */
// VERSION: 41.1.19
// GENERATED CODE - DO NOT MODIFY BY HAND

package androidx.compose.material3.tokens

import androidx.compose.ui.unit.dp

internal object ButtonSmallTokens {
    // References
    inline val ContainerShapeRound: ShapeToken
        get() = ShapeKeyTokens.CornerFull

    inline val LabelText: TypographyToken
        get() = TypographyKeyTokens.LabelLarge

    // Values
    inline val ContainerHeight: androidx.compose.ui.unit.Dp
        get() = 40.0.dp

    inline val IconLabelSpace: androidx.compose.ui.unit.Dp
        get() = MeasurementTokens.Space100
}
"#;
        let parsed = parse_token_file("ButtonSmallTokens.kt", src);
        assert_eq!(parsed.file_name, "ButtonSmallTokens.kt");
        assert_eq!(parsed.version.as_deref(), Some("41.1.19"));
        assert!(parsed.enums.is_empty());
        assert_eq!(parsed.objects.len(), 1);

        let obj = &parsed.objects[0];
        assert_eq!(obj.name, "ButtonSmallTokens");
        assert_eq!(obj.entries.len(), 4);
        assert_eq!(obj.entries[0].name, "ContainerShapeRound");
        assert_eq!(obj.entries[0].ty_hint.as_deref(), Some("ShapeToken"));
        assert_eq!(
            obj.entries[0].value,
            TokenValue::Ref {
                object: "ShapeKeyTokens".into(),
                field: "CornerFull".into(),
            }
        );
        assert_eq!(obj.entries[2].name, "ContainerHeight");
        assert_eq!(
            obj.entries[2].ty_hint.as_deref(),
            Some("androidx.compose.ui.unit.Dp")
        );
        assert_eq!(obj.entries[2].value, TokenValue::Dp(40.0));
        assert_eq!(
            obj.entries[3].value,
            TokenValue::Ref {
                object: "MeasurementTokens".into(),
                field: "Space100".into(),
            }
        );
    }

    #[test]
    fn parses_colors_hex_and_rgba_channels() {
        let src = r#"
// VERSION: 41.1.19
internal object PaletteTokens {
    inline val Black: Color
        get() = Color(0xFF000000)
    val Blue40 = Color(0xFF1157CE)
    val NamedInt = Color(red = 255, green = 128, blue = 0, alpha = 200)
    val NamedIntDefaultAlpha = Color(red = 17, green = 87, blue = 206)
    val NamedFloat = Color(red = 1.0f, green = 0.0f, blue = 0.5f, alpha = 1.0f)
    val Positional = Color(0, 25, 68, 255)
}
"#;
        let parsed = parse_token_file("PaletteTokens.kt", src);
        let entries = &parsed.objects[0].entries;
        assert_eq!(entries.len(), 6);
        assert_eq!(entries[0].value, TokenValue::ColorArgb(0xFF00_0000));
        assert_eq!(entries[1].value, TokenValue::ColorArgb(0xFF11_57CE));
        assert_eq!(entries[2].value, TokenValue::ColorArgb(0xC8FF_8000));
        assert_eq!(entries[3].value, TokenValue::ColorArgb(0xFF11_57CE));
        assert_eq!(entries[4].value, TokenValue::ColorArgb(0xFFFF_0080));
        assert_eq!(entries[5].value, TokenValue::ColorArgb(0xFF00_1944));
    }

    #[test]
    fn parses_shapes_numbers_bools_and_sp() {
        let src = r#"
internal object MixedTokens {
    val CornerMedium = RoundedCornerShape(12.0.dp)
    val CornerHalf = RoundedCornerShape(50)
    val CornerFull = CircleShape
    val CornerTop = RoundedCornerShape(28.0.dp, 28.0.dp, 0.0.dp, 0.0.dp)
    val CornerNone = RectangleShape
    const val SpringDamping = 0.8f
    const val DurationLong = 500.0
    const val Count = 42
    const val Negative = -8
    const val Enabled = true
    inline val FontSize: TextUnit get() = 16.sp
    inline val Tracking: TextUnit get() = -0.25.sp
    inline val Weight: FontWeight get() = FontWeight.Medium
}
"#;
        let parsed = parse_token_file("MixedTokens.kt", src);
        let e = &parsed.objects[0].entries;
        assert_eq!(e.len(), 13);
        assert_eq!(e[0].value, TokenValue::RoundedCornerDp(12.0));
        assert_eq!(e[1].value, TokenValue::RoundedCornerPercent(50.0));
        assert_eq!(e[2].value, TokenValue::CircleShape);
        assert!(matches!(e[3].value, TokenValue::Unparsed(_)));
        assert_eq!(e[4].value, TokenValue::Unparsed("RectangleShape".into()));
        assert_eq!(e[5].value, TokenValue::Float(0.8));
        assert_eq!(e[6].value, TokenValue::Float(500.0));
        assert_eq!(e[7].value, TokenValue::Int(42));
        assert_eq!(e[8].value, TokenValue::Int(-8));
        assert_eq!(e[9].value, TokenValue::Bool(true));
        assert_eq!(e[10].value, TokenValue::Sp(16.0));
        assert_eq!(e[11].value, TokenValue::Sp(-0.25));
        assert_eq!(
            e[12].value,
            TokenValue::Ref {
                object: "FontWeight".into(),
                field: "Medium".into(),
            }
        );
    }

    #[test]
    fn parses_enum_class_and_skips_jvm_inline_value_class() {
        let src = r#"
// VERSION: v0_210
package androidx.compose.material3.tokens

@JvmInline internal value class ColorToken(val id: Int)

internal enum class ColorSchemeKeyTokens {
    Background,
    Error,
    Primary,
    Surface,
}

internal object ColorDarkTokens {
    inline val Primary: Color
        get() = PaletteTokens.Primary80
    inline val SurfaceTint: Color
        get() = Primary
}
"#;
        let parsed = parse_token_file("ColorSchemeKeyTokens.kt", src);
        assert_eq!(parsed.version.as_deref(), Some("v0_210"));
        assert_eq!(parsed.enums.len(), 1);
        assert_eq!(parsed.enums[0].name, "ColorSchemeKeyTokens");
        assert_eq!(
            parsed.enums[0].variants,
            vec!["Background", "Error", "Primary", "Surface"]
        );
        assert_eq!(parsed.objects.len(), 1);
        assert_eq!(parsed.objects[0].name, "ColorDarkTokens");
        assert_eq!(
            parsed.objects[0].entries[1].value,
            TokenValue::Ref {
                object: "ColorDarkTokens".into(),
                field: "Primary".into(),
            }
        );
    }

    #[test]
    fn parses_typography_class_with_multiline_copy() {
        let src = r#"
// VERSION: 41.1.19
internal class TypographyTokens(val fontFamily: FontFamily? = null) {
    val BodyLarge: TextStyle
        inline get() =
            DefaultTextStyle.copy(
                fontFamily = fontFamily ?: TypeScaleTokens.BodyLargeFont,
                fontWeight = TypeScaleTokens.BodyLargeWeight,
            )

    val BodySmall: TextStyle
        inline get() =
            DefaultTextStyle.copy(
                fontSize = TypeScaleTokens.BodySmallSize,
            )
}

internal val DefaultTextStyle = TextStyle.Default
"#;
        let parsed = parse_token_file("TypographyTokens.kt", src);
        assert_eq!(parsed.objects.len(), 1);
        assert_eq!(parsed.objects[0].name, "TypographyTokens");
        assert_eq!(parsed.objects[0].entries.len(), 2);
        assert_eq!(parsed.objects[0].entries[0].name, "BodyLarge");
        assert_eq!(
            parsed.objects[0].entries[0].ty_hint.as_deref(),
            Some("TextStyle")
        );
        assert!(matches!(
            parsed.objects[0].entries[0].value,
            TokenValue::Unparsed(_)
        ));
        assert_eq!(parsed.objects[0].entries[1].name, "BodySmall");
    }

    #[test]
    fn parses_all_upstream_androidx_token_files_when_present() {
        let dir = std::path::Path::new(
            "/tmp/androidx-m3e-ref/compose/material3/material3/src/commonMain/kotlin/androidx/compose/material3/tokens",
        );
        if !dir.is_dir() {
            return;
        }
        let mut count = 0usize;
        let mut total_entries = 0usize;
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|s| s.to_str()) != Some("kt") {
                continue;
            }
            let fname = path.file_name().unwrap().to_string_lossy().to_string();
            let src = std::fs::read_to_string(&path).unwrap();
            let parsed = parse_token_file(&fname, &src);
            assert!(
                !parsed.objects.is_empty() || !parsed.enums.is_empty(),
                "Expected at least one object or enum in {fname}"
            );
            for obj in &parsed.objects {
                assert!(
                    !obj.entries.is_empty(),
                    "Expected non-empty entries in {}::{fname}",
                    obj.name
                );
                total_entries += obj.entries.len();
            }
            count += 1;
        }
        assert_eq!(count, 132, "Expected 132 upstream Kotlin token files");
        assert!(total_entries > 2500, "Expected >2500 parsed token entries, got {total_entries}");
    }
}

// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Kotlin lexer for the M3E (`androidx.compose.material3`) code generator.
//!
//! Covers the Kotlin lexical subset used across `tokens/*.kt`, `MaterialShapes.kt`,
//! and `ImageVector` icon definitions with zero external crate dependencies.

/// Classification of a single Kotlin lexical token.
#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    /// A `// VERSION: <ver>` header comment (stores the trimmed version string).
    VersionComment(String),

    /// Identifier or Kotlin keyword (`package`, `internal`, `object`, `val`, `get`, etc.).
    Ident(String),
    /// String literal `"..."` or raw `"""..."""` with escape sequences decoded.
    StringLit(String),
    /// Hexadecimal integer literal (`0xFF123456`, `0xFF_12_34_56`, `0xFF000000L`).
    HexInt(u64),
    /// Floating-point literal (`12.0f`, `12.0`, `.5f`, `1e-3f`, `12f`).
    Float(f64),
    /// Decimal integer literal (`12`, `12L`, `1_000`).
    Int(i64),

    // Punctuation & operators
    LBrace,    // {
    RBrace,    // }
    LParen,    // (
    RParen,    // )
    LBracket,  // [
    RBracket,  // ]
    Comma,     // ,
    Dot,       // .
    Colon,     // :
    Semicolon, // ;
    Eq,        // =
    Minus,     // -
    Plus,      // +
    Star,      // *
    Slash,     // /
    Lt,        // <
    Gt,        // >
    Question,  // ?
    At,        // @
    Bang,      // !
    Percent,   // %
    Amp,       // &
    Pipe,      // |

    /// Any unrecognized single character (prevents panics on unexpected input).
    Unknown(char),

    /// End of input stream.
    Eof,
}

/// A lexical token paired with its 1-based start line and column.
#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub kind: TokenKind,
    pub line: usize,
    pub col: usize,
}

impl Token {
    /// Creates a new [`Token`] at the given 1-based source location.
    #[inline]
    pub fn new(kind: TokenKind, line: usize, col: usize) -> Self {
        Self { kind, line, col }
    }
}

/// Streaming Kotlin lexer over a UTF-8 source slice.
#[derive(Debug, Clone)]
pub struct Lexer<'a> {
    src: &'a str,
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> Lexer<'a> {
    /// Constructs a new [`Lexer`] positioned at line 1, column 1.
    pub fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    /// Consumes the lexer and returns all tokens up to and including [`TokenKind::Eof`].
    pub fn tokenize_all(mut self) -> Vec<Token> {
        let mut tokens = Vec::new();
        loop {
            let tok = self.next_token();
            let is_eof = tok.kind == TokenKind::Eof;
            tokens.push(tok);
            if is_eof {
                break;
            }
        }
        tokens
    }

    /// Scans and returns the next [`Token`] from the input stream.
    pub fn next_token(&mut self) -> Token {
        loop {
            self.skip_whitespace();

            let start_line = self.line;
            let start_col = self.col;

            let Some(ch) = self.peek() else {
                return Token::new(TokenKind::Eof, start_line, start_col);
            };

            // Comments vs `/`
            if ch == '/' {
                match self.peek_nth(1) {
                    Some('/') => {
                        if let Some(version) = self.consume_line_comment() {
                            return Token::new(
                                TokenKind::VersionComment(version),
                                start_line,
                                start_col,
                            );
                        }
                        continue;
                    }
                    Some('*') => {
                        self.consume_block_comment();
                        continue;
                    }
                    _ => {
                        self.bump();
                        return Token::new(TokenKind::Slash, start_line, start_col);
                    }
                }
            }

            // String literals (`"..."` and `"""..."""`)
            if ch == '"' {
                let s = self.consume_string();
                return Token::new(TokenKind::StringLit(s), start_line, start_col);
            }

            // Backtick-escaped Kotlin identifiers (`` `in` ``)
            if ch == '`' {
                let ident = self.consume_backtick_ident();
                return Token::new(TokenKind::Ident(ident), start_line, start_col);
            }

            // Leading-dot float (`.5`, `.5f`, `.25e-2`) vs `.`
            if ch == '.' {
                if self.peek_nth(1).is_some_and(|c| c.is_ascii_digit()) {
                    let kind = self.consume_leading_dot_float();
                    return Token::new(kind, start_line, start_col);
                }
                self.bump();
                return Token::new(TokenKind::Dot, start_line, start_col);
            }

            // Numbers (hex, float, int)
            if ch.is_ascii_digit() {
                let kind = self.consume_number();
                return Token::new(kind, start_line, start_col);
            }

            // Identifiers and keywords
            if is_ident_start(ch) {
                let ident = self.consume_ident();
                return Token::new(TokenKind::Ident(ident), start_line, start_col);
            }

            // Single-character punctuation & operators
            self.bump();
            let kind = match ch {
                '{' => TokenKind::LBrace,
                '}' => TokenKind::RBrace,
                '(' => TokenKind::LParen,
                ')' => TokenKind::RParen,
                '[' => TokenKind::LBracket,
                ']' => TokenKind::RBracket,
                ',' => TokenKind::Comma,
                ':' => TokenKind::Colon,
                ';' => TokenKind::Semicolon,
                '=' => TokenKind::Eq,
                '-' => TokenKind::Minus,
                '+' => TokenKind::Plus,
                '*' => TokenKind::Star,
                '<' => TokenKind::Lt,
                '>' => TokenKind::Gt,
                '?' => TokenKind::Question,
                '@' => TokenKind::At,
                '!' => TokenKind::Bang,
                '%' => TokenKind::Percent,
                '&' => TokenKind::Amp,
                '|' => TokenKind::Pipe,
                other => TokenKind::Unknown(other),
            };
            return Token::new(kind, start_line, start_col);
        }
    }

    #[inline]
    fn remaining(&self) -> &'a str {
        &self.src[self.pos..]
    }

    #[inline]
    fn peek(&self) -> Option<char> {
        self.remaining().chars().next()
    }

    #[inline]
    fn peek_nth(&self, n: usize) -> Option<char> {
        self.remaining().chars().nth(n)
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(ch)
    }

    fn skip_whitespace(&mut self) {
        while let Some(ch) = self.peek() {
            if ch.is_whitespace() {
                self.bump();
            } else {
                break;
            }
        }
    }

    /// Consumes `// ...` up to (but not including) `\n`.
    /// Returns `Some(version)` if the comment is of the form `// VERSION: <ver>`.
    fn consume_line_comment(&mut self) -> Option<String> {
        // Consume `//`
        self.bump();
        self.bump();

        let body_start = self.pos;
        while let Some(ch) = self.peek() {
            if ch == '\n' {
                break;
            }
            self.bump();
        }
        let body = self.src[body_start..self.pos].trim();
        if let Some(rest) = body.strip_prefix("VERSION:") {
            Some(rest.trim().to_string())
        } else {
            None
        }
    }

    /// Consumes a (possibly nested) Kotlin block comment `/* ... */`.
    fn consume_block_comment(&mut self) {
        // Consume opening `/*`
        self.bump();
        self.bump();
        let mut depth: usize = 1;

        while depth > 0 {
            match (self.peek(), self.peek_nth(1)) {
                (Some('/'), Some('*')) => {
                    self.bump();
                    self.bump();
                    depth += 1;
                }
                (Some('*'), Some('/')) => {
                    self.bump();
                    self.bump();
                    depth -= 1;
                }
                (Some(_), _) => {
                    self.bump();
                }
                (None, _) => break,
            }
        }
    }

    fn consume_ident(&mut self) -> String {
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if is_ident_continue(ch) {
                self.bump();
            } else {
                break;
            }
        }
        self.src[start..self.pos].to_string()
    }

    fn consume_backtick_ident(&mut self) -> String {
        // Consume opening `` ` ``
        self.bump();
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch == '`' || ch == '\n' {
                break;
            }
            self.bump();
        }
        let ident = self.src[start..self.pos].to_string();
        if self.peek() == Some('`') {
            self.bump();
        }
        ident
    }

    fn consume_string(&mut self) -> String {
        // Check for triple-quoted raw string `"""..."""`
        if self.remaining().starts_with("\"\"\"") {
            self.bump();
            self.bump();
            self.bump();
            let start = self.pos;
            while !self.remaining().is_empty() {
                if self.remaining().starts_with("\"\"\"") {
                    let end = self.pos;
                    self.bump();
                    self.bump();
                    self.bump();
                    return self.src[start..end].to_string();
                }
                self.bump();
            }
            return self.src[start..self.pos].to_string();
        }

        // Standard `"..."` string with escape handling
        self.bump(); // opening `"`
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            match ch {
                '"' => break,
                '\\' => {
                    let Some(esc) = self.bump() else {
                        break;
                    };
                    match esc {
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'b' => out.push('\u{0008}'),
                        '\\' => out.push('\\'),
                        '"' => out.push('"'),
                        '\'' => out.push('\''),
                        '$' => out.push('$'),
                        'u' => {
                            let mut hex = String::with_capacity(4);
                            for _ in 0..4 {
                                if let Some(h) = self.peek() {
                                    if h.is_ascii_hexdigit() {
                                        hex.push(h);
                                        self.bump();
                                    } else {
                                        break;
                                    }
                                }
                            }
                            if let Ok(code) = u32::from_str_radix(&hex, 16) {
                                if let Some(decoded) = char::from_u32(code) {
                                    out.push(decoded);
                                }
                            }
                        }
                        other => out.push(other),
                    }
                }
                other => out.push(other),
            }
        }
        out
    }

    fn consume_leading_dot_float(&mut self) -> TokenKind {
        let mut buf = String::from("0.");
        self.bump(); // consume '.'

        while let Some(ch) = self.peek() {
            if ch.is_ascii_digit() {
                buf.push(ch);
                self.bump();
            } else if ch == '_' {
                self.bump();
            } else {
                break;
            }
        }

        self.consume_exponent_into(&mut buf);

        if matches!(self.peek(), Some('f' | 'F' | 'd' | 'D')) {
            self.bump();
        }

        TokenKind::Float(buf.parse::<f64>().unwrap_or(0.0))
    }

    fn consume_number(&mut self) -> TokenKind {
        // Hexadecimal literal: `0x...` or `0X...`
        if self.peek() == Some('0') && matches!(self.peek_nth(1), Some('x' | 'X')) {
            self.bump(); // '0'
            self.bump(); // 'x' / 'X'
            let mut hex = String::new();
            while let Some(ch) = self.peek() {
                if ch.is_ascii_hexdigit() {
                    hex.push(ch);
                    self.bump();
                } else if ch == '_' {
                    self.bump();
                } else {
                    break;
                }
            }
            // Optional integer suffix (`L`, `l`, `u`, `U`, `uL`, `UL`)
            if matches!(self.peek(), Some('u' | 'U')) {
                self.bump();
            }
            if matches!(self.peek(), Some('l' | 'L')) {
                self.bump();
            }
            let val = u64::from_str_radix(&hex, 16).unwrap_or(0);
            return TokenKind::HexInt(val);
        }

        // Decimal integer or floating-point literal
        let mut buf = String::new();
        while let Some(ch) = self.peek() {
            if ch.is_ascii_digit() {
                buf.push(ch);
                self.bump();
            } else if ch == '_' {
                self.bump();
            } else {
                break;
            }
        }

        let mut is_float = false;

        // Fractional part ONLY when `.` is followed by an ASCII digit
        // so that `16.sp` lexes as `Int(16), Dot, Ident("sp")`
        // and `24.0.sp` lexes as `Float(24.0), Dot, Ident("sp")`.
        if self.peek() == Some('.') && self.peek_nth(1).is_some_and(|c| c.is_ascii_digit()) {
            is_float = true;
            buf.push('.');
            self.bump(); // '.'
            while let Some(ch) = self.peek() {
                if ch.is_ascii_digit() {
                    buf.push(ch);
                    self.bump();
                } else if ch == '_' {
                    self.bump();
                } else {
                    break;
                }
            }
        }

        // Scientific exponent (`e-3`, `E+5`, `e2`)
        if self.consume_exponent_into(&mut buf) {
            is_float = true;
        }

        // Type suffix (`f`/`F`/`d`/`D` forces float; `L`/`l`/`u`/`U` for integers)
        if matches!(self.peek(), Some('f' | 'F' | 'd' | 'D')) {
            is_float = true;
            self.bump();
        } else if !is_float {
            if matches!(self.peek(), Some('u' | 'U')) {
                self.bump();
            }
            if matches!(self.peek(), Some('l' | 'L')) {
                self.bump();
            }
        }

        if is_float {
            TokenKind::Float(buf.parse::<f64>().unwrap_or(0.0))
        } else {
            let val = buf
                .parse::<i64>()
                .or_else(|_| buf.parse::<u64>().map(|u| u as i64))
                .unwrap_or(0);
            TokenKind::Int(val)
        }
    }

    /// Attempts to consume an exponent (`[eE][+-]?[0-9_]+`) into `buf`.
    /// Returns `true` if a valid exponent was consumed.
    fn consume_exponent_into(&mut self, buf: &mut String) -> bool {
        if !matches!(self.peek(), Some('e' | 'E')) {
            return false;
        }
        let has_digits = match self.peek_nth(1) {
            Some(c) if c.is_ascii_digit() => true,
            Some('+' | '-') => self.peek_nth(2).is_some_and(|c| c.is_ascii_digit()),
            _ => false,
        };
        if !has_digits {
            return false;
        }

        buf.push(self.bump().unwrap()); // 'e' / 'E'
        if matches!(self.peek(), Some('+' | '-')) {
            buf.push(self.bump().unwrap());
        }
        while let Some(ch) = self.peek() {
            if ch.is_ascii_digit() {
                buf.push(ch);
                self.bump();
            } else if ch == '_' {
                self.bump();
            } else {
                break;
            }
        }
        true
    }
}

#[inline]
fn is_ident_start(ch: char) -> bool {
    ch == '_' || ch.is_alphabetic()
}

#[inline]
fn is_ident_continue(ch: char) -> bool {
    ch == '_' || ch.is_alphanumeric()
}

/// Tokenizes a Kotlin source string into a `Vec<Token>` ending with [`TokenKind::Eof`].
pub fn tokenize(src: &str) -> Vec<Token> {
    Lexer::new(src).tokenize_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(src: &str) -> Vec<TokenKind> {
        tokenize(src).into_iter().map(|t| t.kind).collect()
    }

    #[test]
    fn button_small_tokens_snippet() {
        let src = r#"
/*
 * Copyright 2024 The Android Open Source Project
 */
// VERSION: 41.1.19
// GENERATED CODE - DO NOT MODIFY BY HAND

package androidx.compose.material3.tokens

import androidx.compose.ui.unit.dp

internal object ButtonSmallTokens {
    inline val ContainerShapeRound: ShapeToken
        get() = ShapeKeyTokens.CornerFull

    inline val ContainerHeight: androidx.compose.ui.unit.Dp
        get() = 40.0.dp
}
"#;
        let toks = kinds(src);
        assert_eq!(toks[0], TokenKind::VersionComment("41.1.19".to_string()));
        assert_eq!(toks[1], TokenKind::Ident("package".to_string()));
        assert!(toks.contains(&TokenKind::Ident("ButtonSmallTokens".to_string())));
        assert!(toks.contains(&TokenKind::Float(40.0)));
        assert!(toks.contains(&TokenKind::Ident("dp".to_string())));
        assert_eq!(toks.last(), Some(&TokenKind::Eof));

        // Verify `40.0.dp` sequence specifically: Float(40.0), Dot, Ident("dp")
        let pos = toks
            .iter()
            .position(|k| *k == TokenKind::Float(40.0))
            .expect("40.0 token present");
        assert_eq!(toks[pos + 1], TokenKind::Dot);
        assert_eq!(toks[pos + 2], TokenKind::Ident("dp".to_string()));
    }

    #[test]
    fn hex_colors_and_underscores() {
        let src = "Color(0xFF123456) Color(0xFF_12_34_56) 0xFF000000L";
        assert_eq!(
            kinds(src),
            vec![
                TokenKind::Ident("Color".into()),
                TokenKind::LParen,
                TokenKind::HexInt(0xFF12_3456),
                TokenKind::RParen,
                TokenKind::Ident("Color".into()),
                TokenKind::LParen,
                TokenKind::HexInt(0xFF12_3456),
                TokenKind::RParen,
                TokenKind::HexInt(0xFF00_0000),
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn floats_ints_and_dp_sp_units() {
        let src = "12.0f 12.0 .5f 1e-3f 12 12L -4.59f 16.sp 24.0.sp 0.5.dp";
        assert_eq!(
            kinds(src),
            vec![
                TokenKind::Float(12.0),
                TokenKind::Float(12.0),
                TokenKind::Float(0.5),
                TokenKind::Float(1e-3),
                TokenKind::Int(12),
                TokenKind::Int(12),
                TokenKind::Minus,
                TokenKind::Float(4.59),
                TokenKind::Int(16),
                TokenKind::Dot,
                TokenKind::Ident("sp".into()),
                TokenKind::Float(24.0),
                TokenKind::Dot,
                TokenKind::Ident("sp".into()),
                TokenKind::Float(0.5),
                TokenKind::Dot,
                TokenKind::Ident("dp".into()),
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn nested_block_comments_and_line_tracking() {
        let src = "/* outer /* inner \n still inner */ still outer */\nval x = 1";
        let toks = tokenize(src);
        assert_eq!(
            toks,
            vec![
                Token::new(TokenKind::Ident("val".into()), 3, 1),
                Token::new(TokenKind::Ident("x".into()), 3, 5),
                Token::new(TokenKind::Eq, 3, 7),
                Token::new(TokenKind::Int(1), 3, 9),
                Token::new(TokenKind::Eof, 3, 10),
            ]
        );
    }

    #[test]
    fn annotations_strings_and_punctuation() {
        let src = r#"@OptIn(ExperimentalMaterial3ExpressiveApi::class) val s = "a\n\"b\"\u0021""#;
        assert_eq!(
            kinds(src),
            vec![
                TokenKind::At,
                TokenKind::Ident("OptIn".into()),
                TokenKind::LParen,
                TokenKind::Ident("ExperimentalMaterial3ExpressiveApi".into()),
                TokenKind::Colon,
                TokenKind::Colon,
                TokenKind::Ident("class".into()),
                TokenKind::RParen,
                TokenKind::Ident("val".into()),
                TokenKind::Ident("s".into()),
                TokenKind::Eq,
                TokenKind::StringLit("a\n\"b\"!".into()),
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn punctuation_operators_coverage() {
        let src = "{ } ( ) [ ] , . : ; = - + * / < > ? @ ! % & |";
        assert_eq!(
            kinds(src),
            vec![
                TokenKind::LBrace,
                TokenKind::RBrace,
                TokenKind::LParen,
                TokenKind::RParen,
                TokenKind::LBracket,
                TokenKind::RBracket,
                TokenKind::Comma,
                TokenKind::Dot,
                TokenKind::Colon,
                TokenKind::Semicolon,
                TokenKind::Eq,
                TokenKind::Minus,
                TokenKind::Plus,
                TokenKind::Star,
                TokenKind::Slash,
                TokenKind::Lt,
                TokenKind::Gt,
                TokenKind::Question,
                TokenKind::At,
                TokenKind::Bang,
                TokenKind::Percent,
                TokenKind::Amp,
                TokenKind::Pipe,
                TokenKind::Eof,
            ]
        );
    }
}

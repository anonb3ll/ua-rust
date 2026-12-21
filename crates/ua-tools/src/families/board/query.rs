//! Boolean grep query parser, flat type-list parser, and `G<n>` unfold handle
//! parser (`docs/team-board-and-steering.md` §3.4, task #3192).
//!
//! `&` binds tighter than `|`; parentheses group subexpressions up to depth 32;
//! backslash escapes `\&`, `\|`, `\(`, `\)`, `\\`.

use ua_core::{UaError, UaResult};
use ua_store::board::GrepExpr;

use super::verify::EntryType;

/// Maximum parenthetical nesting depth in a grep expression.
pub const MAX_NESTING_DEPTH: usize = 32;

/// Maximum number of search terms in one grep expression.
pub const MAX_TERMS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    And,
    Or,
    LParen,
    RParen,
}

fn tokenize(input: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut escaped = false;

    let flush = |buf: &mut String, out: &mut Vec<Token>| {
        let trimmed = buf.trim();
        if !trimmed.is_empty() {
            out.push(Token::Word(trimmed.to_string()));
        }
        buf.clear();
    };

    for ch in input.chars() {
        if escaped {
            buf.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else {
            match ch {
                '&' => {
                    flush(&mut buf, &mut out);
                    out.push(Token::And);
                }
                '|' => {
                    flush(&mut buf, &mut out);
                    out.push(Token::Or);
                }
                '(' => {
                    flush(&mut buf, &mut out);
                    out.push(Token::LParen);
                }
                ')' => {
                    flush(&mut buf, &mut out);
                    out.push(Token::RParen);
                }
                _ => buf.push(ch),
            }
        }
    }
    if escaped {
        buf.push('\\');
    }
    flush(&mut buf, &mut out);
    out
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
    terms: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn parse_or(&mut self) -> UaResult<GrepExpr> {
        let mut parts = vec![self.parse_and()?];
        while matches!(self.peek(), Some(Token::Or)) {
            self.pos += 1;
            parts.push(self.parse_and()?);
        }
        Ok(if parts.len() == 1 { parts.remove(0) } else { GrepExpr::Or(parts) })
    }

    fn parse_and(&mut self) -> UaResult<GrepExpr> {
        let mut parts = vec![self.parse_factor()?];
        while matches!(self.peek(), Some(Token::And)) {
            self.pos += 1;
            parts.push(self.parse_factor()?);
        }
        Ok(if parts.len() == 1 { parts.remove(0) } else { GrepExpr::And(parts) })
    }

    fn parse_factor(&mut self) -> UaResult<GrepExpr> {
        match self.peek().cloned() {
            Some(Token::LParen) => {
                self.pos += 1;
                self.depth += 1;
                if self.depth > MAX_NESTING_DEPTH {
                    return Err(UaError::invalid(format!(
                        "query groups nest at most {MAX_NESTING_DEPTH} deep"
                    )));
                }
                if matches!(self.peek(), Some(Token::RParen)) {
                    return Err(UaError::invalid("empty group '()' — put at least one term inside"));
                }
                let inner = self.parse_or()?;
                if !matches!(self.peek(), Some(Token::RParen)) {
                    return Err(UaError::invalid("unbalanced '(' — missing a closing ')'"));
                }
                self.pos += 1;
                self.depth -= 1;
                Ok(inner)
            }
            Some(Token::Word(w)) => {
                self.pos += 1;
                self.terms += 1;
                if self.terms > MAX_TERMS {
                    return Err(UaError::invalid(format!("query may contain at most {MAX_TERMS} terms")));
                }
                Ok(GrepExpr::Term(w))
            }
            Some(Token::RParen) => {
                if self.depth > 0 {
                    Err(UaError::invalid("expected a term before ')'"))
                } else {
                    Err(UaError::invalid("unexpected ')' — no matching '('"))
                }
            }
            Some(Token::And) => Err(UaError::invalid("'&' needs a term on both sides")),
            Some(Token::Or) => Err(UaError::invalid("'|' needs a term on both sides")),
            None => Err(UaError::invalid("expected a search term")),
        }
    }
}

/// Parse a boolean grep expression into a [`GrepExpr`] AST.
pub fn parse_grep_expr(expr: &str) -> UaResult<GrepExpr> {
    let tokens = tokenize(expr);
    if tokens.is_empty() {
        return Err(UaError::invalid("empty search expression"));
    }
    let mut parser = Parser { tokens, pos: 0, depth: 0, terms: 0 };
    let node = parser.parse_or()?;
    if parser.pos != parser.tokens.len() {
        return match parser.peek() {
            Some(Token::RParen) => Err(UaError::invalid("unexpected ')' — no matching '('")),
            Some(Token::LParen) => Err(UaError::invalid("missing an operator ('&' or '|') before '('")),
            Some(Token::Word(w)) => {
                Err(UaError::invalid(format!("missing an operator ('&' or '|') before '{w}'")))
            }
            _ => Err(UaError::invalid("unexpected trailing token in query")),
        };
    }
    Ok(node)
}

/// Parse a flat type filter string such as `"FAIL|FACT"` or `"OBSERVED,CLAIM"`.
pub fn parse_type_list(raw: &str) -> UaResult<Vec<EntryType>> {
    if raw.contains('(') || raw.contains(')') {
        return Err(UaError::invalid("brackets are not valid in types; use a flat list like FAIL|FACT"));
    }
    let mut out = Vec::new();
    for part in raw.split(['|', '&', ',']) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let kind = EntryType::parse(trimmed)?;
        if !out.contains(&kind) {
            out.push(kind);
        }
    }
    Ok(out)
}

/// Parse an unfold handle (`"G12"`, `"g12"`, or `"12"`) into a positive sequence number.
pub fn parse_unfold_handle(raw: &str) -> UaResult<i64> {
    let trimmed = raw.trim();
    let digits = trimmed.strip_prefix('G').or_else(|| trimmed.strip_prefix('g')).unwrap_or(trimmed);
    let seq: i64 = digits.parse().map_err(|_| {
        UaError::invalid(format!("invalid handle '{trimmed}'; expected 'G<seq>' or positive integer"))
    })?;
    if seq < 1 {
        return Err(UaError::invalid("entry_seq must be >= 1"));
    }
    Ok(seq)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_precedence_and_escapes() {
        let ast = parse_grep_expr(r"foo | bar & baz").unwrap();
        assert_eq!(
            ast,
            GrepExpr::Or(vec![
                GrepExpr::Term("foo".into()),
                GrepExpr::And(vec![GrepExpr::Term("bar".into()), GrepExpr::Term("baz".into())]),
            ])
        );
        let esc = parse_grep_expr(r"a\&b | c\(d\)").unwrap();
        assert_eq!(esc, GrepExpr::Or(vec![GrepExpr::Term("a&b".into()), GrepExpr::Term("c(d)".into())]));
    }

    #[test]
    fn rejects_deep_nesting_and_bad_syntax() {
        let deep = format!("{}x{}", "(".repeat(33), ")".repeat(33));
        assert!(parse_grep_expr(&deep).is_err());
        assert!(parse_grep_expr("()").is_err());
        assert!(parse_grep_expr("a &").is_err());
        assert!(parse_grep_expr("(a | b").is_err());
        assert!(parse_grep_expr("a | b)").is_err());
    }

    #[test]
    fn parses_types_and_handles() {
        assert_eq!(parse_type_list("FAIL|FACT,FAIL").unwrap(), vec![EntryType::Fail, EntryType::Fact]);
        assert!(parse_type_list("(FAIL|FACT)").is_err());
        assert_eq!(parse_unfold_handle("G42").unwrap(), 42);
        assert_eq!(parse_unfold_handle("g7").unwrap(), 7);
        assert_eq!(parse_unfold_handle("9").unwrap(), 9);
        assert!(parse_unfold_handle("G0").is_err());
        assert!(parse_unfold_handle("X5").is_err());
    }
}

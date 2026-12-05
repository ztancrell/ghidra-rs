//! A small JSON reader and writer: the part of RFC 8259 the MCP server (`mcp.rs`) needs for its
//! JSON-RPC 2.0 messages. Values, `\uXXXX` escapes (surrogate pairs included) and nesting up to
//! [`MAX_DEPTH`].
//!
//! lean: numbers are `f64` (integers exact up to 2^53, enough for 32-bit addresses), objects keep
//! their keys in order with duplicates kept (the first one wins in [`Value::get`]), and there is
//! no streaming or serde-style typing. Upgrade path: `serde_json`, once the crate takes a JSON
//! dependency for more than this one protocol.

use std::fmt::{self, Write as _};

/// Errors are messages with the byte offset.
pub(crate) type Result<T> = std::result::Result<T, String>;

/// How deep arrays and objects may nest: a bound on the recursion for hostile input.
const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

impl Value {
    /// The member `key` of an object.
    pub(crate) fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    /// A non-negative integer.
    pub(crate) fn as_u64(&self) -> Option<u64> {
        match *self {
            Value::Num(n) if n >= 0.0 && n.fract() == 0.0 && n <= 9_007_199_254_740_992.0 => Some(n as u64),
            _ => None,
        }
    }

    /// An object from key-value pairs.
    pub(crate) fn obj<const N: usize>(pairs: [(&str, Value); N]) -> Value {
        Value::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    pub(crate) fn str(s: impl Into<String>) -> Value {
        Value::Str(s.into())
    }
}

/// Compact JSON, one line (control characters in strings escaped, so a message never spans lines).
impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Null => f.write_str("null"),
            Value::Bool(b) => write!(f, "{b}"),
            Value::Num(n) if n.is_finite() && n.fract() == 0.0 && n.abs() < 9e15 => write!(f, "{}", *n as i64),
            Value::Num(n) if n.is_finite() => write!(f, "{n}"),
            Value::Num(_) => f.write_str("null"),
            Value::Str(s) => write_str(f, s),
            Value::Arr(a) => {
                f.write_char('[')?;
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        f.write_char(',')?;
                    }
                    write!(f, "{v}")?;
                }
                f.write_char(']')
            }
            Value::Obj(m) => {
                f.write_char('{')?;
                for (i, (k, v)) in m.iter().enumerate() {
                    if i > 0 {
                        f.write_char(',')?;
                    }
                    write_str(f, k)?;
                    write!(f, ":{v}")?;
                }
                f.write_char('}')
            }
        }
    }
}

fn write_str(f: &mut fmt::Formatter<'_>, s: &str) -> fmt::Result {
    f.write_char('"')?;
    for c in s.chars() {
        match c {
            '"' => f.write_str("\\\"")?,
            '\\' => f.write_str("\\\\")?,
            '\n' => f.write_str("\\n")?,
            '\r' => f.write_str("\\r")?,
            '\t' => f.write_str("\\t")?,
            c if (c as u32) < 0x20 => write!(f, "\\u{:04x}", c as u32)?,
            c => f.write_char(c)?,
        }
    }
    f.write_char('"')
}

/// Parse one JSON text (surrounding whitespace allowed, nothing else after it).
pub(crate) fn parse(text: &str) -> Result<Value> {
    let mut p = Parser { s: text.as_bytes(), pos: 0 };
    let v = p.value(0)?;
    p.ws();
    match p.pos == p.s.len() {
        true => Ok(v),
        false => p.fail("trailing characters"),
    }
}

struct Parser<'a> {
    s: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn fail<T>(&self, what: &str) -> Result<T> {
        Err(format!("JSON at byte {}: {what}", self.pos))
    }

    fn ws(&mut self) {
        while self.s.get(self.pos).is_some_and(|b| b" \t\r\n".contains(b)) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, lit: &str) -> bool {
        let hit = self.s[self.pos..].starts_with(lit.as_bytes());
        if hit {
            self.pos += lit.len();
        }
        hit
    }

    fn value(&mut self, depth: usize) -> Result<Value> {
        if depth > MAX_DEPTH {
            return self.fail("nested too deep");
        }
        self.ws();
        match self.s.get(self.pos) {
            None => self.fail("unexpected end"),
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string().map(Value::Str),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ if self.eat("null") => Ok(Value::Null),
            _ if self.eat("true") => Ok(Value::Bool(true)),
            _ if self.eat("false") => Ok(Value::Bool(false)),
            _ => self.fail("unexpected character"),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value> {
        self.pos += 1;
        let mut m = Vec::new();
        self.ws();
        if self.eat("}") {
            return Ok(Value::Obj(m));
        }
        loop {
            self.ws();
            if self.s.get(self.pos) != Some(&b'"') {
                return self.fail("expected a key");
            }
            let k = self.string()?;
            self.ws();
            if !self.eat(":") {
                return self.fail("expected ':'");
            }
            m.push((k, self.value(depth + 1)?));
            self.ws();
            if self.eat("}") {
                return Ok(Value::Obj(m));
            }
            if !self.eat(",") {
                return self.fail("expected ',' or '}'");
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value> {
        self.pos += 1;
        let mut a = Vec::new();
        self.ws();
        if self.eat("]") {
            return Ok(Value::Arr(a));
        }
        loop {
            a.push(self.value(depth + 1)?);
            self.ws();
            if self.eat("]") {
                return Ok(Value::Arr(a));
            }
            if !self.eat(",") {
                return self.fail("expected ',' or ']'");
            }
        }
    }

    fn number(&mut self) -> Result<Value> {
        let start = self.pos;
        while self.s.get(self.pos).is_some_and(|b| b"+-.eE0123456789".contains(b)) {
            self.pos += 1;
        }
        // the input is a &str and these bytes are ASCII, so the slice is UTF-8
        let text = std::str::from_utf8(&self.s[start..self.pos]).unwrap_or("");
        text.parse().map(Value::Num).or_else(|_| self.fail("bad number"))
    }

    fn hex4(&mut self) -> Result<u32> {
        let digits = self.s.get(self.pos..self.pos + 4).and_then(|d| std::str::from_utf8(d).ok());
        let v = digits.and_then(|d| u32::from_str_radix(d, 16).ok());
        let Some(v) = v else { return self.fail("bad \\u escape") };
        self.pos += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String> {
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            let Some(&b) = self.s.get(self.pos) else { return self.fail("unterminated string") };
            self.pos += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let Some(&e) = self.s.get(self.pos) else { return self.fail("unterminated string") };
                    self.pos += 1;
                    let c = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.unicode()?,
                        _ => return self.fail("bad escape"),
                    };
                    let mut buf = [0; 4];
                    out.extend(c.encode_utf8(&mut buf).as_bytes());
                }
                b if b < 0x20 => return self.fail("control character in string"),
                b => out.push(b),
            }
        }
        // the bytes copied are whole UTF-8 sequences of the &str input, the escapes encoded
        String::from_utf8(out).or_else(|_| self.fail("bad UTF-8"))
    }

    /// The character of a `\uXXXX` escape, a surrogate pair taking two.
    fn unicode(&mut self) -> Result<char> {
        let hi = self.hex4()?;
        let code = if (0xd800..0xdc00).contains(&hi) {
            if !self.eat("\\u") {
                return self.fail("lone surrogate");
            }
            let lo = self.hex4()?;
            if !(0xdc00..0xe000).contains(&lo) {
                return self.fail("bad surrogate pair");
            }
            0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00)
        } else {
            hi
        };
        char::from_u32(code).map_or_else(|| self.fail("bad \\u escape"), Ok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_errors() {
        let text = r#" {"a":[1,-2.5,true,null],"s":"x\"\n\u00e9\ud83d\ude00","o":{}} "#;
        let v = parse(text).unwrap();
        assert_eq!(
            v.get("a"),
            Some(&Value::Arr(vec![Value::Num(1.0), Value::Num(-2.5), Value::Bool(true), Value::Null]))
        );
        assert_eq!(v.get("s").and_then(Value::as_str), Some("x\"\né😀"));
        assert_eq!(parse(&v.to_string()).unwrap(), v);
        assert_eq!(v.to_string(), r#"{"a":[1,-2.5,true,null],"s":"x\"\né😀","o":{}}"#);
        for bad in ["", "{", "[1,]", "\"\\ud800\"", "01x", "{\"a\" 1}", &"[".repeat(100)] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}

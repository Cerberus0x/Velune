//! Minimal zero-dependency deterministic JSON writer for `apate-cli --json`.
//!
//! Supports `JsonVal::SecretStr(Zeroizing<String>)` and `to_zeroizing_json_string()` so
//! sensitive values (such as one-time recovery keys) are serialized directly into a
//! `Zeroizing<String>` buffer without leaving plain `String` copies behind (`P1-06-SEC-04`).

use zeroize::Zeroizing;

fn escaped_json_str_len(s: &str) -> usize {
    let mut len = 2usize; // opening and closing '"'
    for ch in s.chars() {
        len += match ch {
            '"' | '\\' | '\u{08}' | '\u{0C}' | '\n' | '\r' | '\t' => 2,
            c if (c as u32) < 0x20 => 6, // \uXXXX
            c => c.len_utf8(),
        };
    }
    len
}

fn decimal_u64_len(mut v: u64) -> usize {
    let mut len = 1usize;
    while v >= 10 {
        v /= 10;
        len += 1;
    }
    len
}

fn decimal_i64_len(v: i64) -> usize {
    if v < 0 {
        1 + decimal_u64_len(v.unsigned_abs())
    } else {
        decimal_u64_len(v as u64)
    }
}

pub fn escape_json_str_into(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub enum JsonVal {
    Null,
    Bool(bool),
    I64(i64),
    U64(u64),
    Str(String),
    SecretStr(Zeroizing<String>),
    Arr(Vec<JsonVal>),
    Obj(Vec<(&'static str, JsonVal)>),
}

impl JsonVal {
    /// Computes the exact UTF-8 byte length produced by `write_into` so secret-bearing JSON
    /// buffers allocate once with ZERO heap reallocations (`P1-06-SEC-04`).
    pub fn encoded_len(&self) -> usize {
        match self {
            JsonVal::Null => 4,
            JsonVal::Bool(true) => 4,
            JsonVal::Bool(false) => 5,
            JsonVal::I64(v) => decimal_i64_len(*v),
            JsonVal::U64(v) => decimal_u64_len(*v),
            JsonVal::Str(s) => escaped_json_str_len(s),
            JsonVal::SecretStr(s) => escaped_json_str_len(s),
            JsonVal::Arr(items) => {
                let mut len = 2usize;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        len += 1;
                    }
                    len += item.encoded_len();
                }
                len
            }
            JsonVal::Obj(fields) => {
                let mut len = 2usize;
                for (i, (k, v)) in fields.iter().enumerate() {
                    if i > 0 {
                        len += 1;
                    }
                    len += escaped_json_str_len(k) + 1 + v.encoded_len();
                }
                len
            }
        }
    }

    pub fn to_json_string(&self) -> String {
        let mut out = String::with_capacity(self.encoded_len());
        self.write_into(&mut out);
        out
    }

    /// Serializes directly into a `Zeroizing<String>` pre-allocated to exact `encoded_len()`,
    /// guaranteeing ZERO heap reallocations even for payloads exceeding 512 bytes (`P1-06-SEC-04`).
    pub fn to_zeroizing_json_string(&self) -> Zeroizing<String> {
        let exact_len = self.encoded_len();
        let mut out = Zeroizing::new(String::with_capacity(exact_len));
        let ptr_before = out.as_ptr();
        let cap_before = out.capacity();
        self.write_into(&mut out);
        debug_assert_eq!(out.len(), exact_len);
        debug_assert_eq!(out.as_ptr(), ptr_before);
        debug_assert_eq!(out.capacity(), cap_before);
        out
    }

    fn write_into(&self, out: &mut String) {
        match self {
            JsonVal::Null => out.push_str("null"),
            JsonVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            JsonVal::I64(v) => out.push_str(&v.to_string()),
            JsonVal::U64(v) => out.push_str(&v.to_string()),
            JsonVal::Str(s) => escape_json_str_into(s, out),
            JsonVal::SecretStr(s) => escape_json_str_into(s, out),
            JsonVal::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_into(out);
                }
                out.push(']');
            }
            JsonVal::Obj(fields) => {
                out.push('{');
                for (i, (k, v)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    escape_json_str_into(k, out);
                    out.push(':');
                    v.write_into(out);
                }
                out.push('}');
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroizing_json_exact_capacity_no_reallocation_over_512_bytes() {
        let excluded: Vec<JsonVal> = (0..60)
            .map(|i| {
                JsonVal::Obj(vec![
                    ("rel_path", JsonVal::Str(format!("dir_{i}/sub_\u{6F22}_\"x\"\\t\n\x07"))),
                    ("reason", JsonVal::Str("SYMLINK_NOT_SUPPORTED".to_owned())),
                ])
            })
            .collect();
        let obj = JsonVal::Obj(vec![
            ("ok", JsonVal::Bool(true)),
            ("min_i64", JsonVal::I64(i64::MIN)),
            ("max_u64", JsonVal::U64(u64::MAX)),
            ("empty", JsonVal::Null),
            (
                "recovery_key",
                JsonVal::SecretStr(Zeroizing::new(
                    "APV2-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000"
                        .to_owned(),
                )),
            ),
            ("excluded_items", JsonVal::Arr(excluded)),
        ]);
        let exact = obj.encoded_len();
        assert!(exact > 2048, "expected >2048 B payload, got {exact}");
        let serialized = obj.to_zeroizing_json_string();
        assert_eq!(serialized.len(), exact);
        assert_eq!(serialized.capacity(), exact);
        assert!(serialized.contains("APV2-0000"));
    }
}

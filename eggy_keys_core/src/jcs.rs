//! RFC 8785（JCS）规范 JSON 的写入器，只覆盖现有格式用到的子集：对象、数组、字符串、整数、布尔、null。
//! 和 Dart `request_sig.dart` 的 `canonicalJson` 逐字节一样：
//! - 键按 **UTF-16 码元**排序（Dart `String.compareTo`）；
//! - 字符串只转义 `"`、`\`、U+0000–U+001F（`\b \f \n \r \t` 用短写，别的 `\u00xx` 小写），别的（中文、emoji）原样；
//! - 值是 null 的键**照样写**（`"retire":null`）；没有空白。
//!
//! 值都是借来的（`&str`）：带秘密的 JSON（备份内容里的熵）不在这里多拷一份，写进事先按确切长度 reserve 好的
//! [`SecretBytes`]。

use crate::error::{Result, bad_input};
use crate::secret::SecretBytes;

/// 一个 JSON 值（借来的）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum J<'a> {
    Null,
    Bool(bool),
    /// 只有整数（Dart 那边也只有 int；小数直接拒）。
    Int(i128),
    Str(&'a str),
    Arr(Vec<J<'a>>),
    /// 键的顺序随便给，写的时候排序；重复的键回 BadInput。
    Obj(Vec<(&'a str, J<'a>)>),
}

/// 写到哪儿：普通 String，或者带秘密、不许扩容的缓冲。
pub trait Sink {
    fn put(&mut self, s: &[u8]) -> Result<()>;
}

impl Sink for Vec<u8> {
    fn put(&mut self, s: &[u8]) -> Result<()> {
        self.extend_from_slice(s);
        Ok(())
    }
}

impl Sink for SecretBytes {
    fn put(&mut self, s: &[u8]) -> Result<()> {
        self.push_slice(s)
    }
}

/// 只数长度。
struct Counter(usize);
impl Sink for Counter {
    fn put(&mut self, s: &[u8]) -> Result<()> {
        self.0 = self.0.saturating_add(s.len());
        Ok(())
    }
}

pub(crate) fn utf16_cmp(a: &str, b: &str) -> core::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn write_str<S: Sink>(s: &str, out: &mut S) -> Result<()> {
    out.put(b"\"")?;
    let bytes = s.as_bytes();
    let mut start = 0;
    for (i, &c) in bytes.iter().enumerate() {
        let esc: Option<&[u8]> = match c {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            0x08 => Some(b"\\b"),
            0x0c => Some(b"\\f"),
            b'\n' => Some(b"\\n"),
            b'\r' => Some(b"\\r"),
            b'\t' => Some(b"\\t"),
            _ => None,
        };
        if esc.is_none() && c >= 0x20 {
            continue;
        }
        out.put(bytes.get(start..i).unwrap_or_default())?;
        match esc {
            Some(e) => out.put(e)?,
            None => {
                const H: &[u8; 16] = b"0123456789abcdef";
                let hi = H.get(usize::from(c >> 4)).copied().unwrap_or(b'0');
                let lo = H.get(usize::from(c & 0xf)).copied().unwrap_or(b'0');
                out.put(&[b'\\', b'u', b'0', b'0', hi, lo])?;
            }
        }
        start = i + 1;
    }
    out.put(bytes.get(start..).unwrap_or_default())?;
    out.put(b"\"")
}

fn write_val<S: Sink>(v: &J<'_>, out: &mut S) -> Result<()> {
    match v {
        J::Null => out.put(b"null"),
        J::Bool(true) => out.put(b"true"),
        J::Bool(false) => out.put(b"false"),
        J::Int(n) => out.put(n.to_string().as_bytes()),
        J::Str(s) => write_str(s, out),
        J::Arr(items) => {
            out.put(b"[")?;
            for (i, x) in items.iter().enumerate() {
                if i > 0 {
                    out.put(b",")?;
                }
                write_val(x, out)?;
            }
            out.put(b"]")
        }
        J::Obj(fields) => {
            let mut sorted: Vec<&(&str, J<'_>)> = fields.iter().collect();
            sorted.sort_by(|a, b| utf16_cmp(a.0, b.0));
            for w in sorted.windows(2) {
                if let [a, b] = w
                    && a.0 == b.0
                {
                    return Err(bad_input("duplicate key"));
                }
            }
            out.put(b"{")?;
            for (i, (k, x)) in sorted.iter().enumerate() {
                if i > 0 {
                    out.put(b",")?;
                }
                write_str(k, out)?;
                out.put(b":")?;
                write_val(x, out)?;
            }
            out.put(b"}")
        }
    }
}

/// 规范 JSON（不带秘密）。
pub fn to_string(v: &J<'_>) -> Result<String> {
    let mut out = Vec::new();
    write_val(v, &mut out)?;
    String::from_utf8(out).map_err(|_| bad_input("utf8"))
}

/// 规范 JSON 写进带秘密的缓冲：先数长度、按确切长度 reserve，再写（不扩容）。
pub fn to_secret(v: &J<'_>) -> Result<SecretBytes> {
    let mut c = Counter(0);
    write_val(v, &mut c)?;
    let mut out = SecretBytes::with_capacity(c.0);
    write_val(v, &mut out)?;
    Ok(out)
}

/// serde_json 的值 → [J]（只收整数；小数、超出 i128 的拒）。不用于秘密。
pub fn from_value(v: &serde_json::Value) -> Result<J<'_>> {
    use serde_json::Value;
    Ok(match v {
        Value::Null => J::Null,
        Value::Bool(b) => J::Bool(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                J::Int(i128::from(i))
            } else if let Some(u) = n.as_u64() {
                J::Int(i128::from(u))
            } else {
                return Err(bad_input("json number"));
            }
        }
        Value::String(s) => J::Str(s),
        Value::Array(a) => J::Arr(a.iter().map(from_value).collect::<Result<_>>()?),
        Value::Object(m) => J::Obj(
            m.iter()
                .map(|(k, x)| Ok((k.as_str(), from_value(x)?)))
                .collect::<Result<_>>()?,
        ),
    })
}

/// serde_json 的对象 → [J::Obj]。
pub fn from_value_map(m: &serde_json::Map<String, serde_json::Value>) -> Result<J<'_>> {
    Ok(J::Obj(
        m.iter()
            .map(|(k, x)| Ok((k.as_str(), from_value(x)?)))
            .collect::<Result<_>>()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_like_dart() {
        let v = J::Obj(vec![
            ("b", J::Str("a\"b\\c\n\u{1}\u{1f}中文😀")),
            ("a", J::Null),
            ("é", J::Int(-5)),
            ("\u{ffff}", J::Bool(true)),
            ("😀", J::Arr(vec![J::Str(""), J::Bool(false)])),
        ]);
        // UTF-16 排序：😀（D83D…）排在 U+FFFF 前面（UTF-8 / 码点排序会反过来）。
        assert_eq!(
            to_string(&v).unwrap(),
            "{\"a\":null,\"b\":\"a\\\"b\\\\c\\n\\u0001\\u001f中文😀\",\"é\":-5,\"😀\":[\"\",false],\"\u{ffff}\":true}"
        );
    }

    #[test]
    fn duplicate_keys_rejected() {
        assert!(to_string(&J::Obj(vec![("a", J::Null), ("a", J::Null)])).is_err());
    }

    #[test]
    fn secret_exact_capacity() {
        let v = J::Obj(vec![("k", J::Str("v"))]);
        let s = to_secret(&v).unwrap();
        assert_eq!(s.expose(), b"{\"k\":\"v\"}");
        assert_eq!(s.capacity(), s.len());
    }
}

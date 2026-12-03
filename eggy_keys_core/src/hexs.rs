//! 十六进制。秘密一律走 base16ct（常数时间）；不是秘密的（地址、摘要、公钥）用这里的小函数。

use crate::error::{Result, bad_input};
use crate::secret::{SecretArr, SecretString};

const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// 小写、带 `0x`（Dart `Bytes.hex`）。不用于秘密。
#[must_use]
pub fn hex0x(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 + b.len() * 2);
    s.push_str("0x");
    push_hex(&mut s, b);
    s
}

/// 小写、不带 `0x`。不用于秘密。
#[must_use]
pub fn hex_bare(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    push_hex(&mut s, b);
    s
}

fn push_hex(s: &mut String, b: &[u8]) {
    for v in b {
        s.push(char::from(
            DIGITS.get(usize::from(v >> 4)).copied().unwrap_or(b'0'),
        ));
        s.push(char::from(
            DIGITS.get(usize::from(v & 0xf)).copied().unwrap_or(b'0'),
        ));
    }
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// `0x` + 十六进制（大小写都收）→ 字节。不用于秘密。没有 `0x`、奇数长度、别的字符回 BadInput。
pub fn unhex0x(s: &str) -> Result<Vec<u8>> {
    let t = s.strip_prefix("0x").ok_or(bad_input("hex prefix"))?;
    unhex_bare(t)
}

/// 不带前缀的十六进制（大小写都收）。
pub fn unhex_bare(t: &str) -> Result<Vec<u8>> {
    let b = t.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err(bad_input("hex length"));
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for [h, l] in b.as_chunks::<2>().0 {
        match (nibble(*h), nibble(*l)) {
            (Some(h), Some(l)) => out.push((h << 4) | l),
            _ => return Err(bad_input("hex digit")),
        }
    }
    Ok(out)
}

/// 定长：`0x` + 正好 N 字节。
pub fn unhex0x_n<const N: usize>(s: &str) -> Result<[u8; N]> {
    unhex0x(s)?.try_into().map_err(|_| bad_input("hex size"))
}

/// 规范写法：`0x` + 小写（Dart `isCanonical` 的 bytes / bytes32、备份文件里的字段）。
#[must_use]
pub fn is_lower_hex0x(s: &str) -> bool {
    s.strip_prefix("0x").is_some_and(|t| {
        t.len() % 2 == 0
            && t.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

/// 小写 `0x` 十六进制 → 定长字节，只收小写（备份文件 `_hex`）。不用于秘密。
pub fn unhex0x_lower_n<const N: usize>(s: &str) -> Result<[u8; N]> {
    if !is_lower_hex0x(s) {
        return Err(bad_input("hex not lowercase"));
    }
    unhex0x_n::<N>(s)
}

/// 秘密：小写 `0x` 十六进制 → 定长秘密（base16ct 常数时间）。
pub fn secret_unhex0x_lower<const N: usize>(s: &str) -> Result<SecretArr<N>> {
    let t = s.strip_prefix("0x").ok_or(bad_input("hex prefix"))?;
    let mut out = SecretArr::<N>::zero();
    let n = base16ct::lower::decode(t.as_bytes(), out.expose_mut())
        .map_err(|_| bad_input("hex"))?
        .len();
    if n != N || t.len() != N * 2 {
        return Err(bad_input("hex size"));
    }
    Ok(out)
}

/// 秘密 → 小写 `0x` 十六进制（容量事先留好）。
pub fn secret_hex0x(b: &[u8]) -> Result<SecretString> {
    let mut s = SecretString::with_capacity(2 + b.len() * 2);
    s.push_str("0x")?;
    let mut buf = zeroize::Zeroizing::new(vec![0u8; b.len() * 2]);
    let enc = base16ct::lower::encode_str(b, &mut buf).map_err(|_| bad_input("hex"))?;
    s.push_str(enc)?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        assert_eq!(hex0x(&[0, 1, 0xab]), "0x0001ab");
        assert_eq!(unhex0x("0x0001AB").unwrap(), vec![0, 1, 0xab]);
        assert!(unhex0x("0001ab").is_err());
        assert!(unhex0x("0x0").is_err());
        assert!(
            unhex0x("0x+f").is_err(),
            "Dart int.tryParse 收 +f，这里不收（只能更严）"
        );
        assert!(unhex0x("0xzz").is_err());
        assert!(is_lower_hex0x("0xab"));
        assert!(!is_lower_hex0x("0xAB"));
        let s = secret_unhex0x_lower::<2>("0xab01").unwrap();
        assert_eq!(s.expose(), &[0xab, 1]);
        assert!(secret_unhex0x_lower::<2>("0xAB01").is_err());
        assert!(secret_unhex0x_lower::<2>("0xab0102").is_err());
        assert_eq!(secret_hex0x(&[0xab, 1]).unwrap().expose(), "0xab01");
    }
}

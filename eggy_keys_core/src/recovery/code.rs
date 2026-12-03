//! 恢复码格式（照 `features/account/domain/recovery_code.dart`）：128 位熵 + 12 位校验 = 140 位，从高位起每 5 位一个
//! Crockford Base32 字符（去掉 I、L、O、U），28 位。校验 = SHA-256("EGGY-RC-CHK-V1" ‖ 熵) 的前 12 位。
//! 输入时转大写、去掉空格、`-`、换行、制表；O 当 0、I / L 当 1；出现 U 或别的字符报错。

use crate::error::{Result, bad_input};
use crate::hash::sha256;
use crate::secret::{Secret16, SecretBytes, SecretString};

pub const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
pub const LEN: usize = 28;
const TAG: &[u8] = b"EGGY-RC-CHK-V1";

/// 核对结果（和 Dart `RecoveryCodeCheck` 一样）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    Short,
    BadChar,
    Typo,
    Ok,
}

fn check12(entropy: &[u8; 16]) -> u16 {
    let c = sha256(&[TAG, entropy]);
    let a = u16::from(c.first().copied().unwrap_or(0));
    let b = u16::from(c.get(1).copied().unwrap_or(0));
    (a << 4) | (b >> 4)
}

/// 熵 → 28 个字符（不带 `-`）。
pub fn encode(entropy: &Secret16) -> Result<SecretString> {
    let e = entropy.expose();
    let mut acc: u128 = 0;
    for b in e {
        acc = (acc << 8) | u128::from(*b);
    }
    let chk = u128::from(check12(e));
    let mut out = SecretString::with_capacity(LEN);
    // 140 位 = acc 128 ‖ chk 12。第 i 个字符（从 0 起）是 [140 - 5(i+1), 140 - 5i) 这 5 位。
    for i in 0..LEN {
        let shift = 140 - 5 * (i + 1);
        let v = if shift >= 12 {
            (acc >> (shift - 12)) & 31
        } else {
            ((acc << (12 - shift)) | (chk >> shift)) & 31
        };
        let c = ALPHABET
            .get(usize::try_from(v).unwrap_or(0))
            .copied()
            .unwrap_or(b'0');
        out.push(char::from(c))?;
    }
    let mut z = acc;
    zeroize::Zeroize::zeroize(&mut z);
    Ok(out)
}

/// 7 组 × 4 位、组间 `-`。
pub fn format(code: &SecretString) -> Result<SecretString> {
    let mut out = SecretString::with_capacity(LEN + 6);
    for (i, c) in code.expose().chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-')?;
        }
        out.push(c)?;
    }
    Ok(out)
}

fn value_of(c: u8) -> Option<u8> {
    ALPHABET
        .iter()
        .position(|a| *a == c)
        .and_then(|p| u8::try_from(p).ok())
}

/// 输入 → 规范化后的 5 位值（最多 [LEN] + 1 个，多了就停：只需要知道「多了」）。
fn normalize(input: &[u8]) -> core::result::Result<([u8; LEN + 1], usize), Check> {
    let mut vals = [0u8; LEN + 1];
    let mut n = 0usize;
    for &raw in input {
        let c = raw.to_ascii_uppercase();
        if matches!(c, b' ' | b'-' | b'\n' | b'\t') {
            continue;
        }
        let c = match c {
            b'O' => b'0',
            b'I' | b'L' => b'1',
            x => x,
        };
        let Some(v) = value_of(c) else {
            return Err(Check::BadChar);
        };
        if n <= LEN {
            if let Some(slot) = vals.get_mut(n) {
                *slot = v;
            }
            n += 1;
        }
    }
    Ok((vals, n))
}

/// 核对输入（只看格式和校验）。
#[must_use]
pub fn check(input: &[u8]) -> Check {
    match decode(input) {
        Ok(_) => Check::Ok,
        Err(c) => c,
    }
}

/// 输入 → 熵（校验对得上才回）。
pub fn decode(input: &[u8]) -> core::result::Result<Secret16, Check> {
    let (mut vals, n) = normalize(input)?;
    if n < LEN {
        zeroize::Zeroize::zeroize(&mut vals);
        return Err(Check::Short);
    }
    if n > LEN {
        zeroize::Zeroize::zeroize(&mut vals);
        return Err(Check::Typo);
    }
    let mut hi: u128 = 0;
    let mut lo: u16 = 0;
    // 140 位：前 128 位进 hi，后 12 位进 lo。
    for (i, v) in vals.iter().take(LEN).enumerate() {
        for bit in (0..5).rev() {
            let b = (v >> bit) & 1;
            let pos = i * 5 + (4 - bit);
            if pos < 128 {
                hi = (hi << 1) | u128::from(b);
            } else {
                lo = (lo << 1) | u16::from(b);
            }
        }
    }
    zeroize::Zeroize::zeroize(&mut vals);
    let mut e = hi.to_be_bytes();
    hi = 0;
    let _ = hi;
    let ok = check12(&e) == lo;
    let s = Secret16::from_array(e);
    zeroize::Zeroize::zeroize(&mut e);
    if ok { Ok(s) } else { Err(Check::Typo) }
}

/// 原生页的输入（键盘、粘贴）规整成码字（大写、去空格和 `-`、O → 0、I / L → 1），最多 [LEN] 个（多的截掉，和 Dart
/// groupRecoveryInput 一样），再核（和 Dart checkRecoveryCode 一样：有坏字回 BadChar，不够 Short，多了 Typo，校验不对 Typo）。
/// 规整后的码是秘密（只写给原生）。
pub fn normalize_text(input: &[u8]) -> (SecretBytes, Check) {
    let mut out = SecretBytes::with_capacity(LEN);
    let mut bad = false;
    for &raw in input {
        let c = raw.to_ascii_uppercase();
        if matches!(c, b' ' | b'-' | b'\n' | b'\t') {
            continue;
        }
        let c = match c {
            b'O' => b'0',
            b'I' | b'L' => b'1',
            x => x,
        };
        if value_of(c).is_none() {
            bad = true;
            continue;
        }
        if out.len() < LEN {
            // 容量正好 LEN，不会扩容。
            let _ = out.push_slice(&[c]);
        }
    }
    let status = if bad { Check::BadChar } else { check(input) };
    (out, status)
}

/// 给 FFI 用：输入不对时统一回 BadInput（原因区分短、坏字符、抄错）。
pub fn decode_input(input: &[u8]) -> Result<Secret16> {
    decode(input).map_err(|c| match c {
        Check::Short => bad_input("recovery code short"),
        Check::BadChar => bad_input("recovery code char"),
        _ => bad_input("recovery code typo"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_example() {
        // Dart 注释里的例子：000G-40R4-0M30-E209-185G-R38E-1X8Y（熵 00 01 02 … 0f）。
        let e = Secret16::from_array(core::array::from_fn(|i| u8::try_from(i).unwrap()));
        let c = encode(&e).unwrap();
        assert_eq!(
            format(&c).unwrap().expose(),
            "000G-40R4-0M30-E209-185G-R38E-1X8Y"
        );
        let back = decode(b"000g 40r4-0m30-e209-185g-r38e-1x8y").unwrap();
        assert_eq!(back.expose(), e.expose());
    }

    #[test]
    fn input_rules() {
        let e = Secret16::from_array([0xa5; 16]);
        let c = encode(&e).unwrap();
        let s = c.expose().to_owned();
        assert_eq!(check(s.as_bytes()), Check::Ok);
        assert_eq!(check(s.replace('0', "O").as_bytes()), Check::Ok);
        assert_eq!(check(s.replace('1', "l").as_bytes()), Check::Ok);
        assert_eq!(check(b"000G-40R4"), Check::Short);
        assert_eq!(check(format!("{s}U").as_bytes()), Check::BadChar);
        assert_eq!(check(format!("{s}0").as_bytes()), Check::Typo);
        let mut t = s.into_bytes();
        t[5] = if t[5] == b'2' { b'3' } else { b'2' };
        assert_eq!(check(&t), Check::Typo);
    }

    #[test]
    fn normalize_text_rules() {
        let e = Secret16::from_array([0x5a; 16]);
        let c = encode(&e).unwrap();
        let s = c.expose().to_owned();
        let pretty = format(&c)
            .unwrap()
            .expose()
            .to_lowercase()
            .replace('0', "o");
        let (n, st) = normalize_text(pretty.as_bytes());
        assert_eq!(st, Check::Ok);
        assert_eq!(n.expose(), s.as_bytes());
        let (n, st) = normalize_text(format!("{s}00").as_bytes());
        assert_eq!((n.len(), st), (LEN, Check::Typo), "多了截到 28、回 typo");
        let (_, st) = normalize_text(b"000G-U0R4");
        assert_eq!(st, Check::BadChar, "U 不在字母表里");
        let (n, st) = normalize_text("000G-40\u{4e2d}".as_bytes());
        assert_eq!((n.expose(), st), (&b"000G40"[..], Check::BadChar));
        assert_eq!(normalize_text(b"000G").1, Check::Short);
    }
}

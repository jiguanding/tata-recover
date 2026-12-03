//! BIP-39：16 字节熵 → 12 个英文词（校验位 = SHA-256 的前 4 位）→ PBKDF2-HMAC-SHA512(助记词, "mnemonic", 2048, 64)。
//! 对外入口额外密码永远为空；带额外密码的那个只在 crate 里（给 BIP-39 官方向量用，向量用的是 "TREZOR"）。

use hmac::Hmac;
use sha2::Sha512;

use crate::error::{Result, internal};
use crate::hash::sha256;
use crate::secret::{Secret16, Secret64, SecretBytes, SecretString};

/// bitcoin/bips bip-0039/english.txt（MIT），SHA-256 `2f5eed53…`（selftest 核）。
const ENGLISH: &str = include_str!("english.txt");

pub const ENGLISH_SHA256: [u8; 32] = [
    0x2f, 0x5e, 0xed, 0x53, 0xa4, 0x72, 0x7b, 0x4b, 0xf8, 0x88, 0x0d, 0x8f, 0x3f, 0x19, 0x9e, 0xfc,
    0x90, 0xe5, 0x85, 0x03, 0x64, 0x6d, 0x9f, 0xf8, 0xef, 0xf3, 0xa2, 0xed, 0x3b, 0x24, 0xdb, 0xda,
];

pub fn wordlist_ok() -> bool {
    sha256(&[ENGLISH.as_bytes()]) == ENGLISH_SHA256 && ENGLISH.lines().count() == 2048
}

/// 第 i 行在 text 里的起点（第 M − 1 个是总长度，词表以换行结尾）：编译期从 `include_str!` 的词表算好。
/// audit1b BIP-2：取词以前用 `lines().nth(i)` 从头数行，耗时随秘密下标变；现在只查这张表、切一段，
/// 和下标无关地多走的只有一次查表。只在 `const` 里用：行数不对、越界都是编译错误，运行时不会 panic。
#[allow(clippy::indexing_slicing)]
pub(crate) const fn line_starts<const M: usize>(text: &str) -> [u32; M] {
    let b = text.as_bytes();
    let mut out = [0u32; M];
    let (mut i, mut k) = (0usize, 1usize);
    assert!(b.len() < u32::MAX as usize);
    while i < b.len() {
        if b[i] == b'\n' {
            out[k] = (i + 1) as u32;
            k += 1;
        }
        i += 1;
    }
    assert!(k == M);
    out
}

/// 第 i 个词（不带换行）：查 [line_starts] 的表、切一段，词表里有就有。
pub(crate) fn line_at(text: &'static str, starts: &[u32], i: usize) -> Option<&'static str> {
    let a = usize::try_from(*starts.get(i)?).ok()?;
    let b = usize::try_from(*starts.get(i.checked_add(1)?)?).ok()?;
    text.get(a..b.checked_sub(1)?)
}

static WORD_AT: [u32; 2049] = line_starts::<2049>(ENGLISH);

fn word(i: usize) -> Result<&'static str> {
    line_at(ENGLISH, &WORD_AT, i).ok_or(internal("wordlist"))
}

/// 12 个词的下标（每个 11 位）。
fn indices(entropy: &Secret16) -> [u16; 12] {
    let e = entropy.expose();
    let check = sha256(&[e]).first().copied().unwrap_or(0) >> 4;
    let mut acc: u128 = 0;
    for b in e {
        acc = (acc << 8) | u128::from(*b);
    }
    // 132 位 = 熵 128 ‖ 校验 4：从高位起每 11 位一个词。
    let mut out = [0u16; 12];
    for (i, slot) in out.iter_mut().enumerate() {
        let shift = 132 - 11 * (i + 1);
        let v = if shift >= 4 {
            (acc >> (shift - 4)) & 0x7ff
        } else {
            ((acc << (4 - shift)) | u128::from(check)) & 0x7ff
        };
        *slot = u16::try_from(v).unwrap_or(0);
    }
    let mut z = acc;
    zeroize::Zeroize::zeroize(&mut z);
    out
}

/// 助记词（空格分开）。容量事先算好。opentool：开源解密工具（eggy_recover）要用，pub(crate) → pub，行为不变。
pub fn mnemonic(entropy: &Secret16) -> Result<SecretString> {
    let mut idx = indices(entropy);
    let mut words: [&str; 12] = [""; 12];
    let mut len = 11;
    for (w, i) in words.iter_mut().zip(idx.iter()) {
        *w = word(usize::from(*i))?;
        len += w.len();
    }
    zeroize::Zeroize::zeroize(&mut idx);
    let mut s = SecretString::with_capacity(len);
    for (i, w) in words.iter().enumerate() {
        if i > 0 {
            s.push(' ')?;
        }
        s.push_str(w)?;
    }
    // 词表里的位置也是秘密：用完把这 12 个引用换成空串。
    words
        .iter_mut()
        .for_each(|w| *w = core::hint::black_box(""));
    Ok(s)
}

/// BIP-39 种子（额外密码为空）。
pub fn seed(entropy: &Secret16) -> Result<Secret64> {
    seed_with_passphrase(entropy, "")
}

/// 带额外密码（只给官方向量）。
pub(crate) fn seed_with_passphrase(entropy: &Secret16, passphrase: &str) -> Result<Secret64> {
    let m = mnemonic(entropy)?;
    let mut salt = SecretBytes::with_capacity(8 + passphrase.len());
    salt.push_slice(b"mnemonic")?;
    salt.push_slice(passphrase.as_bytes())?;
    let mut out = Secret64::zero();
    pbkdf2::pbkdf2::<Hmac<Sha512>>(m.expose().as_bytes(), salt.expose(), 2048, out.expose_mut())
        .map_err(|_| internal("pbkdf2"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hexs::{hex_bare, unhex_bare};

    // trezor/python-mnemonic vectors.json 里 16 字节熵的 8 条（额外密码 "TREZOR"）。
    const OFFICIAL: &str = include_str!("../../tests/data/bip39_trezor_128.json");

    #[test]
    fn wordlist() {
        assert!(wordlist_ok());
    }

    /// audit1b BIP-2：查表取的 2,048 个词和老写法（`lines().nth(i)`）逐个一样，表外的下标拿不到词。
    #[test]
    fn word_table_matches_lines() {
        assert_eq!(WORD_AT[2048] as usize, ENGLISH.len());
        for i in 0..2048 {
            assert_eq!(word(i).unwrap(), ENGLISH.lines().nth(i).unwrap(), "{i}");
        }
        assert!(word(2048).is_err());
        assert!(word(usize::MAX).is_err());
        assert_eq!(word(0).unwrap(), "abandon");
        assert_eq!(word(2047).unwrap(), "zoo");
    }

    #[test]
    fn official_vectors() {
        let v: serde_json::Value = serde_json::from_str(OFFICIAL).unwrap();
        let cases = v.as_array().unwrap();
        assert_eq!(cases.len(), 8);
        for c in cases {
            let e = Secret16::from_slice(&unhex_bare(c[0].as_str().unwrap()).unwrap()).unwrap();
            assert_eq!(mnemonic(&e).unwrap().expose(), c[1].as_str().unwrap());
            let s = seed_with_passphrase(&e, "TREZOR").unwrap();
            assert_eq!(hex_bare(s.expose()), c[2].as_str().unwrap());
        }
    }
}

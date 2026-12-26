//! 变长 BIP-39（公链格式包第二部分 v3.1 1.5「secret bip39」：熵 16 / 20 / 24 / 28 / 32 字节 ↔ 12 / 15 / 18 / 21 / 24 个词；
//! 第一部分 v4 1.1：种子 = PBKDF2-HMAC-SHA512(NFKD(助记词), "mnemonic", 2048, 64)，额外密码永远为空）。
//!
//! 老的 `seed/bip39.rs` 只收 16 字节（在开源工具逐字节清单里，不动）；这里另写一份变长的，词表同一个文件
//! （`include_str!`，sha256 核到 [crate::seed::bip39::ENGLISH_SHA256]）。英文词表全是 ASCII，NFKD 不改字节。
//! 取词照老代码查行首表（和下标无关地多走一次查表）；词 → 下标整表扫完再定（不在找到时提前停）。

use hmac::Hmac;
use sha2::Sha512;

use crate::error::{Result, bad_input, internal};
use crate::hash::sha256;
use crate::secret::{Secret32, Secret64, SecretString};
use crate::seed::bip39::{ENGLISH_SHA256, line_at, line_starts};

const ENGLISH: &str = include_str!("../../seed/english.txt");
static WORD_AT: [u32; 2049] = line_starts::<2049>(ENGLISH);

/// 五种熵长度（字节）。
pub const LENS: [usize; 5] = [16, 20, 24, 28, 32];

/// 变长熵（16–32 字节，存在 32 字节的秘密数组里，drop 清零）。
pub struct Entropy {
    buf: Secret32,
    len: usize,
}

impl core::fmt::Debug for Entropy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Entropy {{ len: {}, [redacted] }}", self.len)
    }
}

impl Entropy {
    /// 拷进来（调用方清自己那份）；长度不是五种之一回 BadInput（stage `shape`）。
    pub fn from_slice(b: &[u8]) -> Result<Self> {
        if !LENS.contains(&b.len()) {
            return Err(bad_input("shape"));
        }
        let mut buf = Secret32::zero();
        buf.expose_mut()
            .get_mut(..b.len())
            .ok_or(internal("entropy"))?
            .copy_from_slice(b);
        Ok(Self { buf, len: b.len() })
    }

    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.buf.expose().get(..self.len).unwrap_or_default()
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// 词数（熵位数 + 校验位数）/ 11。
    #[must_use]
    pub const fn word_count(&self) -> usize {
        self.len * 8 * 33 / 32 / 11
    }
}

/// 词表没被改过（启动自测、单测用）。
#[must_use]
pub fn wordlist_ok() -> bool {
    sha256(&[ENGLISH.as_bytes()]) == ENGLISH_SHA256 && ENGLISH.lines().count() == 2048
}

/// 熵 ‖ 校验（前 len/4 位）里第 `bit` 位（从高位数）。
fn bit_at(ent: &[u8], chk: u8, bit: usize) -> u16 {
    let byte = ent.get(bit / 8).copied().unwrap_or(chk);
    u16::from((byte >> (7 - bit % 8)) & 1)
}

/// 熵 → 助记词（单空格分开）。容量事先算好。
pub fn mnemonic(e: &Entropy) -> Result<SecretString> {
    let ent = e.expose();
    let chk = sha256(&[ent]).first().copied().unwrap_or(0);
    let n = e.word_count();
    let mut words: [&str; 24] = [""; 24];
    let mut len = n.saturating_sub(1);
    for (w, slot) in words.iter_mut().enumerate().take(n) {
        let mut idx: u16 = 0;
        for b in 0..11 {
            idx = (idx << 1) | bit_at(ent, chk, w * 11 + b);
        }
        *slot = line_at(ENGLISH, &WORD_AT, usize::from(idx)).ok_or(internal("wordlist"))?;
        len += slot.len();
    }
    let mut s = SecretString::with_capacity(len);
    for (i, w) in words.iter().take(n).enumerate() {
        if i > 0 {
            s.push(' ')?;
        }
        s.push_str(w)?;
    }
    words
        .iter_mut()
        .for_each(|w| *w = core::hint::black_box(""));
    Ok(s)
}

/// 熵 → 64 字节种子（额外密码为空）。
pub fn seed(e: &Entropy) -> Result<Secret64> {
    seed_with(e, "")
}

pub(crate) fn seed_with(e: &Entropy, passphrase: &str) -> Result<Secret64> {
    let m = mnemonic(e)?;
    let mut salt = crate::secret::SecretBytes::with_capacity(8 + passphrase.len());
    salt.push_slice(b"mnemonic")?;
    salt.push_slice(passphrase.as_bytes())?;
    let mut out = Secret64::zero();
    pbkdf2::pbkdf2::<Hmac<Sha512>>(m.expose().as_bytes(), salt.expose(), 2048, out.expose_mut())
        .map_err(|_| internal("pbkdf2"))?;
    Ok(out)
}

/// 一个词 → 下标：2,048 个词全比一遍再定（不在找到时提前停）。
fn index_of(word: &[u8]) -> Option<u16> {
    let mut found: Option<u16> = None;
    for i in 0..2048u16 {
        let w = line_at(ENGLISH, &WORD_AT, usize::from(i))?;
        let same = w.len() == word.len()
            && w.bytes()
                .zip(word.iter())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0;
        if same {
            found = Some(i);
        }
    }
    found
}

/// 助记词（12 / 15 / 18 / 21 / 24 个小写英文词，单空格或多个空白分开）→ 熵；词数不对、有不认识的词、校验位不对回 BadInput。
pub fn from_words(text: &str) -> Result<Entropy> {
    let mut idx = zeroize::Zeroizing::new([0u16; 24]);
    let mut n = 0usize;
    for w in text.split_ascii_whitespace() {
        let slot = idx.get_mut(n).ok_or(bad_input("mnemonic words"))?;
        *slot = index_of(w.as_bytes()).ok_or(bad_input("mnemonic word"))?;
        n += 1;
    }
    let len = LENS
        .iter()
        .copied()
        .find(|l| l * 8 * 33 / 32 / 11 == n)
        .ok_or(bad_input("mnemonic words"))?;
    let mut bits = zeroize::Zeroizing::new([0u8; 33]);
    for (w, v) in idx.iter().take(n).enumerate() {
        for b in 0..11 {
            let pos = w * 11 + b;
            if (v >> (10 - b)) & 1 == 1
                && let Some(x) = bits.get_mut(pos / 8)
            {
                *x |= 1 << (7 - pos % 8);
            }
        }
    }
    let e = Entropy::from_slice(bits.get(..len).ok_or(internal("entropy"))?)?;
    let cs_bits = len / 4;
    let want = sha256(&[e.expose()]).first().copied().unwrap_or(0) >> (8 - cs_bits);
    let got = bits.get(len).copied().unwrap_or(0) >> (8 - cs_bits);
    if want != got {
        return Err(bad_input("mnemonic checksum"));
    }
    Ok(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(hex_ent: &str) -> String {
        let b = crate::hexs::unhex_bare(hex_ent).unwrap();
        mnemonic(&Entropy::from_slice(&b).unwrap())
            .unwrap()
            .expose()
            .to_owned()
    }

    #[test]
    fn wordlist_same_file() {
        assert!(wordlist_ok());
    }

    /// trezor/python-mnemonic vectors.json 里 16 / 24 / 32 字节的几条（只核助记词，种子另由 derive-1 的 mn24 核）。
    #[test]
    fn trezor_words() {
        let z = |n: usize, last: &str| format!("{}{last}", "abandon ".repeat(n));
        let zz = |n: usize, last: &str| format!("{}{last}", "zoo ".repeat(n));
        let cases = [
            ("00".repeat(16), z(11, "about")),
            ("ff".repeat(16), zz(11, "wrong")),
            ("00".repeat(24), z(17, "agent")),
            ("ff".repeat(24), zz(17, "when")),
            ("00".repeat(32), z(23, "art")),
            ("ff".repeat(32), zz(23, "vote")),
            (
                "7f".repeat(16),
                "legal winner thank year wave sausage worth useful legal winner thank yellow"
                    .to_owned(),
            ),
            (
                "80".repeat(32),
                "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless"
                    .to_owned(),
            ),
        ];
        for (e, m) in cases {
            assert_eq!(words(&e), m, "{e}");
            let back = from_words(&m).unwrap();
            assert_eq!(crate::hexs::hex_bare(back.expose()), e);
        }
    }

    #[test]
    fn lengths_and_rejects() {
        for l in LENS {
            let b: Vec<u8> = (0..l).map(|i| u8::try_from(i * 7 % 256).unwrap()).collect();
            let e = Entropy::from_slice(&b).unwrap();
            let m = mnemonic(&e).unwrap();
            assert_eq!(m.expose().split(' ').count(), e.word_count());
            assert_eq!(from_words(m.expose()).unwrap().expose(), b.as_slice());
        }
        for l in [0, 15, 17, 33] {
            assert!(Entropy::from_slice(&vec![0u8; l]).is_err());
        }
        assert!(from_words(&"abandon ".repeat(12)).is_err()); // 校验位不对
        assert!(from_words(&"abandon ".repeat(13)).is_err()); // 词数不对
        assert!(from_words("abandon abandon notaword").is_err());
    }
}

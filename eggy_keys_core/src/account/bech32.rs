//! EGGY 链的 `eggy1…` 写法（《首发钱包》2.6 十四 ①、设计文档 4.1、《衔接方案》3.1；链代码 `config/bech32.go`）：
//! 同一个 20 字节账户按 **BIP-173 bech32**（不是 BIP-350 bech32m，常数是 1）编码，hrp 固定 `eggy`。
//! - 写：20 字节 → 8 位转 5 位（末尾补 0）→ 32 个数据字符 + 6 个校验字符，一律小写，总长 43；
//! - 读：只收 hrp `eggy`、总长 43、全小写或全大写（BIP-173：大小写混写必须拒）、字符在字母表里、校验码对、5 位转回 8 位时
//!   补的那几位是 0（不然同一个地址有两种写法）。别的一律 BadInput。
//!
//! 原生画的 EGGY 卡、EGGY 收款页、切地址列表都从这里算（Dart 不转）；资料页那一处准用 Dart `chain_address.dart` 的
//! `hexToEggy`（48fef44），两边由 `keys/derive-2` 的 eggy1 那一列对上。
//!
//! clid（12-05 抗量子 A 档，格式包第一部分 1.8）：eggy1 只当显示格式，= 账户编号（32 字节）前 20 字节的 bech32，**不再从 0x 现算**。
//! [encode] / [decode] 照留（真 eggy1 还要用）；[of_hex]（从 0x 算）收成 crate 内部，只为冻结字节留着，见它的文档。

use crate::error::{Result, bad_input};

/// 前缀。
pub const HRP: &str = "eggy";
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GEN: [u32; 5] = [
    0x3b6a_57b2,
    0x2650_8e6d,
    0x1ea1_19fa,
    0x3d42_33dd,
    0x2a14_62b3,
];
/// `eggy` + `1` + 32 + 6。
const LEN: usize = 43;

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand() -> impl Iterator<Item = u8> {
    HRP.bytes()
        .map(|c| c >> 5)
        .chain(core::iter::once(0))
        .chain(HRP.bytes().map(|c| c & 31))
}

/// 20 字节 → 32 个 5 位数。
fn to_words(raw: &[u8; 20]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let (mut acc, mut bits, mut n) = (0u32, 0u32, 0usize);
    for b in raw {
        acc = (acc << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            if let Some(o) = out.get_mut(n) {
                *o = u8::try_from((acc >> bits) & 31).unwrap_or(0);
            }
            n += 1;
        }
    }
    // 160 位正好 32 组，没有补位。
    out
}

/// 20 字节 → `eggy1…`（小写）。
#[must_use]
pub fn encode(raw: &[u8; 20]) -> String {
    let words = to_words(raw);
    let m = polymod(hrp_expand().chain(words.iter().copied()).chain([0u8; 6])) ^ 1;
    let mut s = String::with_capacity(LEN);
    s.push_str(HRP);
    s.push('1');
    let check = (0..6u32).map(|i| u8::try_from((m >> (5 * (5 - i))) & 31).unwrap_or(0));
    for w in words.iter().copied().chain(check) {
        s.push(char::from(*CHARSET.get(usize::from(w)).unwrap_or(&b'q')));
    }
    s
}

/// `0x…`（大小写都收）→ `eggy1…`。
///
/// **历史**（clid）：只为冻结的 `keys/derive-2` 那一列、`book-*` / addr0 视图输出的字节留着（生成器 `vecgen_dline_keys`、
/// `vecgen_addr0` 和 [crate::wallet::addrs] 的视图那两处）；运行时新代码不许用（rules-pq 第 6 条：不再从 0x 现算 eggy1）。
/// cl-acct 出 derive-3 和 addr / book 新向量时连同这一列撤掉。
pub(crate) fn of_hex(addr: &str) -> Result<String> {
    Ok(encode(&super::address::parse_any(addr)?))
}

/// `eggy1…` → 20 字节。
pub fn decode(s: &str) -> Result<[u8; 20]> {
    if s.len() != LEN || !s.is_ascii() {
        return Err(bad_input("eggy1 length"));
    }
    let lower = s.bytes().any(|c| c.is_ascii_lowercase());
    let upper = s.bytes().any(|c| c.is_ascii_uppercase());
    if lower && upper {
        return Err(bad_input("eggy1 mixed case"));
    }
    let t = s.to_ascii_lowercase();
    let data = t
        .strip_prefix(HRP)
        .and_then(|r| r.strip_prefix('1'))
        .ok_or(bad_input("eggy1 hrp"))?;
    let mut words = [0u8; 38];
    for (w, c) in words.iter_mut().zip(data.bytes()) {
        let p = CHARSET
            .iter()
            .position(|x| *x == c)
            .ok_or(bad_input("eggy1 char"))?;
        *w = u8::try_from(p).map_err(|_| bad_input("eggy1 char"))?;
    }
    if polymod(hrp_expand().chain(words.iter().copied())) != 1 {
        return Err(bad_input("eggy1 checksum"));
    }
    let mut raw = [0u8; 20];
    let (mut acc, mut bits, mut n) = (0u32, 0u32, 0usize);
    for w in words.get(..32).unwrap_or_default() {
        acc = ((acc << 5) | u32::from(*w)) & 0xfff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            let o = raw.get_mut(n).ok_or(bad_input("eggy1 size"))?;
            *o = u8::try_from((acc >> bits) & 0xff).unwrap_or(0);
            n += 1;
        }
    }
    if n != 20 || bits != 0 {
        return Err(bad_input("eggy1 padding"));
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::address;

    const DEAD: &str = "0x000000000000000000000000000000000000dEaD";
    const DEAD_EGGY: &str = "eggy1qqqqqqqqqqqqqqqqqqqqqqqqqqqqph4dmn6l96";

    /// 公链设计文档 4.1 节黑洞地址的两种写法（预览 chains_preview_addrs.mjs 也拿它自检）。
    #[test]
    fn black_hole() {
        assert_eq!(of_hex(DEAD).unwrap(), DEAD_EGGY);
        assert_eq!(
            decode(DEAD_EGGY).unwrap(),
            address::parse_any(DEAD).unwrap()
        );
        // 全大写照 BIP-173 也收。
        assert_eq!(
            decode(&DEAD_EGGY.to_ascii_uppercase()).unwrap(),
            address::parse_any(DEAD).unwrap()
        );
    }

    /// abandon×11 about 的 EVM 第 0 个（预览第五版那一列，dline_derive_check.mjs 另算）。
    #[test]
    fn known_account() {
        assert_eq!(
            of_hex("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap(),
            "eggy1npvwllfr9dqr8erajqqr6s0vxnk2ak558ymk6d"
        );
    }

    #[test]
    fn round_trip() {
        let mut g = crate::rng::hooks::Det::new([0xb3; 32]);
        for _ in 0..500 {
            let mut raw = [0u8; 20];
            g.fill(&mut raw);
            let s = encode(&raw);
            assert_eq!(s.len(), 43);
            assert_eq!(decode(&s).unwrap(), raw);
        }
    }

    #[test]
    fn rejects() {
        // 改一个字符：校验码对不上。
        for i in 5..DEAD_EGGY.len() {
            let mut b = DEAD_EGGY.as_bytes().to_vec();
            b[i] = if b[i] == b'q' { b'p' } else { b'q' };
            assert!(
                decode(core::str::from_utf8(&b).unwrap()).is_err(),
                "改第 {i} 位"
            );
        }
        // 大小写混写。
        let mut mixed = DEAD_EGGY.to_owned();
        mixed.replace_range(0..1, "E");
        assert!(decode(&mixed).is_err());
        // hrp 不对：同样数据换成 cosmos / eggx（校验码也跟着 hrp，照样拒）。
        assert!(decode("cosmo1qqqqqqqqqqqqqqqqqqqqqqqqqqqqph4dmn6l96").is_err());
        assert!(decode("eggx1qqqqqqqqqqqqqqqqqqqqqqqqqqqqph4dmn6l96").is_err());
        // 长度不对、字母表外的字符（b i o 1）、没有分隔符。
        assert!(decode("eggy1qqqqqqqqqqqqqqqqqqqqqqqqqqqqph4dmn6l9").is_err());
        assert!(decode("eggy1qqqqqqqqqqqqqqqqqqqqqqqqqqqqph4dmn6l966").is_err());
        assert!(decode("eggy1bqqqqqqqqqqqqqqqqqqqqqqqqqqqph4dmn6l96").is_err());
        assert!(decode("eggyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqph4dmn6l96").is_err());
        assert!(decode("").is_err());
        // bech32m（常数 0x2bc830a3）算出来的同一份数据不收。
        let words = to_words(&address::parse_any(DEAD).unwrap());
        let m = polymod(hrp_expand().chain(words.iter().copied()).chain([0u8; 6])) ^ 0x2bc8_30a3;
        let mut s = String::from("eggy1");
        for w in words
            .iter()
            .copied()
            .chain((0..6u32).map(|i| ((m >> (5 * (5 - i))) & 31) as u8))
        {
            s.push(CHARSET[usize::from(w)] as char);
        }
        assert!(decode(&s).is_err());
        assert!(of_hex("0x1234").is_err());
    }
}

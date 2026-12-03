//! Base58（Bitcoin 字母表 `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`，没有校验码）：Solana 的地址（32 字节公钥）
//! 和 Phantom 写法的密钥对（64 字节 = 种子 ‖ 公钥，导出那一块用）。
//! - 前导 0x00 每个写一个 `1`，反过来每个前导 `1` 解成一个 0x00（Bitcoin 的规矩）；
//! - 不在字母表里的字符（`0 O I l`、空白、`+` 之类）一律拒；空串拒；
//! - 解出来的长度由调用方定：[address32] 只收 32 字节、[keypair64] 只收 64 字节，差一个字节都拒（不截、不补）；
//! - 输入有上限（[MAX_CHARS] 个字符、[MAX_BYTES] 个字节），大数是 O(n²) 的逐位换算，不让长串拖慢主线程。
//!
//! 中间的缓冲都在 Zeroizing 里（密钥对是秘密）；[encode_secret] 把结果直接写进 [SecretString]。

use zeroize::Zeroizing;

use crate::error::{Result, bad_input};
use crate::secret::{Secret64, SecretString};

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/// 解码时最多收多少字符（64 字节最多 88 个字符，留够余量）。
pub const MAX_CHARS: usize = 128;
/// 编码时最多收多少字节。
pub const MAX_BYTES: usize = 96;

fn digit(c: u8) -> Option<u8> {
    ALPHABET
        .iter()
        .position(|a| *a == c)
        .and_then(|p| u8::try_from(p).ok())
}

/// 字节 → base58 的「数字」（每个 0..58），前导 1 也在里面。
fn digits(b: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if b.len() > MAX_BYTES {
        return Err(bad_input("b58 too long"));
    }
    let zeros = b.iter().take_while(|x| **x == 0).count();
    // log(256) / log(58) ≈ 1.3658：容量事先留够，不扩容。
    let cap = b.len() * 138 / 100 + 1;
    let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(cap + zeros));
    let mut num: Zeroizing<Vec<u8>> = Zeroizing::new(vec![0u8; cap]);
    let mut len = 0usize;
    for byte in b.iter().skip(zeros) {
        let mut carry = u32::from(*byte);
        let mut j = 0usize;
        for d in num.iter_mut().rev() {
            if carry == 0 && j >= len {
                break;
            }
            carry += 256 * u32::from(*d);
            *d = u8::try_from(carry % 58).unwrap_or(0);
            carry /= 58;
            j += 1;
        }
        len = j;
    }
    out.resize(zeros, 0);
    let start = cap - len;
    out.extend_from_slice(num.get(start..).unwrap_or_default());
    Ok(out)
}

/// 编码（地址这种公开的东西）。
pub fn encode(b: &[u8]) -> String {
    digits(b).map_or_else(
        |_| String::new(),
        |d| {
            d.iter()
                .map(|x| char::from(*ALPHABET.get(usize::from(*x)).unwrap_or(&b'1')))
                .collect()
        },
    )
}

/// 编码秘密（Phantom 写法的密钥对）：直接写进 [SecretString]。
pub fn encode_secret(b: &[u8]) -> Result<SecretString> {
    let d = digits(b)?;
    let mut s = SecretString::with_capacity(d.len());
    for x in d.iter() {
        s.push(char::from(*ALPHABET.get(usize::from(*x)).unwrap_or(&b'1')))?;
    }
    Ok(s)
}

/// 解码成 `N` 字节（多了少了都拒）。
fn decode_n<const N: usize>(s: &str) -> Result<Zeroizing<[u8; N]>> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > MAX_CHARS {
        return Err(bad_input("b58 length"));
    }
    let ones = b.iter().take_while(|c| **c == b'1').count();
    if ones > N {
        return Err(bad_input("b58 size"));
    }
    // 大端累加进 N 字节，溢出就是太长。
    let mut acc = Zeroizing::new([0u8; N]);
    for c in b.iter().skip(ones) {
        let mut carry = u32::from(digit(*c).ok_or(bad_input("b58 char"))?);
        for x in acc.iter_mut().rev() {
            carry += 58 * u32::from(*x);
            *x = u8::try_from(carry & 0xff).unwrap_or(0);
            carry >>= 8;
        }
        if carry != 0 {
            return Err(bad_input("b58 size"));
        }
    }
    // 前导 0x00 的个数必须正好是前导 `1` 的个数：数值部分不许带出更多的 0（否则同一串字节有两种写法，长度也就不是 N）。
    let lead = acc.iter().take_while(|x| **x == 0).count();
    if lead != ones && !(lead == N && ones == N) {
        return Err(bad_input("b58 size"));
    }
    Ok(acc)
}

/// Solana 地址（32 字节公钥）。
pub fn address32(s: &str) -> Result<[u8; 32]> {
    Ok(*decode_n::<32>(s)?)
}

/// Phantom 写法的密钥对（64 字节，秘密）。
pub fn keypair64(s: &str) -> Result<Secret64> {
    Secret64::from_slice(decode_n::<64>(s)?.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hexs::unhex_bare;

    /// 公开的例子：Bitcoin 的 base58 单测（bitcoin/src/test/data/base58_encode_decode.json 里的几条）和 Solana 的系统程序地址。
    #[test]
    fn known() {
        for (hex, s) in [
            ("", ""),
            ("61", "2g"),
            ("626262", "a3gV"),
            ("636363", "aPEr"),
            (
                "73696d706c792061206c6f6e6720737472696e67",
                "2cFupjhnEsSn59qHXstmK2ffpLv2",
            ),
            (
                "00eb15231dfceb60925886b67d065299925915aeb172c06647",
                "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L",
            ),
            ("516b6fcd0f", "ABnLTmg"),
            ("572e4794", "3EFU7m"),
            ("00000000000000000000", "1111111111"),
        ] {
            assert_eq!(encode(&unhex_bare(hex).unwrap()), s, "{hex}");
        }
        assert_eq!(encode(&[0u8; 32]), "11111111111111111111111111111111");
        assert_eq!(
            address32("11111111111111111111111111111111").unwrap(),
            [0u8; 32]
        );
        // Token-2022 程序地址解出来正好 32 字节、再编回去一样。
        let t22 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
        assert_eq!(encode(&address32(t22).unwrap()), t22);
    }

    #[test]
    fn round_trip() {
        let mut g = crate::rng::hooks::Det::new([0x58; 32]);
        for n in 0..300usize {
            let mut b = [0u8; 32];
            g.fill(&mut b);
            // 前几个字节有时清零，核前导 1。
            for x in b.iter_mut().take(n % 5) {
                *x = 0;
            }
            let s = encode(&b);
            assert_eq!(address32(&s).unwrap(), b, "{s}");
            let mut k = [0u8; 64];
            g.fill(&mut k);
            let ks = encode_secret(&k).unwrap();
            assert_eq!(ks.expose(), encode(&k));
            assert_eq!(keypair64(ks.expose()).unwrap().expose(), &k);
        }
    }

    #[test]
    fn rejects() {
        let good = encode(&[7u8; 32]);
        for bad in ["", "0", "O", "I", "l", " 1", "+", "é"] {
            assert!(address32(&format!("{good}{bad}")).is_err() || bad.is_empty());
        }
        for bad in ["", "0OIl", "abc d", "abc\n"] {
            assert!(address32(bad).is_err(), "{bad:?}");
        }
        // 长度不对：31、33 字节，64 字节当地址，32 字节当密钥对。
        assert!(address32(&encode(&[9u8; 31])).is_err());
        assert!(address32(&encode(&[9u8; 33])).is_err());
        assert!(address32(&encode(&[9u8; 64])).is_err());
        assert!(keypair64(&encode(&[9u8; 32])).is_err());
        // 多一个前导 1（= 多一个 0x00）也是长度不对。
        assert!(address32(&format!("1{good}")).is_err());
        // 31 字节加一个前导 0x00 凑成 32：写法里正好一个 1，收。
        let mut b = [5u8; 32];
        b[0] = 0;
        assert_eq!(address32(&encode(&b)).unwrap(), b);
        assert!(address32(&"z".repeat(MAX_CHARS + 1)).is_err());
        assert!(digits(&[1u8; MAX_BYTES + 1]).is_err());
    }
}

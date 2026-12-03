//! 以太坊地址：Keccak-256(公钥 x ‖ y) 的后 20 字节，EIP-55 大小写校验写法。

use subtle::ConstantTimeEq;

use crate::error::{Result, bad_input};
use crate::hash::keccak256;
use crate::hexs::{hex_bare, unhex_bare};
use crate::secret::Secret32;

use super::secp;

/// 未压缩公钥（65 字节，04 开头）→ 20 字节地址。
pub fn raw_of_pub(pubkey: &[u8; 65]) -> [u8; 20] {
    let h = keccak256(&[pubkey.get(1..).unwrap_or_default()]);
    let mut a = [0u8; 20];
    a.copy_from_slice(h.get(12..).unwrap_or(&[0u8; 20]));
    a
}

/// EIP-55。
#[must_use]
pub fn checksum(raw: &[u8; 20]) -> String {
    let lower = hex_bare(raw);
    let h = keccak256(&[lower.as_bytes()]);
    let mut s = String::with_capacity(42);
    s.push_str("0x");
    for (i, c) in lower.chars().enumerate() {
        let nib = h
            .get(i / 2)
            .map_or(0, |b| if i % 2 == 0 { b >> 4 } else { b & 0xf });
        if c.is_ascii_alphabetic() && nib >= 8 {
            s.push(c.to_ascii_uppercase());
        } else {
            s.push(c);
        }
    }
    s
}

pub fn of_pub(pubkey: &[u8; 65]) -> String {
    checksum(&raw_of_pub(pubkey))
}

pub fn of_secret(key: &Secret32) -> Result<String> {
    Ok(of_pub(&secp::public_key(key)?))
}

/// 地址字符串 → 20 字节（大小写都收，不核校验和）。
pub fn parse_any(s: &str) -> Result<[u8; 20]> {
    let t = s.strip_prefix("0x").ok_or(bad_input("address prefix"))?;
    unhex_bare(t)?
        .try_into()
        .map_err(|_| bad_input("address length"))
}

/// 必须是 EIP-55 写法（Dart `isCanonical`）。
pub fn parse_checksummed(s: &str) -> Result<[u8; 20]> {
    let raw = parse_any(s)?;
    if checksum(&raw) != s {
        return Err(bad_input("address checksum"));
    }
    Ok(raw)
}

/// 地址比较（常数时间，不分大小写）。
#[must_use]
pub fn same(a: &str, b: &str) -> bool {
    match (parse_any(a), parse_any(b)) {
        (Ok(x), Ok(y)) => bool::from(x.ct_eq(&y)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eip55_examples() {
        // EIP-55 规范里的例子。
        for s in [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ] {
            assert_eq!(parse_checksummed(s).map(|r| checksum(&r)).unwrap(), s);
            assert!(parse_checksummed(&s.to_lowercase()).is_err());
        }
        let k = Secret32::from_slice(&{
            let mut a = [0u8; 32];
            a[31] = 1;
            a
        })
        .unwrap();
        assert_eq!(
            of_secret(&k).unwrap(),
            "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
        );
        assert!(same(
            "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",
            "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
        ));
    }
}

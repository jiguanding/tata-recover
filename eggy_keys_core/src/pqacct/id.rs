//! 类型名、keyId、账户编号、EGGY 链地址（公链格式包第一部分 v4 1.7、1.8、1.9）。
//! - keyId(keyType, 公钥值) = SHA-256( SHA-256(类型名) ‖ 公钥值 )，类型名是 EGGY 规范常量（ASCII、不带开头的「/」），不从 proto 注册表取；
//! - 账户编号 = keyId(0x0101, 第 0 代 ML-DSA-65 公钥 1,952 ‖ Ed25519 公钥 32)，永远 32 字节，写成 `0x` + 64 位小写；
//! - EGGY 链地址 = 账户编号前 20 字节的 bech32（BIP-173，常数 1，不是 bech32m），HRP `eggy`，43 个字符，只收小写。
//!
//! 这里绝不从 EVM 0x 地址现算 eggy1（第一部分 1.8「一律撤掉」、过渡期规矩第 6 条）：[eggy_address] 只收 32 字节账户编号。

use crate::account::bech32;
use crate::error::{Result, bad_input};
use crate::hash::sha256;
use crate::hexs::hex0x;

/// keyType 0x0101（ML-DSA-65 + Ed25519）的类型名，36 字节。
pub const TYPE_NAME_0101: &str = "eggy.crypto.mldsa65ed25519.v1.PubKey";
/// SHA-256(TYPE_NAME_0101)（第一部分 1.7 表的参考值；单测重算核）。
pub const TYPE_NAME_0101_SHA256: [u8; 32] = [
    0xfc, 0x96, 0x56, 0x2f, 0x27, 0x25, 0xaf, 0x9a, 0x27, 0x2f, 0x1f, 0x4c, 0xf9, 0x5e, 0x65, 0x43,
    0x4e, 0xd2, 0x0c, 0xad, 0x5f, 0xa5, 0x19, 0x4f, 0x4d, 0xdd, 0x71, 0x0a, 0x0e, 0x23, 0xd0, 0x05,
];
/// 组合公钥 0x0101 的长度：ML-DSA-65 1,952 ‖ Ed25519 32。
pub const PUB_LEN_0101: usize = 1984;
/// 账户编号长度。
pub const ACCOUNT_LEN: usize = 32;

/// 第一部分 1.7 表：keyType → 类型名（只为算 keyId；keyType 和类型名一一对应、永不复用）。
pub const TYPE_NAMES: [(u16, &str); 10] = [
    (0x0001, "eggy.crypto.secp256k1.v1.PubKey"),
    (0x0002, "eggy.crypto.p256.v1.PubKey"),
    (0x0003, "eggy.crypto.ed25519.v1.PubKey"),
    (0x0011, "eggy.crypto.mldsa65.v1.PubKey"),
    (0x0012, "eggy.crypto.mldsa87.v1.PubKey"),
    (0x0101, TYPE_NAME_0101),
    (0x0102, "eggy.crypto.mldsa65p256.v1.PubKey"),
    (0x0103, "eggy.crypto.mldsa65secp256k1.v1.PubKey"),
    (
        0x0104,
        "eggy.crypto.mldsa87slhdsasha2192ssecp256k1.v1.PubKey",
    ),
    (0x0105, "eggy.crypto.mldsa87slhdsasha2192s.v1.PubKey"),
];

/// keyType → 类型名；表外回 BadInput（stage `unknown-type`）。
pub fn type_name(key_type: u16) -> Result<&'static str> {
    TYPE_NAMES
        .iter()
        .find(|(k, _)| *k == key_type)
        .map(|(_, n)| *n)
        .ok_or(bad_input("unknown-type"))
}

/// keyId = SHA-256( SHA-256(类型名) ‖ 公钥值 )。
#[must_use]
pub fn key_id(type_name: &str, pub_value: &[u8]) -> [u8; 32] {
    sha256(&[&sha256(&[type_name.as_bytes()]), pub_value])
}

/// 账户编号 = keyId(0x0101, 第 0 代组合公钥 1,984)。长度不对回 BadInput（stage `pub-len`）。
pub fn account_id(pub1984: &[u8]) -> Result<[u8; 32]> {
    if pub1984.len() != PUB_LEN_0101 {
        return Err(bad_input("pub-len"));
    }
    Ok(sha256(&[&TYPE_NAME_0101_SHA256, pub1984]))
}

/// 账户编号的接口写法：`0x` + 64 位小写十六进制（第一部分 1.9）。
#[must_use]
pub fn account_hex(account: &[u8; 32]) -> String {
    hex0x(account)
}

/// 账户编号 → `eggy1…`（前 20 字节，bech32，小写，43 个字符）。
#[must_use]
pub fn eggy_address(account: &[u8; 32]) -> String {
    let mut head = [0u8; 20];
    head.copy_from_slice(account.get(..20).unwrap_or(&[0u8; 20]));
    bech32::encode(&head)
}

/// `eggy1…` → 前 20 字节（变长返回，过渡期规矩第 2 条）。只收小写（含大写字母回 stage `case`：BIP-173 收全大写，本稿不收）；
/// 校验和不对（含 bech32m 写法）回 `bech32-checksum`；HRP、长度、字符不对回 `shape`。
pub fn parse_eggy_address(s: &str) -> Result<Vec<u8>> {
    if s.bytes().any(|c| c.is_ascii_uppercase()) {
        return Err(bad_input("case"));
    }
    match bech32::decode(s) {
        Ok(b) => Ok(b.to_vec()),
        Err(e) if e.reason == "eggy1 checksum" => Err(bad_input("bech32-checksum")),
        Err(_) => Err(bad_input("shape")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hexs::hex_bare;

    /// 第一部分 1.7 表的 10 个类型名哈希、长度。
    #[test]
    fn type_name_hashes() {
        let want = [
            (
                "55923141aeeacd4852d2aa3079010cc29c3a1b03ec983adc1e03a6b2196eb8fd",
                31,
            ),
            (
                "1f45f1eceaa31ab7ad2770f98c8f0b9c8f43a6a84daec30111ab67f865051bad",
                26,
            ),
            (
                "af69f647c4960070057cf1872f0d04fcc88ecd7279c5a4222de9adacb7cfbce6",
                29,
            ),
            (
                "b09a92b0e6b1b830a70622ab66e6d9f522607554633516c3a1cf779e0382530f",
                29,
            ),
            (
                "2a70467e83cde6981efcfde7dc674d956025397dbf516079ceb13332ea6eafe8",
                29,
            ),
            (
                "fc96562f2725af9a272f1f4cf95e65434ed20cad5fa5194f4ddd710a0e23d005",
                36,
            ),
            (
                "bb91abeb95a61ebdca60f2d8d032d98f231695af7ccf1db954ac5e340a4d08ec",
                33,
            ),
            (
                "2b8d74010f4965501dc2d6999c1c8fcee3f5da9eb4c79ba670614ee022271fa3",
                38,
            ),
            (
                "f7f5a5eb20e56b5f4d32ca64120ee35c6264e95f9eeb59d7eb02a4dff07e011c",
                52,
            ),
            (
                "b9e9e15429a7df9e795add323329060ca10a78ca76d354e9cabd48480cee4d23",
                43,
            ),
        ];
        for ((kt, name), (h, n)) in TYPE_NAMES.iter().zip(want) {
            assert_eq!(hex_bare(&sha256(&[name.as_bytes()])), h, "{kt:#06x}");
            assert_eq!(name.len(), n, "{kt:#06x}");
            assert_eq!(type_name(*kt).unwrap(), *name);
        }
        assert_eq!(sha256(&[TYPE_NAME_0101.as_bytes()]), TYPE_NAME_0101_SHA256);
        assert_eq!(type_name(0x0106).unwrap_err().reason, "unknown-type");
        assert_eq!(account_id(&[0u8; 1983]).unwrap_err().reason, "pub-len");
        assert_eq!(
            account_id(&[7u8; 1984]).unwrap(),
            key_id(TYPE_NAME_0101, &[7u8; 1984])
        );
    }
}

//! 种子 → 账户钥匙（《首发钱包》2.1、附 6）：BIP-39 12 个词（16 字节熵，额外密码永远为空）→ PBKDF2-HMAC-SHA512 2048 次 → BIP-32 →
//! `m/44'/60'/0'/0/0`（内部测试 9989 用 `m/44'/1'/0'/0/0`）→ secp256k1 私钥 → 以太坊地址；多地址、Solana 见 [paths]、[slip10]（2.6 一）。
//! 路径不收任意字符串，只收 [KeyEnv]。中间的种子、链码、助记词都在 Zeroizing 里。
pub mod bip32;
pub mod bip39;
pub mod paths;
pub mod slip10;

use crate::account::address;
use crate::error::{Result, bad_input};
use crate::secret::{Secret16, Secret32};

/// 数据环境：正式数据（声明域 9988）用 60，内部测试（9989）用 1。两边永远不混。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyEnv {
    Main,
    Test,
}

const HARD: u32 = 0x8000_0000;

impl KeyEnv {
    /// BIP-32 路径（每一级）。
    #[must_use]
    pub const fn path(self) -> [u32; 5] {
        match self {
            Self::Main => [44 | HARD, 60 | HARD, HARD, 0, 0],
            Self::Test => [44 | HARD, 1 | HARD, HARD, 0, 0],
        }
    }

    /// 写法（备份内容 `keys[].path`）。
    #[must_use]
    pub const fn path_str(self) -> &'static str {
        match self {
            Self::Main => "m/44'/60'/0'/0/0",
            Self::Test => "m/44'/1'/0'/0/0",
        }
    }

    /// 备份文件头里的 `env`。
    #[must_use]
    pub const fn wire(self) -> &'static str {
        match self {
            Self::Main => "main",
            Self::Test => "test",
        }
    }

    /// 从输入解环境；在 C 接口的 [crate::build::scope] 里时还要等于打包时钉死的环境（不等回 Env）。
    pub fn from_wire(s: &str) -> Result<Self> {
        let e = match s {
            "main" => Self::Main,
            "test" => Self::Test,
            _ => return Err(bad_input("env")),
        };
        crate::build::check(e)
    }

    pub fn from_path(s: &str) -> Option<Self> {
        match s {
            "m/44'/60'/0'/0/0" => Some(Self::Main),
            "m/44'/1'/0'/0/0" => Some(Self::Test),
            _ => None,
        }
    }

    /// 声明域 chainId。
    #[must_use]
    pub const fn chain_id(self) -> u64 {
        match self {
            Self::Main => 9988,
            Self::Test => 9989,
        }
    }

    /// 声明域 chainId → 环境（9988 ↔ main、9989 ↔ test）；同样核打包时的环境。
    pub fn from_chain(chain_id: u64) -> Result<Self> {
        let e = match chain_id {
            9988 => Self::Main,
            9989 => Self::Test,
            _ => return Err(bad_input("chainId")),
        };
        crate::build::check(e)
    }
}
/// 熵 → 这个环境的账户私钥（32 字节）。
pub fn account_key(entropy: &Secret16, env: KeyEnv) -> Result<Secret32> {
    let seed = bip39::seed(entropy)?;
    bip32::derive(&seed, &env.path())
}

/// 熵 → 地址（EIP-55）。
pub fn address_of(entropy: &Secret16, env: KeyEnv) -> Result<String> {
    let k = account_key(entropy, env)?;
    address::of_secret(&k)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appendix6_addresses() {
        let zero = Secret16::zero();
        assert_eq!(
            address_of(&zero, KeyEnv::Main).unwrap(),
            "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
        );
        assert_eq!(
            address_of(&zero, KeyEnv::Test).unwrap(),
            "0xb157E208264FF9eDeBbCB1D36E66d156Df8Afa6c"
        );
        let junk = Secret16::from_slice(&[
            0xdf, 0x9b, 0xf3, 0x7e, 0x6f, 0xcd, 0xf9, 0xbf, 0x37, 0xe6, 0xfc, 0xdf, 0x9b, 0xf3,
            0x7e, 0x3c,
        ])
        .unwrap();
        assert_eq!(
            address_of(&junk, KeyEnv::Main).unwrap(),
            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
        );
    }

    #[test]
    fn env_wire() {
        for e in [KeyEnv::Main, KeyEnv::Test] {
            assert_eq!(KeyEnv::from_wire(e.wire()).unwrap(), e);
            assert_eq!(KeyEnv::from_path(e.path_str()), Some(e));
            assert_eq!(KeyEnv::from_chain(e.chain_id()).unwrap(), e);
        }
        assert!(KeyEnv::from_chain(1).is_err());
        assert!(KeyEnv::from_wire("prod").is_err());
    }
}

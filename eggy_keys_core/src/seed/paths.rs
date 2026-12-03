//! 多地址的派生路径（《首发钱包》2.6 一）：同一组 BIP-39 词派生全部地址。
//! - EVM（以太坊、BSC、X Layer、HyperEVM、Robinhood、EGGY 显示）共用 `m/44'/60'/0'/0/i`（MetaMask 的第 i + 1 个账户）；
//! - Solana `m/44'/501'/i'/0'`（SLIP-0010 ed25519、全硬化，和 Phantom 一致）；
//! - 内部测试 9989 照自-19 用币种 1：EVM `m/44'/1'/0'/0/i`、Solana `m/44'/1'/i'/0'`，故意和 MetaMask、Phantom 对不上。
//!
//! 下标只收 0..=[MAX_INDEX]（D 线规划 open-issues 第 10 条：每一族最多 100 个，够用、也给备份和地址簿定了上限）。
//! 路径不收任意字符串：解析只认上面这几种的**规范写法**（十进制不带前导 0、硬化写 `'`），解出来再照写法拼一遍逐字比。
//! `i = 0` 时和 [KeyEnv::path] / [KeyEnv::path_str] 一个字节不差（冻结向量靠它们），单测核。

use super::{HARD, KeyEnv, bip32, bip39};
use crate::account::address;
use crate::error::{Result, bad_input};
use crate::secret::{Secret16, Secret32, Secret64};

/// 每一族最大的下标（含）。
pub const MAX_INDEX: u32 = 99;

fn index_ok(i: u32) -> Result<u32> {
    if i <= MAX_INDEX {
        Ok(i)
    } else {
        Err(bad_input("address index"))
    }
}

/// 规范的十进制（不带前导 0、不带符号），解出来还要 ≤ [MAX_INDEX]。
fn parse_index(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 2 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u32>().ok().filter(|i| *i <= MAX_INDEX)
}

impl KeyEnv {
    const fn coin(self) -> u32 {
        match self {
            Self::Main => 60,
            Self::Test => 1,
        }
    }

    const fn sol_coin(self) -> u32 {
        match self {
            Self::Main => 501,
            Self::Test => 1,
        }
    }

    /// EVM 第 i 个：`m/44'/60'/0'/0/i`（测试 `m/44'/1'/0'/0/i`）。
    pub fn evm_path(self, i: u32) -> Result<[u32; 5]> {
        Ok([44 | HARD, self.coin() | HARD, HARD, 0, index_ok(i)?])
    }

    pub fn evm_path_str(self, i: u32) -> Result<String> {
        Ok(format!("m/44'/{}'/0'/0/{}", self.coin(), index_ok(i)?))
    }

    /// `evm_path_str` 的反过来：是这个环境的 EVM 路径就回下标。
    #[must_use]
    pub fn parse_evm_path(self, s: &str) -> Option<u32> {
        let head = format!("m/44'/{}'/0'/0/", self.coin());
        let i = parse_index(s.strip_prefix(head.as_str())?)?;
        (self.evm_path_str(i).ok()? == s).then_some(i)
    }

    /// Solana 第 i 个：`m/44'/501'/i'/0'`（测试 `m/44'/1'/i'/0'`），每一段都硬化。
    pub fn sol_path(self, i: u32) -> Result<[u32; 4]> {
        Ok([44 | HARD, self.sol_coin() | HARD, index_ok(i)? | HARD, HARD])
    }

    pub fn sol_path_str(self, i: u32) -> Result<String> {
        Ok(format!("m/44'/{}'/{}'/0'", self.sol_coin(), index_ok(i)?))
    }

    #[must_use]
    pub fn parse_sol_path(self, s: &str) -> Option<u32> {
        let head = format!("m/44'/{}'/", self.sol_coin());
        let rest = s.strip_prefix(head.as_str())?.strip_suffix("'/0'")?;
        let i = parse_index(rest)?;
        (self.sol_path_str(i).ok()? == s).then_some(i)
    }
}

/// 熵 → EVM 第 i 个私钥。
pub fn evm_key(entropy: &Secret16, env: KeyEnv, i: u32) -> Result<Secret32> {
    evm_key_from_seed(&bip39::seed(entropy)?, env, i)
}

/// BIP-39 种子 → EVM 第 i 个私钥（一次读好多个下标时先算一次种子：PBKDF2 2048 次只跑一遍）。
pub(crate) fn evm_key_from_seed(seed: &Secret64, env: KeyEnv, i: u32) -> Result<Secret32> {
    bip32::derive(seed, &env.evm_path(i)?)
}

/// 熵 → EVM 第 i 个地址（EIP-55）。
pub fn evm_address(entropy: &Secret16, env: KeyEnv, i: u32) -> Result<String> {
    address::of_secret(&evm_key(entropy, env, i)?)
}

pub(crate) fn evm_address_from_seed(seed: &Secret64, env: KeyEnv, i: u32) -> Result<String> {
    address::of_secret(&evm_key_from_seed(seed, env, i)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_zero_is_the_old_path() {
        for e in [KeyEnv::Main, KeyEnv::Test] {
            assert_eq!(e.evm_path(0).unwrap(), e.path());
            assert_eq!(e.evm_path_str(0).unwrap(), e.path_str());
            assert_eq!(e.parse_evm_path(e.path_str()), Some(0));
            let z = Secret16::zero();
            assert_eq!(
                evm_address(&z, e, 0).unwrap(),
                super::super::address_of(&z, e).unwrap()
            );
        }
    }

    #[test]
    fn path_strings() {
        assert_eq!(KeyEnv::Main.evm_path_str(7).unwrap(), "m/44'/60'/0'/0/7");
        assert_eq!(KeyEnv::Test.evm_path_str(99).unwrap(), "m/44'/1'/0'/0/99");
        assert_eq!(KeyEnv::Main.sol_path_str(0).unwrap(), "m/44'/501'/0'/0'");
        assert_eq!(KeyEnv::Test.sol_path_str(12).unwrap(), "m/44'/1'/12'/0'");
        assert_eq!(
            KeyEnv::Main.sol_path(1).unwrap(),
            [44 | HARD, 501 | HARD, 1 | HARD, HARD]
        );
        assert!(KeyEnv::Main.evm_path(100).is_err());
        assert!(KeyEnv::Main.sol_path_str(100).is_err());
        for i in 0..=MAX_INDEX {
            for e in [KeyEnv::Main, KeyEnv::Test] {
                assert_eq!(e.parse_evm_path(&e.evm_path_str(i).unwrap()), Some(i));
                assert_eq!(e.parse_sol_path(&e.sol_path_str(i).unwrap()), Some(i));
            }
        }
    }

    /// 只认规范写法：别的环境、别的币种、前导 0、超范围、没硬化、多一段、大写 H 一律不认。
    #[test]
    fn parse_rejects() {
        let m = KeyEnv::Main;
        for s in [
            "m/44'/1'/0'/0/0",
            "m/44'/60'/0'/0/01",
            "m/44'/60'/0'/0/100",
            "m/44'/60'/0'/0/-1",
            "m/44'/60'/0'/0/+1",
            "m/44'/60'/1'/0/0",
            "m/44'/60'/0'/1/0",
            "m/44'/60'/0'/0/0'",
            "m/44'/60'/0'/0/0/0",
            "m/44h/60'/0'/0/0",
            "m/44'/60'/0'/0/",
            " m/44'/60'/0'/0/0",
        ] {
            assert_eq!(m.parse_evm_path(s), None, "{s}");
        }
        for s in [
            "m/44'/1'/0'/0'",
            "m/44'/501'/0'/0",
            "m/44'/501'/0/0'",
            "m/44'/501'/00'/0'",
            "m/44'/501'/100'/0'",
            "m/44'/501'/0'/0'/0'",
            "m/44'/501'/0'",
            "m/44'/60'/0'/0/0",
        ] {
            assert_eq!(m.parse_sol_path(s), None, "{s}");
        }
        assert_eq!(KeyEnv::Test.parse_sol_path("m/44'/501'/0'/0'"), None);
        assert_eq!(KeyEnv::Test.parse_evm_path("m/44'/60'/0'/0/3"), None);
    }

    /// abandon×11 about（BIP-39 公开测试词）的 EVM 第 0、1 个：MetaMask / ethers 的头两个账户（frontend/tool/dline_derive_check.mjs 独立算）。
    #[test]
    fn abandon_about_first_two() {
        let e = Secret16::zero();
        assert_eq!(
            evm_address(&e, KeyEnv::Main, 1).unwrap(),
            "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0"
        );
    }
}

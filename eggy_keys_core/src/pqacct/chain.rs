//! 推导用的链（info 里的 chainId）。从 pqacct/mod.rs 挪出来（clacct2 块 2：开源恢复工具的公开子集要挂它，pqacct/mod.rs 不进公开仓库）。

use crate::error::{Result, bad_input};
use crate::seed::KeyEnv;

use super::pq_info;

/// 推导用的链（info 里的 chainId）。和 [KeyEnv] 一一对应：主网 9988 ↔ main，测试网 9989 ↔ test。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Chain {
    Main,
    Test,
}

impl Chain {
    /// info 里的 chainId（uint32 大端写进去）。
    #[must_use]
    pub const fn id(self) -> u32 {
        match self {
            Self::Main => pq_info::CHAIN_MAIN,
            Self::Test => pq_info::CHAIN_TEST,
        }
    }

    /// 9988 / 9989 以外回 BadInput（stage `chain-id`）。
    pub fn from_id(id: u32) -> Result<Self> {
        match id {
            pq_info::CHAIN_MAIN => Ok(Self::Main),
            pq_info::CHAIN_TEST => Ok(Self::Test),
            _ => Err(bad_input("chain-id")),
        }
    }

    #[must_use]
    pub const fn from_key_env(e: KeyEnv) -> Self {
        match e {
            KeyEnv::Main => Self::Main,
            KeyEnv::Test => Self::Test,
        }
    }

    #[must_use]
    pub const fn key_env(self) -> KeyEnv {
        match self {
            Self::Main => KeyEnv::Main,
            Self::Test => KeyEnv::Test,
        }
    }
}

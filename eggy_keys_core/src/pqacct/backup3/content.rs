//! 备份内容 v3（公链格式包第二部分 v3.1 1.5、1.6；`rcLock` / `rcSign` 照第三部分 v2.1 4.5）：顶层正好 11 个键
//! （v、account、secret、keys、chainsOn、rcLock、rcSign、exports、origin、gen、createdAt；`gen` 在 test 可以没有）。
//! 读在 [super::content_parse]，`keys` 的逐条核对在 [super::content_keys]；这里是类型、写（JCS，写的一头排序）、种子。
//!
//! - `account` 代替 v2 的 `address`：这份种子在本环境 chainId 下 index 0、gen 0 的账户编号（32 字节）；
//! - `secret`：bip39（熵 16–32 字节，种子现算 PBKDF2）或 secp256k1（导入的私钥 + 导入那一刻 getrandom 的 64 字节 `pqSeed`；
//!   EGGY 账户钥匙一律从 `pqSeed` 推，绝不从私钥推）；ML-DSA、Ed25519、后备秘密 r、fbCommit 都不存。
//! - 写在 [super::content_write]（写的一头 `keys` 排序）。

use serde_json::{Map, Value};

use crate::backup::locks;
use crate::error::Result;
use crate::secret::{Secret32, Secret64, SecretBytes};
use crate::seed::KeyEnv;

use super::super::Chain;
use super::ctx;
use super::entropy::{self, Entropy};
use super::header::HeaderV3;

/// 内容 `v`。
pub const V: &str = "3";
/// `rcSign.t` 现在唯一认的值（恢复码签名钥匙 0x0101）。
pub const RC_SIGN_T: u16 = 0x0101;

/// `secret`。
pub enum SecretV3 {
    Bip39(Entropy),
    Secp { key: Secret32, pq_seed: Secret64 },
}

/// `keys` 里的一条（三种形状）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyV3 {
    /// EGGY 账户：account 永远按第 0 代算；key_gen 是现在的代数；keyType 只有 0x0101（读的时候别的丢掉）。
    Eggy {
        account: [u8; 32],
        index: u32,
        key_gen: u16,
    },
    /// EVM：index None = 只导私钥用户的 `imported` 那一条。
    Evm {
        index: Option<u32>,
        address: String,
    },
    Sol {
        index: u32,
        address: String,
    },
}

/// 内容 `rcLock`（X-Wing 公钥 1,216；hpke 是 `<kem>-<kdf>-<aead>` 十进制，值对不对在 LK-2 判）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RcLockC {
    pub hpke: String,
    pub pub_key: Vec<u8>,
}

/// 内容 `rcSign`（组合公钥 1,984；t 的值对不对在 LK-2 判）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RcSignC {
    pub t: u16,
    pub pub_key: Vec<u8>,
}

/// `exports` 的一条。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportV3 {
    Mnemonic {
        at: u64,
    },
    PqSeed {
        at: u64,
    },
    Privkey {
        at: u64,
        path: String,
        address: String,
    },
}

/// `origin`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Generated,
    ImportedMnemonic,
    ImportedKey,
}

impl Origin {
    #[must_use]
    pub const fn wire(self) -> &'static str {
        match self {
            Self::Generated => "generated",
            Self::ImportedMnemonic => "imported-mnemonic",
            Self::ImportedKey => "imported-key",
        }
    }
}

/// 读的时候丢掉了几条 `keys`、为什么（只告警，整份照读）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadWarn {
    pub keys_dropped: u32,
    pub drop_reasons: Vec<&'static str>,
}

/// 内容 v3。
pub struct ContentV3 {
    pub env: KeyEnv,
    pub account: [u8; 32],
    pub secret: SecretV3,
    pub keys: Vec<KeyV3>,
    /// `chainsOn` 原样（照 v2 的规矩由调用方管；这里只核是对象、写回去）。
    pub chains_on: Map<String, Value>,
    pub rc_lock: Option<RcLockC>,
    pub rc_sign: Option<RcSignC>,
    pub exports: Vec<ExportV3>,
    pub origin: Origin,
    pub gen_mark: Option<String>,
    pub created_at: u64,
}

impl ContentV3 {
    #[must_use]
    pub const fn chain(&self) -> Chain {
        Chain::from_key_env(self.env)
    }

    /// 推账户钥匙用的 64 字节种子：bip39 现算 PBKDF2；secp256k1 用 `pqSeed`。
    pub fn seed(&self) -> Result<Secret64> {
        match &self.secret {
            SecretV3::Bip39(e) => entropy::seed(e),
            SecretV3::Secp { pq_seed, .. } => Secret64::from_slice(pq_seed.expose()),
        }
    }
}

/// 开 payload：AES-256-GCM(DK, nonce, ·, aad = ctxPl)；对不上回 Locked（stage `tag`）。
pub fn open_payload(h: &HeaderV3, dk: &Secret32) -> Result<SecretBytes> {
    let aad = ctx::ctx_pl(h)?;
    locks::open_bytes(dk, &h.payload.0, &h.payload.1, &aad).map_err(|_| crate::error::locked("tag"))
}

/// 封 payload（新随机 nonce 由调用方给）。
pub fn seal_payload(
    h: &HeaderV3,
    dk: &Secret32,
    nonce: &[u8; 12],
    pt: &SecretBytes,
) -> Result<Vec<u8>> {
    locks::seal_bytes(dk, nonce, pt, &ctx::ctx_pl(h)?)
}

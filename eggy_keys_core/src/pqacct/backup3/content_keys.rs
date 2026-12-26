//! 内容 v3 的 `keys`（公链格式包第二部分 v3.1 1.5「keys 条目」「keys[0]」「EGGY / EVM / Solana 条目」、1.7 读第 3、6 步）：
//!
//! - 按键集合分三种形状：EGGY `{account, index, keyGen, keyType}`；EVM / Solana `{address, curve, path}`；
//! - `keys[0]` 出错整份拒：EGGY 形状但写法错 → `shape`；别的键集合 → `shape`；写法对但不是 EGGY index 0 / keyGen 0 / 0x0101
//!   （含 EVM 条目排第 0 个）或 `account` ≠ 顶层 → `keys0`；
//! - `keys[1..]` 坏的丢掉一条、计数、记原因（向量钉了五种：`eggy-shape`、`duplicate`、`evm-address`、`evm-imported-on-bip39`、
//!   `sol-on-secp256k1`），整份照读（救钱优先）；读的一头不因顺序判错。
//!
//! EGGY 条目的账户编号逐条照种子重推（第 0 代；index 1–99 每条一次 ML-DSA KeyGen）；EVM / Solana 照路径重推地址；只导私钥用户的
//! `imported` 地址 = 私钥的地址。

use serde_json::{Map, Value};

use crate::backup::content_keys::Family;
use crate::backup::content_v2::derive_address;
use crate::error::{Result, shape};
use crate::secret::Secret64;
use crate::seed::KeyEnv;

use super::super::{AcctKeys, Chain};
use super::content::KeyV3;
use super::header_parse::{dec, hexn};

/// `keys` 最多几条（EGGY、EVM、Solana 各 100，加 imported 一条，留点余量）。
pub const MAX_KEYS: usize = 400;

/// 写法对的 EGGY 条目。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct EggyW {
    pub(super) account: [u8; 32],
    pub(super) index: u32,
    pub(super) key_gen: u16,
    pub(super) key_type: u16,
}

/// 一条按键集合分出来的形状。
pub(super) enum Entry<'a> {
    /// EGGY 键集合；None = 写法错。
    Eggy(Option<EggyW>),
    /// `{address, curve, path}`。
    Addr {
        curve: &'a str,
        path: &'a str,
        address: &'a str,
    },
    Other,
}

fn keys_are(m: &Map<String, Value>, keys: &[&str]) -> bool {
    m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k))
}

pub(super) fn classify(m: &Map<String, Value>) -> Entry<'_> {
    if keys_are(m, &["account", "index", "keyGen", "keyType"]) {
        return Entry::Eggy(eggy(m).ok());
    }
    if keys_are(m, &["address", "curve", "path"]) {
        let s = |k: &str| m.get(k).and_then(Value::as_str);
        if let (Some(curve), Some(path), Some(address)) = (s("curve"), s("path"), s("address")) {
            return Entry::Addr {
                curve,
                path,
                address,
            };
        }
    }
    Entry::Other
}

fn eggy(m: &Map<String, Value>) -> Result<EggyW> {
    let index = u32::try_from(dec(m.get("index"))?).map_err(|_| shape("shape"))?;
    if index > crate::pqacct::pq_info::INDEX_MAX {
        return Err(shape("shape"));
    }
    Ok(EggyW {
        account: hexn::<32>(m.get("account"))?,
        index,
        key_gen: u16::try_from(dec(m.get("keyGen"))?).map_err(|_| shape("shape"))?,
        key_type: u16::from_be_bytes(hexn::<2>(m.get("keyType"))?),
    })
}

/// keys[0] 的两道（第 3 步里 `shape` → `keys0`）。
pub(super) fn first(m: &Map<String, Value>, top: &[u8; 32]) -> Result<KeyV3> {
    match classify(m) {
        Entry::Eggy(None) | Entry::Other => Err(shape("shape")),
        Entry::Addr { .. } => Err(shape("keys0")),
        Entry::Eggy(Some(w)) => {
            if w.index == 0 && w.key_gen == 0 && w.key_type == 0x0101 && w.account == *top {
                Ok(KeyV3::Eggy {
                    account: w.account,
                    index: 0,
                    key_gen: 0,
                })
            } else {
                Err(shape("keys0"))
            }
        }
    }
}

/// 重推要用的东西。
pub(super) struct Ctx<'a> {
    pub(super) seed: &'a Secret64,
    pub(super) env: KeyEnv,
    /// 只导私钥用户：私钥的 EVM 地址（EIP-55）；bip39 用户 None。
    pub(super) imported: Option<&'a str>,
}

/// keys[1..]：逐条照种子重推，留下对的，丢掉的（含不是对象的，原因 `shape`）计数、记原因。
pub(super) fn rest(
    c: &Ctx<'_>,
    first: KeyV3,
    items: &[Value],
    drops: &mut Vec<&'static str>,
) -> Vec<KeyV3> {
    let mut out = vec![first];
    for m in items {
        match m.as_object().ok_or("shape").and_then(|m| one(c, &out, m)) {
            Ok(k) => out.push(k),
            Err(why) => drops.push(why),
        }
    }
    out
}

fn one(
    c: &Ctx<'_>,
    have: &[KeyV3],
    m: &Map<String, Value>,
) -> core::result::Result<KeyV3, &'static str> {
    match classify(m) {
        Entry::Other => Err("shape"),
        Entry::Eggy(None) => Err("eggy-shape"),
        Entry::Eggy(Some(w)) => {
            if w.key_type != 0x0101 {
                return Err("eggy-type");
            }
            if have
                .iter()
                .any(|k| matches!(k, KeyV3::Eggy { index, .. } if *index == w.index))
            {
                return Err("duplicate");
            }
            let derived = AcctKeys::derive(c.seed, Chain::from_key_env(c.env), w.index, 0)
                .map_err(|_| "eggy-account")?
                .account();
            if derived != w.account {
                return Err("eggy-account");
            }
            Ok(KeyV3::Eggy {
                account: w.account,
                index: w.index,
                key_gen: w.key_gen,
            })
        }
        Entry::Addr {
            curve: "secp256k1",
            path,
            address,
        } => evm(c, have, path, address),
        Entry::Addr {
            curve: "ed25519",
            path,
            address,
        } => {
            if c.imported.is_some() {
                return Err("sol-on-secp256k1");
            }
            let i = c.env.parse_sol_path(path).ok_or("sol-path")?;
            if have
                .iter()
                .any(|k| matches!(k, KeyV3::Sol { index, .. } if *index == i))
            {
                return Err("duplicate");
            }
            match derive_address(c.seed, c.env, Family::Sol, i) {
                Ok(a) if a == address => Ok(KeyV3::Sol {
                    index: i,
                    address: a,
                }),
                _ => Err("sol-address"),
            }
        }
        Entry::Addr { .. } => Err("shape"),
    }
}

fn evm(
    c: &Ctx<'_>,
    have: &[KeyV3],
    path: &str,
    address: &str,
) -> core::result::Result<KeyV3, &'static str> {
    let index = if path == "imported" {
        if c.imported.is_none() {
            return Err("evm-imported-on-bip39");
        }
        None
    } else {
        let i = c.env.parse_evm_path(path).ok_or("evm-path")?;
        if c.imported.is_some() {
            return Err("evm-path-on-secp256k1");
        }
        Some(i)
    };
    if have
        .iter()
        .any(|k| matches!(k, KeyV3::Evm { index: x, .. } if *x == index))
    {
        return Err("duplicate");
    }
    let want = match (index, c.imported) {
        (None, Some(a)) => Some(a.to_owned()),
        (Some(i), None) => derive_address(c.seed, c.env, Family::Evm, i).ok(),
        _ => None,
    };
    match want {
        Some(a) if a == address => Ok(KeyV3::Evm { index, address: a }),
        _ => Err("evm-address"),
    }
}

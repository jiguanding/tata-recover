//! 备份内容 v2 新加的三样（《首发钱包》2.6 五、十四 ①②、附 1）：`keys`（派生过的全部地址）、`chainsOn`（每条链开没开、同步哪几个下标）、
//! `exports`（导出过什么）。这里只有类型、写法和逐条的核对；整份的读写在 [super::content_v2]。
//!
//! 写法（钥匙线照附 1 定，进 `keys/backup-v2-1`）：
//! - `keys`：`[{curve:"secp256k1"|"ed25519", path, address}]`；`keys[0]` 必须是 EVM 第 0 个、等于 `address`；Solana 的 `address` 写 base58。
//! - `chainsOn`：`{链键: {on: true|false, sync: [下标…]}}`。链键（935275e「链键写定」）：EVM 写十进制 chainId 串，Solana 写
//!   `solana:mainnet` / `solana:devnet`，EGGY 只显示那一条 `"9988"`（内部测试 `"9989"`）。`sync` 升序、不重复、不含 0（第 0 个和公开地址
//!   是算出来的，不存，十四 ②），每个 ≤ [MAX_INDEX]；Solana 不写 `sync`（派生过的都算同步）。
//! - `exports`：`[{at:"<Unix 秒>", kind:"mnemonic"|"privkey", path?, address?}]`；`path`、`address` 只有导私钥时写、两个一起写。

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::error::{Result, shape};
use crate::jcs::J;
use crate::seed::KeyEnv;
use crate::seed::paths::MAX_INDEX;

/// 一族：EVM 或 Solana。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    Evm,
    Sol,
}

impl Family {
    #[must_use]
    pub const fn curve(self) -> &'static str {
        match self {
            Self::Evm => "secp256k1",
            Self::Sol => "ed25519",
        }
    }

    #[must_use]
    pub fn from_curve(s: &str) -> Option<Self> {
        match s {
            "secp256k1" => Some(Self::Evm),
            "ed25519" => Some(Self::Sol),
            _ => None,
        }
    }

    /// 这一族、这个环境的第 i 个路径写法。
    pub fn path_str(self, env: KeyEnv, i: u32) -> Result<String> {
        match self {
            Self::Evm => env.evm_path_str(i),
            Self::Sol => env.sol_path_str(i),
        }
    }

    #[must_use]
    pub fn parse_path(self, env: KeyEnv, s: &str) -> Option<u32> {
        match self {
            Self::Evm => env.parse_evm_path(s),
            Self::Sol => env.parse_sol_path(s),
        }
    }
}

/// `keys` 里的一条。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEntry {
    pub family: Family,
    pub index: u32,
    pub path: String,
    pub address: String,
}

/// 一条链开没开、同步哪几个下标（EVM；Solana 的 sync 永远空）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainOn {
    pub on: bool,
    pub sync: Vec<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportKind {
    Mnemonic,
    Privkey,
}

/// 导出过一次（1.6 第 4 条记着）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportRec {
    pub at: u64,
    pub kind: ExportKind,
    /// 导私钥时是哪一个（路径和地址一起有、一起没有）。
    pub key: Option<(String, String)>,
}

/// 链键 → 这个环境认不认、是哪一族。`main`（9988 那套路径）的构建可能连主网（苹果版、谷歌版）也可能连测试网（官网版审计前），
/// 两套 EVM 测试网键都认；Solana devnet 只在内部测试版（1c7a27b：官网版 devnet 先不开）。
#[must_use]
pub fn chain_family(env: KeyEnv, key: &str) -> Option<Family> {
    const EVM_TESTNET: [&str; 5] = ["11155111", "97", "1952", "998", "46630"];
    match (env, key) {
        (KeyEnv::Main, "1" | "56" | "196" | "999" | "4663" | "9988") => Some(Family::Evm),
        (KeyEnv::Main, "solana:mainnet") | (KeyEnv::Test, "solana:devnet") => Some(Family::Sol),
        (KeyEnv::Test, "9989") => Some(Family::Evm),
        (_, k) if EVM_TESTNET.contains(&k) => Some(Family::Evm),
        _ => None,
    }
}

/// 一条认得的链的值核一遍：EVM 的 sync 升序、不重复、不含 0、≤ MAX_INDEX；Solana 没有 sync。
pub fn check_chain(fam: Family, c: &ChainOn) -> Result<()> {
    match fam {
        Family::Sol if !c.sync.is_empty() => Err(shape("chainsOn solana sync")),
        Family::Sol => Ok(()),
        Family::Evm => {
            let mut prev = 0u32;
            for i in &c.sync {
                if *i <= prev || *i > MAX_INDEX {
                    return Err(shape("chainsOn sync"));
                }
                prev = *i;
            }
            Ok(())
        }
    }
}

/// 读进来的 `chainsOn` 的一条（借来的）：值永远只有 `{on, sync?}`（附 1，11-24 晚写死；多一个字段整份 Shape，要加新东西得升 `v`）。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ChainOnJ {
    pub(super) on: bool,
    #[serde(default)]
    pub(super) sync: Option<Vec<u32>>,
}

/// `chainsOn` 原文：键重复的整份拒（serde 默认后一个盖掉前一个）。条数不在这里拒：超过 [MAX_CHAINS] 条照
/// [super::content_carry::chains_from] 收（zero6，附 1：不整份失败）。
pub(super) struct ChainsJ<'a>(pub(super) Vec<(&'a str, ChainOnJ)>);

impl<'de: 'a, 'a> Deserialize<'de> for ChainsJ<'a> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = ChainsJ<'de>;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("chainsOn")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut m: A,
            ) -> core::result::Result<Self::Value, A::Error> {
                let (mut out, mut seen) = (Vec::new(), std::collections::BTreeSet::new());
                while let Some((k, v)) = m.next_entry::<&'de str, ChainOnJ>()? {
                    if !seen.insert(k) {
                        return Err(serde::de::Error::custom("chainsOn key"));
                    }
                    out.push((k, v));
                }
                Ok(ChainsJ(out))
            }
        }
        d.deserialize_map(V)
    }
}

/// `chainsOn` 最多几条（现在环境认得的一共 12 个键，留余量给以后的链）；超了读、写都只留放得下的（[super::content_carry]）。
pub const MAX_CHAINS: usize = 32;
/// `exports` 最多几条。
pub const MAX_EXPORTS: usize = 1000;

/// 写：每条都要认得、值要对（写的一方不许写坏的）。
pub(super) fn chains_json<'a>(env: KeyEnv, m: &'a BTreeMap<String, ChainOn>) -> Result<J<'a>> {
    if m.len() > MAX_CHAINS {
        return Err(shape("chainsOn size"));
    }
    let mut fields = Vec::with_capacity(m.len());
    for (k, c) in m {
        let fam = chain_family(env, k).ok_or(shape("chainsOn key"))?;
        check_chain(fam, c)?;
        let mut o = vec![("on", J::Bool(c.on))];
        if fam == Family::Evm {
            o.push((
                "sync",
                J::Arr(c.sync.iter().map(|i| J::Int(i128::from(*i))).collect()),
            ));
        }
        fields.push((k.as_str(), J::Obj(o)));
    }
    Ok(J::Obj(fields))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExportJ<'a> {
    #[serde(borrow)]
    at: &'a str,
    #[serde(borrow)]
    kind: &'a str,
    #[serde(borrow, default)]
    path: Option<&'a str>,
    #[serde(borrow, default)]
    address: Option<&'a str>,
}

/// 规范十进制 u64（`"0"` 或不带前导 0）。
pub(super) fn dec_u64(s: &str) -> Option<u64> {
    let ok =
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    if ok { s.parse().ok() } else { None }
}

/// 导私钥那一条的路径和地址：路径是这个环境认得的，地址照那一族的写法（EVM 要 EIP-55，Solana 要 32 字节 base58）。
fn export_key(env: KeyEnv, path: &str, address: &str) -> Result<()> {
    let ok = if Family::Evm.parse_path(env, path).is_some() {
        crate::account::address::parse_checksummed(address).is_ok()
    } else if Family::Sol.parse_path(env, path).is_some() {
        crate::sol::b58::address32(address).is_ok()
    } else {
        false
    };
    if ok {
        Ok(())
    } else {
        Err(shape("exports key"))
    }
}

/// 读 `exports`：v1 不许带 `path` / `address`（v1 的写法只有 at、kind）。
pub(super) fn exports_from(env: KeyEnv, v: &[ExportJ<'_>], v2: bool) -> Result<Vec<ExportRec>> {
    if v.len() > MAX_EXPORTS {
        return Err(shape("exports size"));
    }
    v.iter()
        .map(|e| {
            let at = dec_u64(e.at).ok_or(shape("exports at"))?;
            let key = match (e.path, e.address) {
                (None, None) => None,
                (Some(p), Some(a)) if v2 => Some((p.to_owned(), a.to_owned())),
                _ => return Err(shape("exports key")),
            };
            let kind = match (e.kind, &key) {
                ("mnemonic", None) => ExportKind::Mnemonic,
                ("privkey", _) => ExportKind::Privkey,
                _ => return Err(shape("exports kind")),
            };
            if let Some((p, a)) = &key {
                export_key(env, p, a)?;
            }
            Ok(ExportRec { at, kind, key })
        })
        .collect()
}

/// 写 `exports`（`at` 先转成十进制串，所以要调用方给存放的地方）。
pub(super) fn exports_json<'a>(env: KeyEnv, v: &'a [ExportRec], at: &'a [String]) -> Result<J<'a>> {
    if v.len() > MAX_EXPORTS {
        return Err(shape("exports size"));
    }
    let mut out = Vec::with_capacity(v.len());
    for (e, at) in v.iter().zip(at) {
        let kind = match e.kind {
            ExportKind::Mnemonic if e.key.is_some() => return Err(shape("exports kind")),
            ExportKind::Mnemonic => "mnemonic",
            ExportKind::Privkey => "privkey",
        };
        let mut o = vec![("at", J::Str(at)), ("kind", J::Str(kind))];
        if let Some((p, a)) = &e.key {
            export_key(env, p, a)?;
            o.push(("path", J::Str(p)));
            o.push(("address", J::Str(a)));
        }
        out.push(J::Obj(o));
    }
    Ok(J::Arr(out))
}

//! 备份内容 `chainsOn` 里**这个环境认不得的链键**原样带过去（zero5；公链 50b1ba1《首发钱包》2.6 十七 ⑩（乙）「写备份时自己不认的链键照读到的
//! 内容原样带过去、带着时整份写出，各个构建、凡是重封都算」）。
//!
//! 认不得分两层：
//! - **环境认不得**（[super::content_keys::chain_family] 回 None：以后的版本加的新链、别的路径环境的键，例如正式路径读到 `"9989"`、
//!   `"solana:devnet"`）：解码时不进 [super::content::SeedContent::chains_on]（照旧记 `warn.chains_dropped`），原文的 `{on, sync?}` 放进
//!   [super::content::SeedContent::chains_kept]；写的时候 [chains_json_all] 照原样写回去（`sync` 原来有就写、原来没有就不写，值不核：
//!   这一版不知道那条链是哪一族，读的时候已经核过是 `{on: bool, sync?: [u32…]}`）。这一层**每次写内容都带**（重封、设恢复码、改密码、导出都一样），
//!   不进地址簿、不进签名，不放开任何东西。
//! - **构建认不得、环境认得**（例如官网版测试网读到的主网那几条 `"1"`、`"56"`、`"999"`、`"solana:mainnet"`）：解码时照旧进 `chains_on`；
//!   拿地址簿重写 `chainsOn` 的三处（新建地址、修复、找回）照 [crate::wallet::addrs::carry::to_backup_keep] 把它们带过去，不再被地址簿盖掉。
//!
//! 冻结的 `keys/backup-v2-1` 那一例 `v2-unknown-chain-dropped` 的 `reencoded` 是（乙）以前的写法（两条认不得的键不写回），生成器照旧出它
//! （[crate::ops::vecgen_dline_backup] 写之前清掉 `chains_kept`）；现在的写法钉在 `keys/chains-carry-1`（公链 40c7c1f 十七 ⑪（三）：那一栏当历史）。
//!
//! **最多 [MAX_CHAINS] 条**（zero6，公链 40c7c1f 附 1、十七 ⑪ c）：读、写都不因为超了整份失败（以前回 Shape），只留放得下的——
//! - 读（[chains_from]）：这个环境认得的全收（最多 12 条），认不得的照 JCS 键序（UTF-16 码元）收到一共 32 条为止，其余丢掉；`chainsDropped`
//!   照旧是认不得的条数（收下的也算：界面当丢了）。守规矩的写入方最多写 32 条，这一条只管不守规矩写出来的文件。
//! - 写：拿地址簿重写的三处、导出 / 设恢复码 / 改密码照地址簿写的三处和读一个口径（zero7，公链 97a88f6 十七 ⑫ 1）：**环境认得的**全写、
//!   `chains_kept` 照 JCS 键序带到 32 条为止（[crate::wallet::addrs::carry::fit]）；[chains_json_all] 自己再兜一次（同一个写法）。

use std::collections::BTreeMap;

use super::content_keys::{self as ck, ChainOn, ChainsJ, Family, MAX_CHAINS};
use crate::error::{Result, shape};
use crate::jcs::{J, utf16_cmp};
use crate::seed::KeyEnv;

/// 环境认不得的一条（原文）：`on`，`sync` 原来带没带。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Kept {
    pub on: bool,
    pub sync: Option<Vec<u32>>,
}

/// 链键 → 原文。
pub type KeptChains = BTreeMap<String, Kept>;

/// 读：环境认不得的链键（以后的链、别的环境的键）不进开通，原文放进第二样（写时原样带过去）；认得的值不对回 Shape。超过 [MAX_CHAINS] 条时
/// 认不得的照 JCS 键序收到一共 32 条为止（见文件头）。第三样是认不得的一共几条（`chainsDropped`）。
pub(super) fn chains_from(
    env: KeyEnv,
    m: Option<ChainsJ<'_>>,
) -> Result<(BTreeMap<String, ChainOn>, KeptChains, u32)> {
    let (mut out, mut unknown) = (BTreeMap::new(), Vec::new());
    for (k, v) in m.map(|c| c.0).unwrap_or_default() {
        let Some(fam) = ck::chain_family(env, k) else {
            unknown.push((
                k,
                Kept {
                    on: v.on,
                    sync: v.sync,
                },
            ));
            continue;
        };
        let sync = match (fam, v.sync) {
            (Family::Evm, Some(s)) => s,
            (Family::Sol, None) => Vec::new(),
            _ => return Err(shape("chainsOn sync")),
        };
        let c = ChainOn { on: v.on, sync };
        ck::check_chain(fam, &c)?;
        out.insert(k.to_owned(), c);
    }
    let dropped = u32::try_from(unknown.len()).map_err(|_| shape("chainsOn"))?;
    unknown.sort_by(|a, b| utf16_cmp(a.0, b.0));
    unknown.truncate(MAX_CHAINS.saturating_sub(out.len()));
    let kept = unknown
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
    Ok((out, kept, dropped))
}

/// 写 `chainsOn`：认得的照 [ck::chains_json] 核、写；认不得的照原文写。两边的键不会重（解码时分开放），重了回 Shape；合起来超过 [MAX_CHAINS] 条时
/// 认不得的照 JCS 键序写到一共 32 条为止（兜底，不回 Shape；调用方一般已经照 [crate::wallet::addrs::carry::fit] 过，同一个写法）。
pub(super) fn chains_json_all<'a>(
    env: KeyEnv,
    known: &'a BTreeMap<String, ChainOn>,
    kept: &'a KeptChains,
) -> Result<J<'a>> {
    let J::Obj(mut fields) = ck::chains_json(env, known)? else {
        return Err(shape("chainsOn"));
    };
    let mut rest: Vec<(&'a String, &'a Kept)> = kept.iter().collect();
    rest.sort_by(|a, b| utf16_cmp(a.0, b.0));
    rest.truncate(MAX_CHAINS.saturating_sub(known.len()));
    for (k, v) in rest {
        if known.contains_key(k) || ck::chain_family(env, k).is_some() {
            return Err(shape("chainsOn kept key"));
        }
        let mut o = vec![("on", J::Bool(v.on))];
        if let Some(s) = &v.sync {
            o.push((
                "sync",
                J::Arr(s.iter().map(|i| J::Int(i128::from(*i))).collect()),
            ));
        }
        fields.push((k.as_str(), J::Obj(o)));
    }
    Ok(J::Obj(fields))
}

#[cfg(test)]
#[path = "tests_carry_cap.rs"]
mod tests;

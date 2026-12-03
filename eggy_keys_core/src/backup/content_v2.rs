//! 备份内容的读和 v2 的写（《首发钱包》2.6 五、附 1；D 线规划 open-issues 第 13 条「按需升 v2」）。
//!
//! **写**（[super::content::SeedContent::encode]）：只有一个钥匙、`chainsOn` 空、`exports` 空的照旧写 v1（逐字节和以前一样，那一段还在
//! content.rs）；不然写 `v: "2"`（这里的 [encode_v2]），`gen` 照抄（不因为加字段升代）。
//!
//! **读**（[decode]）：先只看 `v`：不是 `"1"`、`"2"` 回 Version；只认 v1 的解码器（以前的版本，`accept_v2 = false`）见到 `"2"` 也回
//! Version（提示升级 App），不回 Shape。然后整份照一个结构解（未知字段一律 Shape）：
//! - v1 照旧：`keys` 正好一个、不许有 `chainsOn`、`exports` 每条只有 at / kind；
//! - v2：`keys[0]` 照 v1 那样核（EVM 第 0 个、等于 `address`、种子派生出来的就是它，不然 Address）；其余每条照 secret + path 重新派生、
//!   核地址，路径认不得、地址对不上、和前面的重了都**丢掉这一条**，记进 [ContentWarn::keys_dropped]，不让整份失败；
//!   `chainsOn` 认不得的链键原文留进 `chains_kept`（zero5，公链 50b1ba1 十七 ⑩（乙）；超过 32 条只收放得下的，zero6；backup/content_carry.rs），
//!   写的时候带回去，[ContentWarn::chains_dropped] 照旧计数；认得的值不对回 Shape；`exports` 不对回 Shape。
//!
//! 派生只算一次 BIP-39 种子（PBKDF2 2048 次），各下标从种子派生。

use serde::Deserialize;

use super::content::{SeedContent, gen_ok};
use super::content_keys::{self as ck, ChainsJ, ExportJ, Family, KeyEntry, exports_from};
use crate::error::{Result, address as address_err, shape, version};
use crate::hexs::{hex0x, secret_hex0x, secret_unhex0x_lower, unhex0x_lower_n};
use crate::jcs::{self, J};
use crate::secret::{Secret16, Secret64, SecretBytes};
use crate::seed::{self, KeyEnv};

/// 读 v2 时丢掉了几条（只告警，回包里带出去）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContentWarn {
    pub keys_dropped: u32,
    pub chains_dropped: u32,
}

/// `keys` 最多几条：EVM、Solana 各 100 个。
pub const MAX_KEYS: usize = 2 * (seed::paths::MAX_INDEX as usize + 1);

#[derive(Deserialize)]
struct Peek<'a> {
    #[serde(borrow)]
    v: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretJ<'a> {
    #[serde(borrow)]
    kind: &'a str,
    #[serde(borrow)]
    entropy: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyJ<'a> {
    #[serde(borrow)]
    curve: &'a str,
    #[serde(borrow)]
    path: &'a str,
    #[serde(borrow)]
    address: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ContentJ<'a> {
    #[serde(borrow)]
    v: &'a str,
    #[serde(borrow)]
    address: &'a str,
    #[serde(borrow)]
    secret: SecretJ<'a>,
    #[serde(borrow)]
    keys: Vec<KeyJ<'a>>,
    #[serde(borrow, default)]
    rc_lock_pub: Option<&'a str>,
    #[serde(borrow, default)]
    rc_sign_pub: Option<&'a str>,
    #[serde(borrow, default)]
    chains_on: Option<ChainsJ<'a>>,
    #[serde(borrow, default)]
    exports: Vec<ExportJ<'a>>,
    #[serde(borrow, default)]
    origin: Option<&'a str>,
    #[serde(borrow, default)]
    created_at: Option<&'a str>,
    #[serde(borrow, default)]
    #[serde(rename = "gen")]
    gen_mark: Option<&'a str>,
}

/// 解内容。[expect_address] 给了就再核一遍（调用方期望的这个账户）。[accept_v2] = false 是只认 v1 的那种（以前的版本）。
pub(crate) fn decode(
    pt: &SecretBytes,
    expect_address: Option<&str>,
    accept_v2: bool,
) -> Result<SeedContent> {
    let p: Peek<'_> = serde_json::from_slice(pt.expose()).map_err(|_| shape("content"))?;
    let v2 = match p.v {
        "1" => false,
        "2" if accept_v2 => true,
        _ => return Err(version("content v")),
    };
    let j: ContentJ<'_> = serde_json::from_slice(pt.expose()).map_err(|_| shape("content"))?;
    let Some(key0) = j.keys.first().filter(|_| j.v == p.v) else {
        return Err(shape("content keys"));
    };
    if (!v2 && (j.keys.len() != 1 || j.chains_on.is_some())) || j.keys.len() > MAX_KEYS {
        return Err(shape("content keys"));
    }
    if j.secret.kind != "bip39" || key0.curve != "secp256k1" || key0.address != j.address {
        return Err(shape("content"));
    }
    let env = KeyEnv::from_path(key0.path).ok_or(address_err("path"))?;
    crate::build::check(env)?;
    if let Some(g) = j.gen_mark
        && !gen_ok(g)
    {
        return Err(shape("gen"));
    }
    if j.gen_mark.is_none() && crate::build::current().is_some_and(|b| b.require_gen) {
        return Err(crate::error::legacy("no gen"));
    }
    let entropy = secret_unhex0x_lower::<16>(j.secret.entropy).map_err(|_| shape("entropy"))?;
    let seed = seed::bip39::seed(&entropy)?;
    let derived = seed::paths::evm_address_from_seed(&seed, env, 0)?;
    if derived != j.address || expect_address.is_some_and(|a| a != derived) {
        return Err(address_err("address"));
    }
    let mut warn = ContentWarn::default();
    let keys = rederive(
        &seed,
        env,
        &derived,
        j.keys.get(1..).unwrap_or_default(),
        &mut warn,
    )?;
    let (chains_on, chains_kept, dropped) = super::content_carry::chains_from(env, j.chains_on)?;
    warn.chains_dropped = dropped;
    let pubopt = |o: Option<&str>| -> Result<Option<[u8; 65]>> {
        o.map(|s| unhex0x_lower_n::<65>(s).map_err(|_| shape("pub")))
            .transpose()
    };
    Ok(SeedContent {
        address: derived,
        env,
        created_at: j.created_at.and_then(|s| s.parse().ok()).unwrap_or(0),
        rc_lock_pub: pubopt(j.rc_lock_pub)?,
        rc_sign_pub: pubopt(j.rc_sign_pub)?,
        origin: j.origin.unwrap_or("generated").to_owned(),
        gen_tag: j.gen_mark.map(str::to_owned),
        exports: exports_from(env, &j.exports, v2)?,
        entropy,
        keys,
        chains_on,
        chains_kept,
        warn,
    })
}

/// keys[0]（已经核过）+ 其余每条重新派生、核地址；对不上的丢掉、计数。曲线不是那两种回 Shape。
fn rederive(
    seed: &Secret64,
    env: KeyEnv,
    address0: &str,
    rest: &[KeyJ<'_>],
    warn: &mut ContentWarn,
) -> Result<Vec<KeyEntry>> {
    let mut keys = vec![first_key(env, address0)?];
    for k in rest {
        let fam = Family::from_curve(k.curve).ok_or(shape("content keys curve"))?;
        let ok = fam.parse_path(env, k.path).filter(|i| {
            !keys.iter().any(|e| e.family == fam && e.index == *i)
                && derive_address(seed, env, fam, *i).is_ok_and(|a| a == k.address)
        });
        match ok {
            Some(index) => keys.push(KeyEntry {
                family: fam,
                index,
                path: k.path.to_owned(),
                address: k.address.to_owned(),
            }),
            None => warn.keys_dropped += 1,
        }
    }
    Ok(keys)
}

/// 种子 → 这一族第 i 个的地址（EVM 写 EIP-55，Solana 写 base58）。
pub(crate) fn derive_address(seed: &Secret64, env: KeyEnv, fam: Family, i: u32) -> Result<String> {
    match fam {
        Family::Evm => seed::paths::evm_address_from_seed(seed, env, i),
        Family::Sol => {
            let (_k, public) = seed::slip10::sol_keypair_from_seed(seed, env, i)?;
            Ok(crate::sol::b58::encode(&public))
        }
    }
}

/// keys[0]：EVM 第 0 个。
pub(crate) fn first_key(env: KeyEnv, address: &str) -> Result<KeyEntry> {
    Ok(KeyEntry {
        family: Family::Evm,
        index: 0,
        path: env.path_str().to_owned(),
        address: address.to_owned(),
    })
}

/// 派生新的一条（加地址时）：熵 → 这一族第 i 个，回 keys 里的那一条。
pub fn new_key(entropy: &Secret16, env: KeyEnv, fam: Family, i: u32) -> Result<KeyEntry> {
    let seed = seed::bip39::seed(entropy)?;
    Ok(KeyEntry {
        family: fam,
        index: i,
        path: fam.path_str(env, i)?,
        address: derive_address(&seed, env, fam, i)?,
    })
}

/// 写 v2（JCS，秘密缓冲）。keys[0] 必须是 EVM 第 0 个、等于 address。
pub(crate) fn encode_v2(c: &SeedContent) -> Result<SecretBytes> {
    let Some(k0) = c.keys.first() else {
        return Err(shape("content keys"));
    };
    if c.keys.len() > MAX_KEYS || *k0 != first_key(c.env, &c.address)? {
        return Err(shape("content keys"));
    }
    for k in c.keys.get(1..).unwrap_or_default() {
        if k.family.path_str(c.env, k.index)? != k.path {
            return Err(shape("content keys path"));
        }
    }
    let ent = secret_hex0x(c.entropy.expose())?;
    let created = c.created_at.to_string();
    let lock = c.rc_lock_pub.map(|p| hex0x(&p));
    let sign = c.rc_sign_pub.map(|p| hex0x(&p));
    let at: Vec<String> = c.exports.iter().map(|e| e.at.to_string()).collect();
    let keys = c
        .keys
        .iter()
        .map(|k| {
            J::Obj(vec![
                ("curve", J::Str(k.family.curve())),
                ("path", J::Str(&k.path)),
                ("address", J::Str(&k.address)),
            ])
        })
        .collect();
    let mut fields = vec![
        ("v", J::Str("2")),
        ("address", J::Str(&c.address)),
        (
            "secret",
            J::Obj(vec![
                ("kind", J::Str("bip39")),
                ("entropy", J::Str(ent.expose())),
            ]),
        ),
        ("keys", J::Arr(keys)),
        ("rcLockPub", lock.as_deref().map_or(J::Null, J::Str)),
        ("rcSignPub", sign.as_deref().map_or(J::Null, J::Str)),
        (
            "chainsOn",
            super::content_carry::chains_json_all(c.env, &c.chains_on, &c.chains_kept)?,
        ),
        ("exports", ck::exports_json(c.env, &c.exports, &at)?),
        ("origin", J::Str(&c.origin)),
        ("createdAt", J::Str(&created)),
    ];
    if let Some(g) = c.gen_tag.as_deref() {
        if !gen_ok(g) {
            return Err(shape("gen"));
        }
        fields.push(("gen", J::Str(g)));
    }
    jcs::to_secret(&J::Obj(fields))
}

#[cfg(test)]
#[path = "tests_content_v2.rs"]
mod tests;

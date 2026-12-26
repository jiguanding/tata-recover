//! 内容 v3 各字段的写法（[super::content_parse] 第 3 步挪出来的；guard2 改成从 [super::sjson] 的树上取）：
//! `secret`（秘密直接从树上的串解进 [crate::secret] 的类型，不进 `serde_json::Value`）、`rcLock` / `rcSign`、`exports`、`chainsOn`。
//! 写法不对一律 `shape`。

use serde_json::{Map, Value};

use crate::error::{CoreError, Result, shape};
use crate::hexs::secret_unhex0x_lower;
use crate::secret::Secret32;
use crate::seed::KeyEnv;

use super::super::xwing;
use super::content::{ExportV3, Origin, RcLockC, RcSignC, SecretV3};
use super::entropy::Entropy;
use super::header_parse::{dec, dec_s, hexn, hexv};
use super::sjson::{J, to_value};

const SHAPE: CoreError = shape("shape");
/// `exports` 最多几条（同 v2）。
pub const MAX_EXPORTS: usize = 1000;

/// 对象正好这几个键（树上的，键已核过不重复）。
fn keys_are(j: &J<'_>, keys: &[&str]) -> bool {
    matches!(j, J::Obj(m) if m.len() == keys.len()) && keys.iter().all(|k| j.get(k).is_some())
}

/// `secret` 和 `origin`（种类对得上）：bip39 正好 {entropy, kind}；secp256k1 正好 {key, kind, pqSeed}。
pub(super) fn secret(s: &J<'_>, origin: &str) -> Result<(SecretV3, Origin)> {
    let f = |k: &str| s.get(k).and_then(J::str).ok_or(SHAPE);
    match f("kind")? {
        "bip39" if keys_are(s, &["entropy", "kind"]) => {
            let o = match origin {
                "generated" => Origin::Generated,
                "imported-mnemonic" => Origin::ImportedMnemonic,
                _ => return Err(SHAPE),
            };
            Ok((SecretV3::Bip39(entropy(f("entropy")?)?), o))
        }
        "secp256k1" if keys_are(s, &["key", "kind", "pqSeed"]) && origin == "imported-key" => Ok((
            SecretV3::Secp {
                key: secret_unhex0x_lower::<32>(f("key")?).map_err(|_| SHAPE)?,
                pq_seed: secret_unhex0x_lower::<64>(f("pqSeed")?).map_err(|_| SHAPE)?,
            },
            Origin::ImportedKey,
        )),
        _ => Err(SHAPE),
    }
}

/// bip39 熵：`0x` + 小写，16 / 20 / 24 / 28 / 32 字节。
fn entropy(s: &str) -> Result<Entropy> {
    let n = s.len().checked_sub(2).map(|x| x / 2).ok_or(SHAPE)?;
    let buf: Secret32 = match n {
        16 => pad(secret_unhex0x_lower::<16>(s).map_err(|_| SHAPE)?.expose()),
        20 => pad(secret_unhex0x_lower::<20>(s).map_err(|_| SHAPE)?.expose()),
        24 => pad(secret_unhex0x_lower::<24>(s).map_err(|_| SHAPE)?.expose()),
        28 => pad(secret_unhex0x_lower::<28>(s).map_err(|_| SHAPE)?.expose()),
        32 => secret_unhex0x_lower::<32>(s).map_err(|_| SHAPE)?,
        _ => return Err(SHAPE),
    };
    Entropy::from_slice(buf.expose().get(..n).ok_or(SHAPE)?).map_err(|_| SHAPE)
}

fn pad(b: &[u8]) -> Secret32 {
    let mut out = Secret32::zero();
    if let Some(d) = out.expose_mut().get_mut(..b.len()) {
        d.copy_from_slice(b);
    }
    out
}

/// `<kem>-<kdf>-<aead>`：三段十进制（不带前导 0）、每段 ≤ 65535。
pub fn hpke_ids(s: &str) -> Option<(u16, u16, u16)> {
    let mut it = s
        .split('-')
        .map(|p| dec_s(p).ok().and_then(|n| u16::try_from(n).ok()));
    match (it.next(), it.next(), it.next(), it.next()) {
        (Some(Some(a)), Some(Some(b)), Some(Some(c)), None) => Some((a, b, c)),
        _ => None,
    }
}

fn exact(m: &Map<String, Value>, keys: &[&str]) -> bool {
    m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k))
}

/// 只有 null 算没有；对象转成 Map；别的（含数）`shape`。
fn obj_or_null(j: Option<&J<'_>>) -> Result<Option<Map<String, Value>>> {
    match j {
        Some(J::Null) => Ok(None),
        Some(o @ J::Obj(_)) => match to_value(o) {
            Value::Object(m) => Ok(Some(m)),
            _ => Err(SHAPE),
        },
        _ => Err(SHAPE),
    }
}

pub(super) fn rc_lock(j: Option<&J<'_>>) -> Result<Option<RcLockC>> {
    let Some(m) = obj_or_null(j)? else {
        return Ok(None);
    };
    let hpke = m.get("hpke").and_then(Value::as_str).ok_or(SHAPE)?;
    if !exact(&m, &["hpke", "pub"]) || hpke_ids(hpke).is_none() {
        return Err(SHAPE);
    }
    let pub_key = hexv(m.get("pub"))?;
    if pub_key.len() != xwing::PUB_LEN {
        return Err(SHAPE);
    }
    Ok(Some(RcLockC {
        hpke: hpke.to_owned(),
        pub_key,
    }))
}

pub(super) fn rc_sign(j: Option<&J<'_>>) -> Result<Option<RcSignC>> {
    let Some(m) = obj_or_null(j)? else {
        return Ok(None);
    };
    if !exact(&m, &["pub", "t"]) {
        return Err(SHAPE);
    }
    let pub_key = hexv(m.get("pub"))?;
    if pub_key.len() != super::super::id::PUB_LEN_0101 {
        return Err(SHAPE);
    }
    let t = u16::from_be_bytes(hexn::<2>(m.get("t"))?);
    Ok(Some(RcSignC { t, pub_key }))
}

/// `chainsOn`：要是对象；里面的数按写法定（guard3，公链 12-12 08:42 R7，口径同 FORMAT 附录 A 第 8 步 chainsOn，guard3 改字以后在第 308–310 行）：只认不带负号、
/// 小数点、指数的 JSON 整数写法、而且放得进 32 位的，原样留成整数；`1E+2`、`1.0`、`-0`、负数、超过 32 位的一律换成 null
/// （App 写回用 JCS 只写整数；工具不读 chainsOn）。不经 [to_value]（它把 `-0`、负数、64 位整数都当整数），那边别处照旧。
pub(super) fn chains_on(j: Option<&J<'_>>) -> Result<Map<String, Value>> {
    match j.map(chains_value) {
        Some(Value::Object(m)) => Ok(m),
        _ => Err(SHAPE),
    }
}

/// chainsOn 里的一个值：数照上面的写法规矩（每一层都照这一条），串、布尔、null 照 [to_value]。
fn chains_value(j: &J<'_>) -> Value {
    match j {
        J::Num(raw) if raw.bytes().all(|c| c.is_ascii_digit()) => {
            raw.parse::<u32>().map_or(Value::Null, Value::from)
        }
        J::Num(_) => Value::Null,
        J::Arr(a) => Value::Array(a.iter().map(chains_value).collect()),
        J::Obj(m) => Value::Object(
            m.iter()
                .map(|(k, v)| (k.as_str().to_owned(), chains_value(v)))
                .collect(),
        ),
        J::Null | J::Bool(_) | J::Str(_) => to_value(j),
    }
}

/// `exports`：mnemonic / pqseed = {at, kind}；privkey = {address, at, kind, path}（路径是本环境的 EVM / Solana 路径或 `imported`，
/// 地址照那一族的写法）。条目不是对象 `shape`。
pub(super) fn exports(env: KeyEnv, j: Option<&J<'_>>) -> Result<Vec<ExportV3>> {
    let Some(J::Arr(v)) = j else {
        return Err(SHAPE);
    };
    if v.len() > MAX_EXPORTS {
        return Err(SHAPE);
    }
    v.iter()
        .map(|e| {
            let Value::Object(m) = to_value(e) else {
                return Err(SHAPE);
            };
            let at = dec(m.get("at"))?;
            let s = |k: &str| m.get(k).and_then(Value::as_str);
            match s("kind") {
                Some("mnemonic") if exact(&m, &["at", "kind"]) => Ok(ExportV3::Mnemonic { at }),
                Some("pqseed") if exact(&m, &["at", "kind"]) => Ok(ExportV3::PqSeed { at }),
                Some("privkey") if exact(&m, &["address", "at", "kind", "path"]) => {
                    let (path, addr) = (s("path").ok_or(SHAPE)?, s("address").ok_or(SHAPE)?);
                    let evm = path == "imported" || env.parse_evm_path(path).is_some();
                    let ok = if evm {
                        crate::account::address::parse_checksummed(addr).is_ok()
                    } else {
                        env.parse_sol_path(path).is_some()
                            && crate::sol::b58::address32(addr).is_ok()
                    };
                    if !ok {
                        return Err(SHAPE);
                    }
                    Ok(ExportV3::Privkey {
                        at,
                        path: path.to_owned(),
                        address: addr.to_owned(),
                    })
                }
                _ => Err(SHAPE),
            }
        })
        .collect()
}

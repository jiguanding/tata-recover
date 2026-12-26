//! 读备份文件头 v3（公链格式包第二部分 v3.1 1.2、1.7 读第 1 步；向量 `pq/backup-v3-1` 的 header 36 例照这个钉）。先后：
//!
//! 1. JSON 严格解（[super::sjson]：重复键、解不开、超过 16 层、BOM、孤立代理项、不是对象；数字只按语法）→ `shape`（排最前）；
//! 2. `v` = "3"，别的（含 "1"、"2"、没有）→ `version`（不兼容读，第二部分 1.8）；
//! 3. `env` = 打包环境 → `env`；
//! 4. 顶层正好 13 个键、每个子对象正好写出的那几个键、每个字段的写法 → `shape`：十六进制一律 `0x` + 小写（v3 不再先规整成小写）、
//!    十进制不带前导 0、`oprf.suite` 只收 ristretto255-SHA512、`mode` "1"、`keyVersion` 1–65535、`zk` 16 位小写、`rcLock.hpke` 只收
//!    "25722-1-2"、长度（backupId 16、salt 16、pkCommit / zSalt / lockFingerprint 32、pw.ct / rc.ct 48、rc.enc 1,120、nonce 12）；
//! 5. kdf 界（65,536 ≤ mKiB ≤ 262,144、3 ≤ t ≤ 8、p = 4）→ `params`；
//! 6. 同有同无 → `shape`。
//!
//! 错误的 reason 就是 stage 名（[super::stage]）。

use serde_json::{Map, Value};

use crate::error::{CoreError, Result, env as env_err, shape, version, weak};
use crate::hexs::unhex0x_lower_n;
use crate::seed::KeyEnv;

use super::super::xwing;
use super::header::{
    FORMAT, HeaderV3, KDF_ALG, KDF_P, KDF_VER, KdfV3, MAX_FILE, OPRF_MODE, OPRF_SUITE, OprfV3, V,
};
use super::sjson;

const SHAPE: CoreError = shape("shape");

const TOP: [&str; 13] = [
    "format",
    "v",
    "env",
    "backupId",
    "seq",
    "createdAt",
    "updatedAt",
    "kdf",
    "oprf",
    "rcLock",
    "pw",
    "rc",
    "payload",
];

/// 规范十进制（"0" 或不带前导 0）→ u64。
pub(super) fn dec(v: Option<&Value>) -> Result<u64> {
    dec_s(v.and_then(Value::as_str).ok_or(SHAPE)?)
}

/// 同 [dec]，直接给字符串。
pub(super) fn dec_s(s: &str) -> Result<u64> {
    let ok = !s.is_empty()
        && s.len() <= 20
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    if ok {
        s.parse().map_err(|_| SHAPE)
    } else {
        Err(SHAPE)
    }
}

/// `0x` + 小写、正好 N 字节。
pub(super) fn hexn<const N: usize>(v: Option<&Value>) -> Result<[u8; N]> {
    hexn_s(v.and_then(Value::as_str).ok_or(SHAPE)?)
}

/// 同 [hexn]，直接给字符串。
pub(super) fn hexn_s<const N: usize>(s: &str) -> Result<[u8; N]> {
    unhex0x_lower_n::<N>(s).map_err(|_| SHAPE)
}

/// `0x` + 小写、变长。
pub(super) fn hexv(v: Option<&Value>) -> Result<Vec<u8>> {
    let s = v.and_then(Value::as_str).ok_or(SHAPE)?;
    if !crate::hexs::is_lower_hex0x(s) {
        return Err(SHAPE);
    }
    crate::hexs::unhex0x(s).map_err(|_| SHAPE)
}

/// 正好这几个键的对象；null 回 None；别的回 Shape。
pub(super) fn exact<'a>(
    v: Option<&'a Value>,
    keys: &[&str],
) -> Result<Option<&'a Map<String, Value>>> {
    match v {
        Some(Value::Null) => Ok(None),
        Some(Value::Object(m))
            if m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k)) =>
        {
            Ok(Some(m))
        }
        _ => Err(SHAPE),
    }
}

fn is(v: Option<&Value>, want: &str) -> Result<()> {
    if v.and_then(Value::as_str) == Some(want) {
        Ok(())
    } else {
        Err(SHAPE)
    }
}

/// 读文件头。[expect] 是这个包的环境。
pub fn parse(text: &[u8], expect: KeyEnv) -> Result<HeaderV3> {
    if text.len() > MAX_FILE {
        return Err(SHAPE);
    }
    let raw = sjson::to_value(&sjson::parse(text).ok_or(SHAPE)?);
    let j = raw.as_object().ok_or(SHAPE)?;
    if j.get("v").and_then(Value::as_str) != Some(V) {
        return Err(version("version"));
    }
    let env = match j.get("env").and_then(Value::as_str) {
        Some("main") => Some(KeyEnv::Main),
        Some("test") => Some(KeyEnv::Test),
        _ => None,
    };
    if env != Some(expect) {
        return Err(env_err("env"));
    }
    let top = exact(Some(&raw), &TOP)?.ok_or(SHAPE)?;
    is(top.get("format"), FORMAT)?;
    let (kdf, p) = kdf(top.get("kdf"))?;
    let rc_lock_fp = match exact(top.get("rcLock"), &["hpke", "lockFingerprint"])? {
        None => None,
        Some(l) => {
            is(l.get("hpke"), xwing::SUITE)?;
            Some(hexn::<32>(l.get("lockFingerprint"))?)
        }
    };
    let pw = match exact(top.get("pw"), &["ct", "nonce"])? {
        None => None,
        Some(x) => Some((hexn::<12>(x.get("nonce"))?, hexn::<48>(x.get("ct"))?)),
    };
    let rc = match exact(top.get("rc"), &["ct", "enc"])? {
        None => None,
        Some(x) => Some((
            hexn::<{ xwing::ENC_LEN }>(x.get("enc"))?.to_vec(),
            hexn::<48>(x.get("ct"))?,
        )),
    };
    let pl = exact(top.get("payload"), &["ct", "nonce"])?.ok_or(SHAPE)?;
    let h = HeaderV3 {
        env: expect,
        backup_id: hexn::<16>(top.get("backupId"))?,
        seq: dec(top.get("seq")).and_then(|n| if n == 0 { Err(SHAPE) } else { Ok(n) })?,
        created_at: dec(top.get("createdAt"))?,
        updated_at: dec(top.get("updatedAt"))?,
        kdf,
        oprf: oprf(top.get("oprf"))?,
        rc_lock_fp,
        pw,
        rc,
        payload: (hexn::<12>(pl.get("nonce"))?, hexv(pl.get("ct"))?),
    };
    if h.payload.1.len() < 16 {
        return Err(SHAPE);
    }
    if let Some(k) = &h.kdf {
        k.bounded()?;
        if p != Some(KDF_P) {
            return Err(weak("params"));
        }
    }
    h.presence()?;
    Ok(h)
}

/// `kdf` 块（写法）；p 另回，界在 [parse] 末尾核。
fn kdf(v: Option<&Value>) -> Result<(Option<KdfV3>, Option<u32>)> {
    let Some(k) = exact(v, &["alg", "mKiB", "p", "salt", "t", "ver"])? else {
        return Ok((None, None));
    };
    is(k.get("alg"), KDF_ALG)?;
    is(k.get("ver"), KDF_VER)?;
    let u = |key: &str| dec(k.get(key)).and_then(|n| u32::try_from(n).map_err(|_| SHAPE));
    let out = KdfV3 {
        m_kib: u("mKiB")?,
        t: u("t")?,
        salt: hexn::<16>(k.get("salt"))?,
    };
    Ok((Some(out), Some(u("p")?)))
}

/// `oprf` 块（写法）。
fn oprf(v: Option<&Value>) -> Result<Option<OprfV3>> {
    let Some(o) = exact(
        v,
        &["keyVersion", "mode", "pkCommit", "suite", "zSalt", "zk"],
    )?
    else {
        return Ok(None);
    };
    is(o.get("suite"), OPRF_SUITE)?;
    is(o.get("mode"), OPRF_MODE)?;
    let kv = dec(o.get("keyVersion"))?;
    let key_version = u16::try_from(kv).ok().filter(|n| *n != 0).ok_or(SHAPE)?;
    let zk_s = o.get("zk").and_then(Value::as_str).ok_or(SHAPE)?;
    let zk = unhex0x_lower_n::<8>(&format!("0x{zk_s}")).map_err(|_| SHAPE)?;
    Ok(Some(OprfV3 {
        key_version,
        pk_commit: hexn::<32>(o.get("pkCommit"))?,
        z_salt: hexn::<32>(o.get("zSalt"))?,
        zk,
    }))
}

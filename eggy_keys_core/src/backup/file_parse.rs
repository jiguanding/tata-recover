//! 读备份文件（照 Dart `backupFileFromMap` 逐条核：形状、版本、环境、参数下限；比 Dart 多拒不认识的键）。

use serde_json::{Map, Value};

use crate::error::{Result, env as env_err, shape, version, weak};
use crate::hash::sha256;
use crate::hexs::{unhex0x, unhex0x_lower_n};
use crate::json::Strict;
use crate::seed::KeyEnv;

use super::file::{Argon2Params, MAX_FILE, OprfHeader, SeedBackupFile};

// ───────── 读文件 ─────────

fn int(v: Option<&Value>) -> Result<u64> {
    // Dart `_int`：十进制字符串、没有前导 0，int 放得下（< 2^63）。
    let s = v.and_then(Value::as_str).ok_or(shape("int"))?;
    let ok =
        s == "0" || (!s.is_empty() && !s.starts_with('0') && s.bytes().all(|c| c.is_ascii_digit()));
    if !ok {
        return Err(shape("int"));
    }
    s.parse::<i64>()
        .ok()
        .and_then(|n| u64::try_from(n).ok())
        .ok_or(shape("int"))
}

fn hexn<const N: usize>(v: Option<&Value>) -> Result<[u8; N]> {
    let s = v.and_then(Value::as_str).ok_or(shape("hex"))?;
    unhex0x_lower_n::<N>(s).map_err(|_| shape("hex"))
}

fn only_keys(m: &Map<String, Value>, keys: &[&str]) -> Result<()> {
    if m.keys().all(|k| keys.contains(&k.as_str())) {
        Ok(())
    } else {
        Err(shape("unknown key"))
    }
}

fn obj(v: Option<&Value>) -> Option<&Map<String, Value>> {
    v.and_then(Value::as_object)
}

/// 读文件：形状、版本、环境、参数下限都核（[expect] 是这个版本 App 的环境）。
pub fn parse(text: &[u8], expect: KeyEnv) -> Result<SeedBackupFile> {
    if text.len() > MAX_FILE {
        return Err(shape("file too large"));
    }
    let Strict(raw) = serde_json::from_slice(text).map_err(|_| shape("json"))?;
    let j = raw.as_object().ok_or(shape("not object"))?;
    if j.get("format").and_then(Value::as_str) != Some("eggy-seed") {
        return Err(shape("format"));
    }
    if j.get("v").and_then(Value::as_str) != Some("1") {
        return Err(version("v"));
    }
    let env = j
        .get("env")
        .and_then(Value::as_str)
        .and_then(|e| KeyEnv::from_wire(e).ok());
    if env != Some(expect) {
        return Err(env_err("env"));
    }
    only_keys(
        j,
        &[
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
        ],
    )?;
    let kdf = match obj(j.get("kdf")) {
        None => None,
        Some(k) => {
            if k.get("alg").and_then(Value::as_str) != Some("argon2id")
                || k.get("ver").and_then(Value::as_str) != Some("19")
            {
                return Err(weak("alg"));
            }
            only_keys(k, &["alg", "ver", "mKiB", "t", "p", "salt"])?;
            let p = Argon2Params {
                m_kib: u32::try_from(int(k.get("mKiB"))?).map_err(|_| shape("mKiB"))?,
                t: u32::try_from(int(k.get("t"))?).map_err(|_| shape("t"))?,
                p: u32::try_from(int(k.get("p"))?).map_err(|_| shape("p"))?,
                salt: hexn::<16>(k.get("salt"))?,
            };
            if !p.acceptable() {
                return Err(weak("argon2 floor"));
            }
            if !p.bounded() {
                return Err(shape("argon2 ceiling"));
            }
            Some(p)
        }
    };
    let oprf = match obj(j.get("oprf")) {
        None => None,
        Some(o) => {
            only_keys(o, &["suite", "mode", "keyVersion", "serverPub"])?;
            let pubs = o
                .get("serverPub")
                .and_then(Value::as_str)
                .ok_or(shape("serverPub"))?;
            if o.get("mode").and_then(Value::as_str) != Some("1") || !pubs.starts_with("0x") {
                return Err(shape("oprf"));
            }
            Some(OprfHeader {
                suite: o
                    .get("suite")
                    .and_then(Value::as_str)
                    .ok_or(shape("suite"))?
                    .to_owned(),
                key_version: int(o.get("keyVersion"))?.to_string(),
                server_pub: unhex0x(pubs).map_err(|_| shape("serverPub"))?,
            })
        }
    };
    let pw = match obj(j.get("pw")) {
        None => None,
        Some(p) => {
            only_keys(p, &["nonce", "ct"])?;
            Some((hexn::<12>(p.get("nonce"))?, hexn::<48>(p.get("ct"))?))
        }
    };
    let rc = match obj(j.get("rc")) {
        None => None,
        Some(p) => {
            only_keys(p, &["enc", "ct"])?;
            Some((hexn::<65>(p.get("enc"))?, hexn::<48>(p.get("ct"))?))
        }
    };
    let rc_lock = match obj(j.get("rcLock")) {
        None => None,
        Some(l) => {
            only_keys(l, &["lockFingerprint", "hpke"])?;
            let fp = hexn::<32>(l.get("lockFingerprint"))?;
            if l.get("hpke").and_then(Value::as_str) != Some("16-1-2") {
                return Err(shape("hpke"));
            }
            Some(fp)
        }
    };
    let payload = obj(j.get("payload")).ok_or(shape("payload"))?;
    only_keys(payload, &["nonce", "ct"])?;
    let ct_s = payload
        .get("ct")
        .and_then(Value::as_str)
        .ok_or(shape("payload ct"))?;
    if !ct_s.starts_with("0x") || ct_s.len() < 2 + 32 {
        return Err(shape("payload ct"));
    }
    let ct = unhex0x(ct_s).map_err(|_| shape("payload ct"))?;
    if (pw.is_none() && rc.is_none())
        || (kdf.is_none() != pw.is_none())
        || (oprf.is_some() && kdf.is_none())
        || (rc.is_none() != rc_lock.is_none())
    {
        return Err(shape("locks"));
    }
    Ok(SeedBackupFile {
        env: expect,
        backup_id: hexn::<16>(j.get("backupId"))?,
        seq: int(j.get("seq"))?,
        created_at: int(j.get("createdAt"))?,
        updated_at: int(j.get("updatedAt"))?,
        kdf,
        oprf,
        rc_lock_fingerprint: rc_lock,
        pw,
        rc,
        payload: (hexn::<12>(payload.get("nonce"))?, ct),
    })
}

/// 文件 → 哈希（体检比哈希）。
pub fn sha_of(text: &[u8]) -> [u8; 32] {
    sha256(&[text])
}

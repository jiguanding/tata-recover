//! 测试版钥匙标记（第 2 轮第二份；《首发钱包》自-19、自-27 ① ②、附 1 的 env）：**测试网钥匙和主网钥匙绝不混用**。
//! - 原生打包时钉死环境（iOS Info.plist 的 EggyKeyEnv / EggyRequireGen，安卓清单的 KEY_ENV / REQUIRE_GEN），往每个 Rust 请求里塞
//!   `buildEnv`、`requireGen`（Dart 给的不算，原生盖掉）。C 接口在进核心之前 [split] 出来（必须有），整次调用在 [scope] 里。
//! - 核心里凡是从输入解环境的地方（req.env、sealed.env、文件头的 env、chainId 9988 ↔ main / 9989 ↔ test、aud
//!   eggie-api:9988 ↔ main / eggie-api:9989 ↔ test、内容里的路径）都要等于 buildEnv，不等回 Env（[check]，接在
//!   [crate::seed::KeyEnv::from_wire] / `from_chain` 和 [crate::backup::content::decode] 里）。
//! - requireGen 为真（正式包、环境是 main）：解开的内容里没有 `gen`（Dart 时代 / 测试版生成的）回 14 Legacy。
//!
//! 核心自己的单元测试不进 [scope]（[current] 为 None，不核），C 接口那一层一律核（tests/env.rs）。

use core::cell::Cell;

use serde_json::Value;

use crate::error::{Result, bad_input, env as env_err};
use crate::seed::KeyEnv;

/// 这一代核心的生成方标记（content.rs 的 `gen`，公链 11-04 c3e14d3 定：`eggy-keys-core/<代数>`，代数只在前一代查出要区别对待的
/// 毛病时才加 1）。只在建钥匙、导入时写；重封照抄原来的。
pub const GEN: &str = "eggy-keys-core/1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Build {
    pub env: KeyEnv,
    pub require_gen: bool,
}

thread_local! {
    static CUR: Cell<Option<Build>> = const { Cell::new(None) };
}

#[must_use]
pub fn current() -> Option<Build> {
    CUR.with(Cell::get)
}

/// 照打包时的环境核：不等回 Env。
pub fn check(e: KeyEnv) -> Result<KeyEnv> {
    match current() {
        Some(b) if b.env != e => Err(env_err("build env")),
        _ => Ok(e),
    }
}

/// 在这次调用里生效（出来时恢复；panic 也恢复）。
pub fn scope<R>(b: Build, f: impl FnOnce() -> R) -> R {
    struct Reset(Option<Build>);
    impl Drop for Reset {
        fn drop(&mut self) {
            CUR.with(|c| c.set(self.0));
        }
    }
    let _r = Reset(CUR.with(|c| c.replace(Some(b))));
    f()
}

/// 整份请求的外层上限分三档（natfix1，docs/23 natfix1 节）：跟着核心那一路自己的外层 parse 走。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cap {
    /// 不带钱包状态的（device_req、mig、notice……）：[crate::json::MAX_JSON]（64 KiB）。
    Plain,
    /// 带整份钱包状态的（tx_*、wallet_*、dapp_*、addr_derive、key_view、codepush_gate、rp_*）：[crate::json::MAX_WALLET_JSON]（256 KiB）。
    Wallet,
    /// stmt_sign（odds1 起 stmt_check 改用 [Cap::StmtCheck]）：带 `bup` / `bupSession`（B 换新那一份带钱包状态）或 `sealed`（本机那份，natfix2 块三）的按 Wallet，别的照 Plain。
    Stmt,
    /// odds1：只给 stmt_check——顶层带 `bup` 的（换新出卡 / 开会话，带钥匙日志 1 整份）按 [crate::json::MAX_BUP_JSON]（bupcap2 起 1.25 MiB），别的同 [Cap::Stmt]。
    StmtCheck,
}

/// 从请求 JSON 里拿出 buildEnv、requireGen（必须有，原生塞的），剩下的照原样交给核心（结构体照旧 deny_unknown_fields）。上限按 [Cap::Plain]。
pub fn split(req: &[u8]) -> Result<(Build, Vec<u8>)> {
    split_cap(req, Cap::Plain)
}

/// 同 [split]，外层上限按 `cap`（量的是原生交来的原文字节，和以前一样）。
pub fn split_cap(req: &[u8], cap: Cap) -> Result<(Build, Vec<u8>)> {
    let max = match cap {
        Cap::Plain => crate::json::MAX_JSON,
        Cap::Wallet | Cap::Stmt => crate::json::MAX_WALLET_JSON,
        Cap::StmtCheck => crate::json::MAX_BUP_JSON,
    };
    let crate::json::Strict(v) = crate::json::parse_max(req, max)?;
    let Value::Object(mut m) = v else {
        return Err(bad_input("req"));
    };
    let bup = m.contains_key("bup") || m.contains_key("bupSession") || m.contains_key("sealed");
    let stmt = matches!(cap, Cap::Stmt | Cap::StmtCheck);
    if stmt && !bup && req.len() > crate::json::MAX_JSON {
        return Err(bad_input("json too large"));
    }
    // odds1：过 256 KiB 的只认顶层 `bup`（bupSession、sealed 照旧 256 KiB）。
    if cap == Cap::StmtCheck && !m.contains_key("bup") && req.len() > crate::json::MAX_WALLET_JSON {
        return Err(bad_input("json too large"));
    }
    let env = match m.remove("buildEnv") {
        Some(Value::String(s)) if s == "main" => KeyEnv::Main,
        Some(Value::String(s)) if s == "test" => KeyEnv::Test,
        _ => return Err(bad_input("buildEnv")),
    };
    let require_gen = match m.remove("requireGen") {
        Some(Value::Bool(b)) => b,
        _ => return Err(bad_input("requireGen")),
    };
    // 测试版的包不许要求生成方标记以外的东西：requireGen 只在 main 上有意义（test 包永远是 false）。
    if require_gen && env == KeyEnv::Test {
        return Err(bad_input("requireGen on test"));
    }
    // 打包环境是 main 的一律要求 gen（公链 11-04 c3e14d3：不按商店、不按平台分）；钉错了也开不起来。开旧内容用 9989 的构建。
    if !require_gen && env == KeyEnv::Main {
        return Err(env_err("main without requireGen"));
    }
    let rest = serde_json::to_vec(&Value::Object(m)).map_err(|_| bad_input("req"))?;
    Ok((Build { env, require_gen }, rest))
}

#[cfg(test)]
#[path = "build_tests_cap.rs"]
mod tests_cap; // natfix1：外层上限三档（odds1 加第四档 StmtCheck）

//! 错误：只有类别（稳定的数字码）和一句写死的原因，不带任何数据（秘密、地址、输入都不进错误）。

use core::fmt;

/// 错误类别。数字码是 C 接口的返回值，**只能加、不能改**（Swift / Kotlin / Dart 按它分支）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum Kind {
    /// 输入不对（JSON 坏了、字段缺了、长度不对、超出大小）。
    BadInput = 1,
    /// 策略不许签（类型码不在表里、path 不在白名单、该用占位符的给了具体值）。
    NotAllowed = 2,
    /// 锁打不开（密码 / 恢复码不对、文件被改过）。对应 Dart `BackupFormatError('locked')`。
    Locked = 3,
    /// 参数低于下限（Argon2id）。对应 `weak`。
    Weak = 4,
    /// 正式版 / 测试版的数据混了。对应 `env`。
    Env = 5,
    /// 不认识的版本（要升级 App）。对应 `version`。
    Version = 6,
    /// 形状不对（文件坏了）。对应 `shape`。
    Shape = 7,
    /// 解开的不是这个账户。对应 `address`。
    Address = 8,
    /// OPRF / DLEQ 证明验不过。
    Proof = 9,
    /// 会话编号不对、过期、用过了、种类不对。
    Session = 10,
    /// 系统随机数拿不到。
    Rng = 11,
    /// 启动自测没过（T13）：不许建钥匙。
    SelfTest = 12,
    /// 不该发生的内部错误。
    Internal = 13,
    /// 第 2 轮第二份：正式包（requireGen）解开的内容里没有生成方标记（Dart 时代 / 测试版生成的钥匙），正式版不能用、要新建。
    Legacy = 14,
}

impl Kind {
    /// C 接口返回的数字码。
    #[must_use]
    pub const fn code(self) -> i32 {
        self as i32
    }

    /// 和 Dart `BackupFormatError.reason` 对得上的那几种（别的是 None）。
    #[must_use]
    pub const fn backup_reason(self) -> Option<&'static str> {
        match self {
            Self::Version => Some("version"),
            Self::Env => Some("env"),
            Self::Weak => Some("weak"),
            Self::Shape => Some("shape"),
            Self::Locked => Some("locked"),
            Self::Address => Some("address"),
            _ => None,
        }
    }
}

/// 一个错误：类别 + 写死的原因（只给开发看，不显示给用户，不带数据）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CoreError {
    pub kind: Kind,
    pub reason: &'static str,
}

impl CoreError {
    #[must_use]
    pub const fn new(kind: Kind, reason: &'static str) -> Self {
        Self { kind, reason }
    }
}

impl fmt::Debug for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CoreError({:?}: {})", self.kind, self.reason)
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for CoreError {}

pub type Result<T> = core::result::Result<T, CoreError>;

macro_rules! ctor {
    ($($name:ident => $kind:ident),* $(,)?) => {
        $(
            #[must_use]
            pub const fn $name(reason: &'static str) -> CoreError {
                CoreError::new(Kind::$kind, reason)
            }
        )*
    };
}

ctor! {
    bad_input => BadInput,
    not_allowed => NotAllowed,
    locked => Locked,
    weak => Weak,
    env => Env,
    version => Version,
    shape => Shape,
    address => Address,
    proof => Proof,
    session => Session,
    rng => Rng,
    self_test => SelfTest,
    internal => Internal,
    legacy => Legacy,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable() {
        let all = [
            (Kind::BadInput, 1),
            (Kind::NotAllowed, 2),
            (Kind::Locked, 3),
            (Kind::Weak, 4),
            (Kind::Env, 5),
            (Kind::Version, 6),
            (Kind::Shape, 7),
            (Kind::Address, 8),
            (Kind::Proof, 9),
            (Kind::Session, 10),
            (Kind::Rng, 11),
            (Kind::SelfTest, 12),
            (Kind::Internal, 13),
            (Kind::Legacy, 14),
        ];
        for (k, c) in all {
            assert_eq!(k.code(), c);
        }
        assert_eq!(Kind::Locked.backup_reason(), Some("locked"));
        assert_eq!(Kind::Proof.backup_reason(), None);
    }
}

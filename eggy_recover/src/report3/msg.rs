//! Text added for v3 backups, in Chinese and English (the rest is in crate::msg). `{n}` is replaced by a number.

use crate::msg::Lang;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum M3 {
    Phrase,
    KeyTop,
    KeyHead,
    Key,
    PqSeed,
    Eggy,
    KeyDerived,
    Dropped,
}

#[must_use]
pub const fn t3(lang: Lang, m: M3) -> &'static str {
    match lang {
        Lang::Zh => zh(m),
        Lang::En => en(m),
    }
}

const fn zh(m: M3) -> &'static str {
    match m {
        M3::Phrase => "助记词（{n} 个词，按顺序）：",
        M3::KeyTop => {
            "!!! 下面是你的私钥和 pqSeed：谁拿到它们，谁就能拿走你的钱。\n\
             !!! 不要截图、不要拍照、不要发给任何人（Tata 的工作人员也不会向你要）。"
        }
        M3::KeyHead => {
            "这份备份是只导了私钥的钱包。下面两样都要抄下来：EVM 私钥（导进别的钱包用），和 pqSeed（EGGY 账户钥匙从它推；以后要回到同一个 Eggy ID，导入时连它一起给）。"
        }
        M3::Key => "EVM 私钥：",
        M3::PqSeed => "pqSeed（64 字节）：",
        M3::Eggy => "EGGY 账户（第 0 个和备份里记的）：",
        M3::KeyDerived => "私钥的 EVM 地址：",
        M3::Dropped => {
            "备份文件里另有 {n} 条地址记录对不上（写法错、重推对不上或重复），已略过；上面的助记词 / 私钥不受影响。"
        }
    }
}

const fn en(m: M3) -> &'static str {
    match m {
        M3::Phrase => "Recovery phrase ({n} words, in order):",
        M3::KeyTop => {
            "!!! Below are your private key and pqSeed. Anyone who has them can take your money.\n\
             !!! Do not screenshot them, photograph them, or send them to anyone (Tata staff will never ask for them)."
        }
        M3::KeyHead => {
            "This backup is of a wallet imported from a private key. Copy both items below: the EVM private key (to import \
             into another wallet) and the pqSeed (the EGGY account keys come from it; give it together with the key when \
             importing, to get back the same Eggy ID)."
        }
        M3::Key => "EVM private key:",
        M3::PqSeed => "pqSeed (64 bytes):",
        M3::Eggy => "EGGY accounts (index 0 and those recorded in the backup):",
        M3::KeyDerived => "EVM address of the private key:",
        M3::Dropped => {
            "{n} more address entries in the backup file did not match (wrong form, different when derived again, or \
             repeated) and were skipped; the phrase / key above is not affected."
        }
    }
}

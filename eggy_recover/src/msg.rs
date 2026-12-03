//! Text the tool prints, in Chinese and English. The language comes from `--lang`, otherwise from
//! LC_ALL / LC_MESSAGES / LANG (anything starting with `zh` is Chinese); nothing else is read from the environment.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    Zh,
    En,
}

impl Lang {
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "zh" | "zh-cn" | "zh_cn" | "cn" => Some(Self::Zh),
            "en" | "en-us" | "en_us" => Some(Self::En),
            _ => None,
        }
    }

    /// First non-empty of LC_ALL, LC_MESSAGES, LANG (POSIX order).
    #[must_use]
    pub fn from_locale(vals: [Option<String>; 3]) -> Self {
        let v = vals.into_iter().flatten().find(|s| !s.is_empty());
        match v {
            Some(s) if s.to_ascii_lowercase().starts_with("zh") => Self::Zh,
            _ => Self::En,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Msg {
    Usage,
    Prompt,
    NoHide,
    RcFilePerm,
    Opened,
    TestEnv,
    WarnTop,
    WarnBottom,
    Mnemonic,
    Derived,
    Listed,
    ListedMismatch,
    ListedUnknown,
    ListedDuplicate,
    NoGen,
    RcSignMismatch,
    RcLockMismatch,
    PasswordLockToo,
    File,
    NotTerminal,
    OutFail,
}

#[must_use]
pub fn t(lang: Lang, m: Msg) -> &'static str {
    match lang {
        Lang::Zh => zh(m),
        Lang::En => en(m),
    }
}

const fn zh(m: Msg) -> &'static str {
    match m {
        Msg::Usage => {
            "用法：tata-recover [选项] <备份文件>\n\n\
             用恢复码打开 Tata 钱包备份文件（eggy-backup-*.json），拿出助记词。全程离线，不联网。\n\n\
             选项：\n  \
             --rc-file <文件>  从文件读恢复码（文件权限应是 600）；不给就在终端里输入（不回显）\n  \
             --json            输出 JSON（给高级用户；助记词照样在里面）\n  \
             --lang zh|en      提示语言（默认跟系统的 LANG；Windows 上一般是英文）\n  \
             -h, --help        显示这段说明\n  \
             -V, --version     显示版本\n\n\
             输入恢复码时按 Ctrl+C 中断的话，终端可能不回显，输入 stty echo 回车恢复。"
        }
        Msg::Prompt => "请输入恢复码（28 位，输入时不显示），回车结束：",
        Msg::NoHide => {
            "注意：这个系统上没法隐藏输入，恢复码会显示在屏幕上。也可以用 --rc-file 从文件读。"
        }
        Msg::RcFilePerm => {
            "注意：恢复码文件别人也能读（权限不是 600）。用完请删掉，或者先 chmod 600。"
        }
        Msg::Opened => "备份已打开。",
        Msg::TestEnv => "这是测试环境的备份（测试网），里面不是真钱。",
        Msg::WarnTop => {
            "!!! 下面是你的助记词：谁拿到它，谁就能拿走你的钱。\n\
             !!! 不要截图、不要拍照、不要发给任何人（Tata 的工作人员也不会向你要）。"
        }
        Msg::WarnBottom => {
            "!!! 拿到以后马上把钱转到你自己掌控的新钱包，转完关掉这个窗口、清掉终端记录。"
        }
        Msg::Mnemonic => "助记词（12 个词，按顺序）：",
        Msg::Derived => "照助记词派生的地址（各链第 0 个）：",
        Msg::Listed => "备份文件里记的地址：",
        Msg::ListedMismatch => "对不上",
        Msg::ListedUnknown => "路径认不得",
        Msg::ListedDuplicate => "重复",
        Msg::NoGen => {
            "注意：这份备份没有生成方标记（早期版本写的），正式版 App 不认它；助记词照样拿出来了，请核对地址。"
        }
        Msg::RcSignMismatch => {
            "注意：备份内容里记的恢复码签名钥匙和这个恢复码对不上，App 会拒绝这份文件；请仔细核对上面的地址是不是你的。"
        }
        Msg::RcLockMismatch => {
            "注意：备份内容里记的恢复锁公钥和这个恢复码对不上（或者没记），App 会拒绝这份文件。里面可能是这份备份的旧版内容，地址列表可能少了后来加的地址：导进钱包以后，请多派生几个地址看看有没有钱。"
        }
        Msg::PasswordLockToo => "这份备份另外还有备份密码锁（要 Tata 服务器，本工具不用它）。",
        Msg::File => "文件",
        Msg::NotTerminal => {
            "助记词只打到屏幕上：现在的输出不是终端（被重定向到文件或管道），所以没有打开。确实要这样（比如写脚本），请加 --json。"
        }
        Msg::OutFail => "输出写不出去（终端关了或磁盘满了），助记词没有完整显示，请重试。",
    }
}

const fn en(m: Msg) -> &'static str {
    match m {
        Msg::Usage => {
            "Usage: tata-recover [options] <backup-file>\n\n\
             Opens a Tata wallet backup file (eggy-backup-*.json) with its recovery code and shows the\n\
             recovery phrase. Works fully offline; it never connects to the network.\n\n\
             Options:\n  \
             --rc-file <file>  read the recovery code from a file (should be chmod 600); otherwise it is\n                    \
             typed in the terminal without echo\n  \
             --json            print JSON (for advanced users; it contains the recovery phrase)\n  \
             --lang zh|en      language of the messages (default: LANG; usually English on Windows)\n  \
             -h, --help        show this help\n  \
             -V, --version     show the version\n\n\
             If you press Ctrl+C while typing the code, the terminal may stop echoing; type stty echo and Enter."
        }
        Msg::Prompt => {
            "Enter the recovery code (28 characters, hidden while typing), then press Enter: "
        }
        Msg::NoHide => {
            "Note: input cannot be hidden on this system; the code will be visible. You can use --rc-file instead."
        }
        Msg::RcFilePerm => {
            "Note: the recovery code file is readable by others (mode is not 600). Delete it after use, or chmod 600 it."
        }
        Msg::Opened => "Backup opened.",
        Msg::TestEnv => "This is a test-environment backup (testnet); it does not hold real money.",
        Msg::WarnTop => {
            "!!! Below is your recovery phrase. Anyone who has it can take your money.\n\
             !!! Do not screenshot it, photograph it, or send it to anyone (Tata staff will never ask for it)."
        }
        Msg::WarnBottom => {
            "!!! Move your funds to a new wallet you control right away, then close this window and clear the terminal history."
        }
        Msg::Mnemonic => "Recovery phrase (12 words, in order):",
        Msg::Derived => "Addresses derived from the phrase (index 0 on each chain):",
        Msg::Listed => "Addresses recorded in the backup file:",
        Msg::ListedMismatch => "MISMATCH",
        Msg::ListedUnknown => "unknown path",
        Msg::ListedDuplicate => "duplicate",
        Msg::NoGen => {
            "Note: this backup has no generator mark (written by an early version); the release app refuses it. The phrase was still recovered; check the addresses."
        }
        Msg::RcSignMismatch => {
            "Note: the recovery signing key recorded in the backup does not match this code, so the app would refuse the file. Check carefully that the addresses above are yours."
        }
        Msg::RcLockMismatch => {
            "Note: the recovery-lock key recorded in the backup does not match this code (or is missing), so the app would refuse the file. It may hold an older version of this backup, and its address list may miss addresses added later: after importing the phrase into a wallet, derive a few more addresses to check for funds."
        }
        Msg::PasswordLockToo => {
            "This backup also has a backup-password lock (needs the Tata server; this tool does not use it)."
        }
        Msg::File => "File",
        Msg::NotTerminal => {
            "The recovery phrase is only printed to a screen, and the output is not a terminal (it is redirected to a file or a pipe), so nothing was opened. If you really mean it (for a script), add --json."
        }
        Msg::OutFail => {
            "The output could not be written (terminal closed or disk full); the phrase was not shown completely. Try again."
        }
    }
}

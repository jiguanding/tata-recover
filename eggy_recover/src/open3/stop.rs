//! Why a v3 open stopped: every [Fail] of the earlier versions (same codes, same messages), plus the two kinds of
//! `unsupported-header` that the format version itself gives (0.2 reads only `v` "3", FORMAT.md section 1), and a
//! `not-backup` whose message also names a byte-order mark at the start of the file (guard3) or a file saved as UTF-16
//! (guard4): same code, same exit code, same `--json` stdout; only the message on stderr says one more thing.

use crate::fail::Fail;
use crate::msg::Lang;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// One of the earlier failures (`io`, `too-large`, `not-backup`, `env`, the code, `wrong-code`, `damaged`, ...).
    Was(Fail),
    /// Code `unsupported-header`: the header is `v` "1" or "2", the format before EGGY's post-quantum keys. Opened by
    /// the earlier tool (0.1.x), which stays available on the release page.
    OldFormat,
    /// Code `unsupported-header`: any other `v` (a newer format): get the latest tool.
    NewFormat,
    /// Code `not-backup` (exit 2, like `Was(Fail::NotBackup)`): the file starts with a UTF-8 byte-order mark (U+FEFF),
    /// which FORMAT.md section 1 does not accept; the message says so, since an editor that saved the file may add it.
    NotBackupBom,
    /// Code `not-backup` (exit 2, like `Was(Fail::NotBackup)`): the header cannot be read and the file starts with
    /// FF FE or FE FF, a file saved as UTF-16 (Windows Notepad's "Unicode"); the message says so.
    NotBackupUtf16,
}

impl From<Fail> for Stop {
    fn from(f: Fail) -> Self {
        Self::Was(f)
    }
}

impl Stop {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Was(f) => f.code(),
            Self::OldFormat | Self::NewFormat => "unsupported-header",
            Self::NotBackupBom | Self::NotBackupUtf16 => Fail::NotBackup.code(),
        }
    }

    #[must_use]
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Was(f) => f.exit_code(),
            Self::OldFormat | Self::NewFormat => 2,
            Self::NotBackupBom | Self::NotBackupUtf16 => Fail::NotBackup.exit_code(),
        }
    }

    #[must_use]
    pub const fn text(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (Self::Was(f), _) => f.text(lang),
            (Self::NewFormat, _) => Fail::Version.text(lang),
            (Self::OldFormat, Lang::Zh) => {
                "这份备份是旧格式（文件头 v1 / v2）写的。这一版工具（0.2 起）只开抗量子的 v3 备份；旧格式请用旧版工具 tata-recover 0.1.x 打开（发布页上一直能下载），用法一样。"
            }
            (Self::OldFormat, Lang::En) => {
                "This backup is in the earlier format (header v1 / v2). This tool (0.2 and later) opens only post-quantum v3 backups; open earlier ones with the earlier tool, tata-recover 0.1.x (always available on the release page), used the same way."
            }
            // The first line is Fail::NotBackup's message word for word (a test checks it).
            (Self::NotBackupBom, Lang::Zh) => concat!(
                "这不是 Tata 备份文件，或者文件不完整、被截断了。请用 eggy-backup-*.json 原文件再试。",
                "\n",
                "文件开头多了一个看不见的 BOM 标记（U+FEFF），常见于用记事本之类的编辑器另存过。请用 App 存下的原文件再试，或者去掉文件开头这个标记。"
            ),
            (Self::NotBackupBom, Lang::En) => concat!(
                "This is not a Tata backup file, or it is incomplete or cut short. Try again with the original eggy-backup-*.json file.",
                "\n",
                "The file starts with an invisible byte-order mark (U+FEFF), which some editors add when they save a file. Try again with the original file the app saved, or remove that mark from the start of the file."
            ),
            // The same first line; the second is the chain's guard4 review (readings 8, should 7) word for word.
            (Self::NotBackupUtf16, Lang::Zh) => concat!(
                "这不是 Tata 备份文件，或者文件不完整、被截断了。请用 eggy-backup-*.json 原文件再试。",
                "\n",
                "文件被另存成了 UTF-16（开头是 FF FE 或 FE FF），常见于记事本选了「Unicode」编码。请用 App 存下的原文件再试，或者另存为不带 BOM 的 UTF-8。"
            ),
            (Self::NotBackupUtf16, Lang::En) => concat!(
                "This is not a Tata backup file, or it is incomplete or cut short. Try again with the original eggy-backup-*.json file.",
                "\n",
                "The file was saved as UTF-16 (it starts with FF FE or FE FF), which some editors do when \"Unicode\" is chosen. Try again with the original file the app saved, or save it as UTF-8 without a byte-order mark."
            ),
        }
    }
}

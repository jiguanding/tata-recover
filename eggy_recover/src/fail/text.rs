//! The messages of [Fail] in both languages (moved out of fail.rs in opentool-3 so that file does not grow).

use super::Fail;

pub(super) const fn zh(f: Fail) -> &'static str {
    match f {
        Fail::Io => "读不了备份文件（路径对吗？有权限吗？）。",
        Fail::IoCode => "读不了恢复码（--rc-file 给的文件路径对吗？有权限吗？）。",
        Fail::TooLarge => "文件太大，不是 Tata 备份文件（备份文件不超过 64 KiB）。",
        Fail::NotBackup => {
            "这不是 Tata 备份文件，或者文件不完整、被截断了。请用 eggy-backup-*.json 原文件再试。"
        }
        Fail::Version => "这份备份是更新的格式版本写的，这个版本的工具不认。请下载最新版工具。",
        Fail::Env => "备份文件里的环境不认识（只认 main、test）。",
        Fail::UnsupportedHeader => {
            "这份备份的密码锁参数这个版本的工具不认，可能是更新版本的 App 写的。请下载最新版工具再试。"
        }
        Fail::HeaderBelowFloor => {
            "这份备份文件头里的密码锁参数不在 App 会写的范围内（低于下限，或 p 不是 4），哪个版本的 App 都写不出来：文件头被改过或坏了。请换一份备份副本再试。"
        }
        Fail::HeaderOldArgon2 => {
            "这份备份文件头里的密码锁写的是比 App 用的更老的 Argon2 版本，哪个版本的 App 都写不出来：文件头被改过或坏了。请换一份备份副本再试。"
        }
        Fail::NoCodeLock => {
            "这份备份没有设恢复码，只有备份密码锁；备份密码锁要 Tata 服务器才能开，本工具开不了。请在 App 里打开，或在 App 里设一个恢复码再备份。"
        }
        Fail::CodeShort => "恢复码不够 28 位，请检查有没有漏抄。",
        Fail::CodeChar => "恢复码里有不认识的字符（恢复码只有数字和字母，不含 U）。",
        Fail::CodeTypo => "恢复码校验不对，可能有一位抄错了，请逐位核对。",
        Fail::WrongCode => "恢复码不是这份备份的（可能是别的备份的恢复码，或者已经换过恢复码）。",
        Fail::Damaged => {
            "恢复码对上了，但文件内容打不开：文件被改过或损坏了；也可能是更新版本的 App 写的，请先下载最新版工具再试。"
        }
        Fail::ContentVersion => "备份内容是更新的版本写的，这个版本的工具不认。请下载最新版工具。",
        Fail::ContentMismatch => "备份内容里的地址和助记词对不上，文件被改过，不要使用。",
        Fail::Internal => {
            "工具本身出错了（不是你的备份坏了）。请从发布页重新下载、核对签名；还不行请带上工具版本反馈。"
        }
    }
}

pub(super) const fn en(f: Fail) -> &'static str {
    match f {
        Fail::Io => "Cannot read the backup file (is the path right? do you have permission?).",
        Fail::IoCode => {
            "Cannot read the recovery code (is the --rc-file path right? do you have permission?)."
        }
        Fail::TooLarge => "The file is too large to be a Tata backup (backups are at most 64 KiB).",
        Fail::NotBackup => {
            "This is not a Tata backup file, or it is incomplete or cut short. Try again with the original eggy-backup-*.json file."
        }
        Fail::Version => {
            "This backup was written by a newer format version that this tool does not know. Please get the latest tool."
        }
        Fail::Env => {
            "The environment in the backup file is unknown (only main and test are accepted)."
        }
        Fail::UnsupportedHeader => {
            "This tool version does not know the password-lock settings in this backup; a newer app may have written it. Please get the latest tool and try again."
        }
        Fail::HeaderBelowFloor => {
            "The password-lock settings in this backup's header are outside the range the app writes (below the floor, or p is not 4); no app version writes them: the header was changed or damaged. Try another copy of the backup."
        }
        Fail::HeaderOldArgon2 => {
            "The password-lock settings in this backup's header name an older Argon2 version than the app uses; no app version writes that: the header was changed or damaged. Try another copy of the backup."
        }
        Fail::NoCodeLock => {
            "This backup has no recovery code, only a backup-password lock. The password lock needs the Tata server, so this tool cannot open it. Open it in the app, or set a recovery code in the app and back up again."
        }
        Fail::CodeShort => {
            "The recovery code is shorter than 28 characters; check for missing characters."
        }
        Fail::CodeChar => {
            "The recovery code has a character it cannot contain (only digits and letters, no U)."
        }
        Fail::CodeTypo => {
            "The recovery code does not pass its check; one character is probably wrong. Compare it character by character."
        }
        Fail::WrongCode => {
            "This recovery code does not belong to this backup (it may be for another backup, or the code was changed)."
        }
        Fail::Damaged => {
            "The recovery code matched, but the contents do not open: the file was changed or damaged, or a newer app wrote it (get the latest tool and try again)."
        }
        Fail::ContentVersion => {
            "The backup contents use a newer version that this tool does not know. Please get the latest tool."
        }
        Fail::ContentMismatch => {
            "The address inside the backup does not match its phrase; the file was changed. Do not use it."
        }
        Fail::Internal => {
            "The tool itself is broken (your backup is not the problem). Download it again from the release page and check \
             its signature; if that does not help, report it with the tool version."
        }
    }
}

//! Command-line arguments (hand-written: no argument-parsing crate). Arguments are taken as `OsString`, so a path that is not
//! valid UTF-8 (for example a GBK directory name on Linux) is kept as it is instead of panicking.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::msg::Lang;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cmd {
    Help,
    Version,
    Open(Opts),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opts {
    pub file: PathBuf,
    pub rc_file: Option<PathBuf>,
    pub json: bool,
}

/// Parsed arguments; `lang` is set when `--lang` was given (even for help / errors).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub lang: Option<Lang>,
    pub cmd: Result<Cmd, String>,
}

#[must_use]
pub fn parse<I: IntoIterator<Item = OsString>>(args: I) -> Parsed {
    let mut lang = None;
    let mut file = None;
    let mut rc_file = None;
    let mut json = false;
    let mut help = false;
    let mut version = false;
    let mut err: Option<String> = None;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        // Options are ASCII; anything that is not valid UTF-8 can only be the file name.
        match a.to_str().unwrap_or("") {
            "-h" | "--help" => help = true,
            "-V" | "--version" => version = true,
            "--json" => json = true,
            "--rc-file" => match it.next() {
                Some(p) if rc_file.is_none() => rc_file = Some(PathBuf::from(p)),
                Some(_) => err = err.or(Some("--rc-file given twice".into())),
                None => err = err.or(Some("--rc-file needs a path".into())),
            },
            "--lang" => match it
                .next()
                .as_deref()
                .and_then(|v| v.to_str())
                .and_then(Lang::parse)
            {
                Some(l) => lang = Some(l),
                None => err = err.or(Some("--lang takes zh or en".into())),
            },
            s if s.starts_with('-') && s.len() > 1 => {
                err = err.or(Some(format!("unknown option {s}")));
            }
            _ if file.is_none() => file = Some(PathBuf::from(a)),
            _ => err = err.or(Some("only one backup file".into())),
        }
    }
    let cmd = if help {
        Ok(Cmd::Help)
    } else if version {
        Ok(Cmd::Version)
    } else if let Some(e) = err {
        Err(e)
    } else {
        match file {
            Some(file) => Ok(Cmd::Open(Opts {
                file,
                rc_file,
                json,
            })),
            None => Err("missing backup file".into()),
        }
    };
    Parsed { lang, cmd }
}

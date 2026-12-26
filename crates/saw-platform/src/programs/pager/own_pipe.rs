//! Hands text to a pager on the pipe it is started with, the program named by the absolute path
//! found for it and started without a shell.

use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use saw_utils::shell_words::quote_keeping_words;

use crate::env::Environment;
use crate::own_search_path::for_lookups;
use crate::programs::on_path::resolved;
use crate::programs::one_at_a_time::starting;

/// Start the pager the command names, write the text to it, and tell whether it ended with status 0.
pub(super) fn shown(command: &str, text: &str, environment: &Environment) -> io::Result<bool> {
    let environment = &for_lookups(environment);
    let words = quote_keeping_words(command).filter(|words| !words.is_empty()).ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
    let program = resolved(Path::new(words[0].trim_matches('"')), environment)?;
    let starting = starting();
    let mut pager = Command::new(program).args(&words[1..]).env_clear().envs(environment.os_variables()).stdin(Stdio::piped()).spawn()?;
    drop(starting);
    if let Some(mut pipe) = pager.stdin.take() {
        let _ = pipe.write_all(text.replace('\n', "\r\n").as_bytes());
    }
    Ok(pager.wait()?.code() == Some(0))
}

//! Pages the terminal report through the operator's pager. A report that fits the screen, or one
//! the pager did not take, goes straight to standard output.

use std::fmt;
use std::io::{self, Write};

use saw_platform::env::{Environment, PAGER};
use saw_platform::programs::pager::Pager;
use saw_platform::terminal::lines;
use saw_ui::paging::{fits_the_screen, pager_command};

/// What paging the terminal report reads: the environment that names the pager and the screen's height.
#[derive(Clone, Copy)]
pub struct Paging<'a> {
    /// The environment PAGER and the terminal's height are read from.
    pub environment: &'a Environment,
    /// The program that shows the report.
    pub pager: &'a dyn Pager,
}

impl fmt::Debug for Paging<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Paging").field("command", &named_pager_command(self.environment)).finish_non_exhaustive()
    }
}

/// Name the pager command from PAGER as `get` reads it.
fn named_pager_command(environment: &Environment) -> String {
    pager_command(environment.get(PAGER))
}

/// Show the text through the pager when it is taller than the terminal, else write it out.
pub fn page(text: &str, paging: &Paging, out: &mut dyn Write) -> io::Result<()> {
    if text.is_empty() {
        return Ok(());
    }
    if fits_the_screen(text, lines(paging.environment)) {
        out.write_all(text.as_bytes())?;
        return out.flush();
    }
    out.flush()?;
    if paging.pager.took(&named_pager_command(paging.environment), text) {
        return Ok(());
    }
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        written => written,
    }
}

//! Hands a finished text to the operator's pager program and tells whether the pager took it.

mod interrupt;
#[cfg(windows)]
mod own_pipe;
#[cfg(unix)]
mod read_back;

use saw_utils::quoted_words::quote_keeping_words;
use saw_utils::shell_words::{Splitting, split};

use crate::env::Environment;
use crate::programs::started_environment::off_the_working_folder;
use crate::search_paths::SearchRules;

/// The pager saw starts when PAGER names none.
pub const DEFAULT_PAGER: &str = "less -R";
const SHELL_COULD_NOT_RUN_IT: [i32; 2] = [126, 127];
const SHELL_STATUS_OF_A_KILLED_CHILD_ABOVE: i32 = 128;

/// Shows a finished text through a pager program.
pub trait Pager {
    /// Hand text to the pager a command names, telling whether the pager took it.
    fn took(&self, command: &str, text: &str) -> bool;
}

/// The operator's own pager, started with saw's environment, its search settings kept off the working folder.
pub struct SystemPager {
    environment: Environment,
    rules: SearchRules,
}

impl SystemPager {
    /// Build the pager for saw's environment and the rules its search settings are kept by.
    pub fn new(environment: &Environment, rules: SearchRules) -> SystemPager {
        SystemPager { environment: environment.clone(), rules }
    }
}

impl Pager for SystemPager {
    fn took(&self, command: &str, text: &str) -> bool {
        if !names_a_program(command, cfg!(windows)) {
            return false;
        }
        let environment = Environment::from_os_variables(off_the_working_folder(&self.environment, &self.rules));
        let _ignored = interrupt::Ignored::start();
        #[cfg(unix)]
        let shown = read_back::shown(command, text.as_bytes(), environment.os_variables());
        #[cfg(windows)]
        let shown = own_pipe::shown(command, text, &environment);
        shown.unwrap_or(false)
    }
}

/// Tell whether a pager command splits into words, as `shlex` splits it, and names at least one.
pub fn names_a_program(command: &str, windows: bool) -> bool {
    if windows {
        return quote_keeping_words(command).is_some_and(|words| !words.is_empty());
    }
    split(command, Splitting { operators: false, comments: false }).is_ok_and(|words| !words.is_empty())
}

/// Judge whether an ended pager took the text, from its exit code, none for a signal, and its pipe.
pub fn pager_took_it(code: Option<i32>, went_in: usize, left_unread: usize) -> bool {
    let Some(code) = code else { return false };
    !(code < 0 || code > SHELL_STATUS_OF_A_KILLED_CHILD_ABOVE || SHELL_COULD_NOT_RUN_IT.contains(&code) || left_unread == went_in)
}

//! Names the programs a stand-in hands a command over to, for a stand-in one of them starts in turn.

pub mod kept_by_process;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;

use saw_platform::search_paths::os_variable;

use crate::program::{entries, is_a_script};

/// The variable that holds the programs handed over to, one after the other.
pub const HANDED_OVER_TO: &str = "SAW_GOVERN_HANDED_OVER_TO";

/// What stands between two programs of the list, in no usual name of a folder.
const BETWEEN: char = '\n';

/// How often a script runs again below itself before another program of its name takes its place, where a built program ran in between or it lost its variables.
const RUNS_BEFORE_ANOTHER: usize = 5;

/// How often any program runs again below itself, the real git in its hooks too.
const MOST_RUNS: usize = 50;

/// What the programs handed over to above this process say of one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameBack {
    /// It can run.
    No,
    /// It ran often below itself. Another program of its name goes first.
    Often,
    /// It only ran the stand-in again.
    Certainly,
}

/// The programs handed over to above this process, the nearest last.
struct Above {
    programs: Vec<OsString>,
    /// Whether the variable came through every process in between.
    passed_on: bool,
}

/// List the programs the variable names, else those kept for a process that lost it.
fn above(inherited: &BTreeMap<OsString, OsString>) -> Above {
    let listed = os_variable(inherited, HANDED_OVER_TO).filter(|listed| !listed.is_empty()).map(|listed| listed.to_os_string());
    let passed_on = listed.is_some();
    let listed = listed.or_else(|| kept_by_process::kept(inherited)).unwrap_or_default();
    Above { programs: entries(&listed, BETWEEN).into_iter().filter(|program| !program.is_empty()).collect(), passed_on }
}

impl Above {
    fn say_of(&self, program: &Path) -> CameBack {
        let times = self.programs.iter().filter(|handed| Path::new(handed) == program).count();
        if times == 0 {
            return CameBack::No;
        }
        let by_scripts_only = || self.programs.iter().rev().take_while(|handed| is_a_script(Path::new(handed))).any(|handed| Path::new(handed) == program);
        if times >= MOST_RUNS || self.passed_on && by_scripts_only() {
            CameBack::Certainly
        } else if times >= RUNS_BEFORE_ANOTHER && is_a_script(program) {
            CameBack::Often
        } else {
            CameBack::No
        }
    }
}

/// Tell whether a program came back to a stand-in it was started by.
pub fn came_back(program: &Path, inherited: &BTreeMap<OsString, OsString>) -> CameBack {
    above(inherited).say_of(program)
}

/// Name the last program handed over to that came back, none when none did.
pub fn last_that_came_back(inherited: &BTreeMap<OsString, OsString>) -> Option<OsString> {
    let above = above(inherited);
    above.programs.iter().rev().find(|program| above.say_of(Path::new(program)) != CameBack::No).cloned()
}

/// Give what the variable holds for a program about to start.
pub fn handing_over_to(program: &Path, inherited: &BTreeMap<OsString, OsString>) -> OsString {
    let programs: Vec<OsString> = above(inherited).programs.into_iter().chain([program.as_os_str().to_os_string()]).collect();
    programs.join(BETWEEN.to_string().as_ref())
}

/// Give what the variable holds for a program saw itself starts, none when it stays unchanged: a built one with nothing above it.
pub fn handing_over_from_saw(program: &Path, inherited: &BTreeMap<OsString, OsString>) -> Option<OsString> {
    (is_a_script(program) || !above(inherited).programs.is_empty()).then(|| handing_over_to(program, inherited))
}

//! `saw harden`: the command line it accepts, and its run.

pub mod agent_rules;
pub mod editor_rules;
pub mod git_hooks;
#[cfg(unix)]
pub mod kit_rules;
#[cfg(unix)]
pub mod live_code;
pub mod own_command;
pub mod steps;
#[cfg(unix)]
pub mod this_machine;
pub mod watch_schedule;
pub mod watcher_acknowledgement;

use std::io::Write;

use saw_act::editor_controls::give_back;
use saw_model::editor_controls::EditorsTakenBack;
use saw_platform::env::Environment;
use saw_platform::sandbox::stores::Stores;
use saw_present::harden::{editors_given_back_report, harden_working_label, IDE_WITHOUT_TAKE_BACK};
use saw_present::live_output::environment_asked;
use saw_ui::live_output::{live_output_on, show_spinner_while, LiveOutputAsked, Typewriter};
use saw_utils::local_time::Now;

use crate::arguments::{Command, Opt, Parsed};
use crate::commands::shared_options;

const IDE_ALONE: u8 = 2;
#[cfg(unix)]
const DID_NOT_COMPLETE: u8 = 4;

/// What a `saw harden` run needs from the program that starts it.
pub struct HardenRun<'a> {
    /// The environment the run reads saw's folders and the editors' from.
    pub environment: &'a Environment,
    /// The time the run started, which names what it moves aside.
    pub now: Now,
    pub output_is_terminal: bool,
    pub error_is_terminal: bool,
}

/// Return the `harden` command.
pub fn command() -> Command {
    Command {
        name: "harden",
        help: Some("put saw's controls in place on this machine"),
        description: "Create host-level controls on this machine. It never touches a project's dependency tree. A write is reported as in place only after it is read back; an unverifiable write is unknown, never success. It does not claim that one control protects anything else.",
        examples: &[
            ("saw harden", "create the controls, then read them back"),
            ("sudo saw harden", "the same, reaching what needs privilege"),
            ("saw harden --take-back", "remove the controls it placed"),
            ("saw harden --take-back --ide", "give back only the editor controls"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::flag(&["--take-back"], "take_back", "remove the controls this command placed, and nothing else"),
            Opt::flag(&["--ide"], "ide", "with --take-back: give back only the editor controls; `saw watch` leaves them until you run `saw harden` again"),
        ],
        ..Command::default()
    }
}

/// Run a `saw harden` command line and give its exit status, none where it is not built yet.
pub fn run(parsed: &Parsed, needs: &HardenRun, out: &mut dyn Write, err: &mut (dyn Write + Send)) -> Option<u8> {
    let (take_back, ide) = (parsed.flag("take_back"), parsed.flag("ide"));
    let asked = LiveOutputAsked { on: parsed.flag("force_stream"), off: parsed.flag("no_stream") };
    let live = |on_a_terminal| live_output_on(asked, environment_asked(needs.environment), on_a_terminal);
    if ide && !take_back {
        let _ = Typewriter::new(out, live(needs.output_is_terminal)).report(IDE_WITHOUT_TAKE_BACK);
        return Some(IDE_ALONE);
    }
    if !(take_back && ide) {
        return run_on_this_machine(take_back, needs, out, err, &live);
    }
    let stores = Stores::new(needs.environment);
    let back = show_spinner_while(harden_working_label(take_back), err, live(needs.error_is_terminal), || give_back(&stores)).ok();
    let _ = Typewriter::new(out, live(needs.output_is_terminal)).report(&editors_given_back_report(back.as_ref()));
    Some(EditorsTakenBack::given_back_status(back.as_ref()))
}

/// Put the controls in place on this machine, or take them back, and report it.
#[cfg(unix)]
fn run_on_this_machine(take_back: bool, needs: &HardenRun, out: &mut dyn Write, err: &mut (dyn Write + Send), live: &dyn Fn(bool) -> bool) -> Option<u8> {
    use saw_model::harden::{CONTROLS_INCOMPLETE, IN_PLACE};
    use saw_platform::host_denial::HostRights;

    let shared = saw_platform::watch::record::shared_folder(needs.environment);
    let counted = if take_back { None } else { watcher_acknowledgement::watcher_counted(&shared) };
    let rights = HostRights::of_this_process(needs.environment);
    let machine = this_machine::ThisMachine::new(needs.environment, &rights, &needs.now);
    let done = show_spinner_while(harden_working_label(take_back), err, live(needs.error_is_terminal), || {
        if take_back { Ok(steps::take_back(&machine)) } else { steps::put_in_place(&machine) }
    });
    match done {
        Ok((status, text)) => {
            let mut typewriter = Typewriter::new(out, live(needs.output_is_terminal));
            let _ = typewriter.report(&text);
            if !take_back
                && matches!(status, IN_PLACE | CONTROLS_INCOMPLETE)
                && let Some(line) = watcher_acknowledgement::acknowledge_the_watcher(counted.as_ref(), &shared)
            {
                let _ = typewriter.report(line);
            }
            Some(status)
        }
        Err(stopped) => {
            let _ = writeln!(err, "saw harden: the command did not complete. {}", stopped.0);
            Some(DID_NOT_COMPLETE)
        }
    }
}

/// Leave the host controls to a later build where saw cannot hold folders yet.
#[cfg(not(unix))]
fn run_on_this_machine(_take_back: bool, _needs: &HardenRun, _out: &mut dyn Write, _err: &mut (dyn Write + Send), _live: &dyn Fn(bool) -> bool) -> Option<u8> {
    None
}

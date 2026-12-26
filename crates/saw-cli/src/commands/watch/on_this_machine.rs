//! Runs `saw watch run` on this machine: the pass over what is running, the teller, and the
//! `saw harden` step, until stopped.

use std::collections::BTreeSet;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::time::Duration;

use saw_act::agent_approvals;
use saw_act::editor_controls;
use saw_act::live_code_stop::ThisMachine;
use saw_domains::host::live_code::LiveCodeFinder;
use saw_domains::host::seen_running::seen_running_path;
use saw_platform::clock;
use saw_platform::env::Environment;
use saw_platform::processes::own::account_saw_acts_for;
use saw_platform::processes::hold::raise_open_file_limit;
use saw_platform::processes::look_holding;
use saw_platform::programs::notifications::platform_notifier;
use saw_platform::programs::own_program::OwnProgram;
use saw_platform::sandbox::stores::Stores;
use saw_platform::watch::acknowledgement::acknowledgement_path;
use saw_platform::watch::record::{record_path, shared_folder};
use saw_present::harden::agents_settled_lines;
use saw_utils::local_time::Now;

use crate::commands::harden::agent_rules::AgentCheck;
use crate::commands::harden::editor_rules::EditorCheck;
use std::io::Write;

use saw_platform::services::Manager;
use saw_platform::watch::schedule::{service_manager_runner, Placing};
use saw_present::live_output::environment_asked;
use saw_ui::live_output::{live_output_on, show_spinner_while, LiveOutputAsked, Typewriter};
use saw_utils::json::writing::{to_string, Style};

use super::in_place::{put_in_place, status_document, status_text, take_back, WatchFiles};
use crate::arguments::Parsed;
use crate::commands::audit::host_policy;
use saw_engine::policy::Policy;
use super::keep_going::{keep_going, Loop, SaidOnce, BETWEEN_PASSES};
use super::pass::{make_pass, PassEvent, PassNeeds};
use super::teller::Teller;

/// The line the `saw harden` step adds for the controls this build does not keep in place itself.
const HARDEN_THE_REST: &str = "Run `saw harden` to keep the rest of saw's controls in place on this machine.";
const EDITORS_NOT_KEPT: &str = "The editor controls could not be kept in place. Run `saw harden`.";

/// Make passes until stopped, giving the status of the last.
pub fn watch_until_stopped(env: &Environment) -> u8 {
    raise_open_file_limit();
    let policy = match host_policy(env) {
        Ok(Ok(policy)) => Some(policy),
        Ok(Err(notices)) => {
            notices.iter().for_each(|notice| println!("{notice}"));
            None
        }
        Err(error) => {
            println!("saw watch: the policy could not be read. {error}");
            None
        }
    };
    let shared = shared_folder(env);
    let notifier = platform_notifier();
    let read_clock = || clock::now().unwrap_or(Now { utc_microseconds: 0, local_offset_seconds: 0 });
    let new_epoch = || {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u128(read_clock().utc_microseconds as u128);
        format!("{:016x}", hasher.finish())
    };
    let mut teller = Teller { notifier: &notifier, record_path: record_path(&shared), acknowledgement_path: acknowledgement_path(&shared), clock: &read_clock, new_epoch: &new_epoch, held: None };
    let mut said = SaidOnce::default();
    let mut pass = || one_pass(env, read_clock(), policy.as_ref());
    let mut own = OwnProgram::noted();
    let mut pause = || {
        std::thread::sleep(Duration::from_secs(BETWEEN_PASSES));
        if own.was_replaced() {
            own.go_on_with_the_new_one();
        }
    };
    let mut report = |text: &str| println!("{text}");
    let mut tell = |events: &[PassEvent]| teller.tell(events);
    let mut harden = || said.changed(harden_step(env));
    keep_going(Loop { pass: &mut pass, pause: &mut pause, report: &mut report, tell: &mut tell, harden: &mut harden }, None)
}

/// Make one pass over what runs on this machine, under the policy's signatures, none failing it.
fn one_pass(env: &Environment, now: Now, policy: Option<&Policy>) -> (u8, Vec<PassEvent>) {
    let Some(policy) = policy else { return (2, vec![PassEvent::PassFailed]) };
    let mut finder = LiveCodeFinder::for_this_host(policy.signatures());
    let mut look = look_holding;
    make_pass(PassNeeds {
        look: &mut look,
        finder: &mut finder,
        control: &ThisMachine,
        protected: BTreeSet::new(),
        own_account: account_saw_acts_for(env),
        record_path: seen_running_path(env),
        capture_folder: env.xdg_state_home().join("saw").join("captured"),
        now,
    })
}

/// Keep in place the controls this build of `saw harden` holds: the editor controls unless the
/// operator gave them back, and the agents' approvals. Gives what it says.
fn harden_step(env: &Environment) -> String {
    let stores = Stores::new(env);
    let mut lines = Vec::new();
    let given_back = std::fs::metadata(stores.editor_controls_given_back()).is_ok();
    if !given_back && editor_controls::put_in_place(&EditorCheck { environment: env }, &stores).is_err() {
        lines.push(EDITORS_NOT_KEPT);
    }
    let agents = agent_approvals::put_in_place(&AgentCheck { environment: env }, &stores).ok();
    lines.extend(agents_settled_lines(agents.as_ref()));
    lines.push(HARDEN_THE_REST);
    lines.join("\n")
}

/// Run a `saw watch` command line on this machine: put it in place, take it back, say where it
/// stands, or keep watching. Gives the exit status.
pub fn run_watch_command(parsed: &Parsed, env: &Environment, out: &mut dyn Write, err: &mut (dyn Write + Send), terminals: (bool, bool)) -> u8 {
    let subcommand = parsed.command.get(1).map_or("", String::as_str);
    if subcommand == "run" {
        return watch_until_stopped(env);
    }
    with_watch_placing(env, |placing| run_watch_subcommand(subcommand, placing, parsed, env, out, err, terminals))
}

/// Hand `act` where `saw watch`'s item lives on this machine and what places it.
pub fn with_watch_placing<T>(env: &Environment, act: impl FnOnce(&Placing<'_>) -> T) -> T {
    let stores = Stores::new(env);
    let (item, install_record) = (stores.watch_schedule(), stores.watch_install());
    let own_program: Vec<String> = std::env::current_exe().map(|program| vec![program.display().to_string()]).unwrap_or_default();
    let manager = Manager::find();
    let runner = service_manager_runner();
    act(&Placing { item: &item, install_record: &install_record, own_program: &own_program, manager: manager.as_ref(), runner: &runner })
}

/// Put `saw watch` in place, take it back or say where it stands, through its placing.
fn run_watch_subcommand(subcommand: &str, placing: &Placing<'_>, parsed: &Parsed, env: &Environment, out: &mut dyn Write, err: &mut (dyn Write + Send), terminals: (bool, bool)) -> u8 {
    let asked = LiveOutputAsked { on: parsed.flag("force_stream"), off: parsed.flag("no_stream") };
    let live = |on_a_terminal| live_output_on(asked, environment_asked(env), on_a_terminal);
    let (status, text) = match subcommand {
        "stop" => show_spinner_while("stopping the check…", err, live(terminals.1), || take_back(placing)),
        "status" => {
            let shared = shared_folder(env);
            let (record, acknowledgement) = (record_path(&shared), acknowledgement_path(&shared));
            let now = clock::now().map_or(0.0, |now| now.utc_microseconds as f64 / 1e6);
            let files = WatchFiles { record: &record, acknowledgement: &acknowledgement, now };
            if parsed.flag("json") {
                let (status, document) = status_document(placing, &files);
                let _ = writeln!(out, "{}", to_string(&document, Style::INDENTED).unwrap_or_default());
                return status;
            }
            show_spinner_while("reading whether saw watch is in place…", err, live(terminals.1), || status_text(placing, &files))
        }
        _ => {
            let notifier = platform_notifier();
            let (status, lines) = show_spinner_while("putting saw watch in place…", err, live(terminals.1), || put_in_place(placing, &env.home(), &notifier));
            let mut typewriter = Typewriter::new(out, live(terminals.0));
            for line in lines {
                let _ = typewriter.report(&line);
            }
            return status;
        }
    };
    let _ = Typewriter::new(out, live(terminals.0)).report(&text);
    status
}

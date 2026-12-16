//! Tests for the live-code finder.

use saw_domains::host::live_code::erlang_port::{port_programs, port_programs_from_text};
use saw_domains::host::live_code::LiveCodeFinder;
use saw_domains::host::live_processes::check_live_processes;
use saw_domains::host::outcome::{CheckState, run_probe};
use saw_engine::policy::{PolicyRequest, Switches, packaged_signatures, resolve};
use saw_platform::processes::{Identity, Process, Snapshot};
use saw_platform::sandbox::Isolated;

fn process(pid: u32, argv: &[&str]) -> Process {
    Process { pid, argv: argv.iter().map(|word| word.to_string()).collect(), argv_unreadable: false, identity: None }
}

fn started(pid: u32, ppid: u32, argv: &[&str], start_time: i64) -> Process {
    Process { identity: Some(Identity { pid, ppid, uid: 501, start_time, zombie: false, held_uids: Vec::new(), hold: Default::default() }), ..process(pid, argv) }
}

fn table(processes: Vec<Process>) -> Snapshot {
    Snapshot { processes, unreadable: 0, supported: true }
}

fn finder(gone: &'static [u32]) -> LiveCodeFinder {
    LiveCodeFinder::for_this_host(&packaged_signatures().unwrap()).with_program_is_gone(Box::new(move |pid| gone.contains(&pid)))
}

fn past_the_last_code_point() -> String {
    format!("{}\\u{{110000}}{}", "\\x41".repeat(10), "\\xff".repeat(60))
}

fn sink() -> String {
    ["ev", "al(String.from", "CharCode(118,97,114,32,120))"].concat()
}

#[test]
fn identified_code_is_confirmed_and_a_shape_is_not() {
    let identified = ["glo", "bal['_V']='0';var t=1;"].concat();
    let found = finder(&[]).find(&table(vec![process(1, &["node", "-e", &identified]), process(2, &["node", "-e", &sink()]), process(3, &["node", "-e", "console.log(1)"])])).unwrap().found;
    let shown: Vec<(u32, bool)> = found.iter().map(|live| (live.process.pid, live.confirmed)).collect();
    assert_eq!(shown, vec![(1, true), (2, false)]);
    assert_eq!(found[0].reason, "code this tool has identified");
}

#[test]
fn a_zombie_an_unreadable_process_and_an_unread_table_hold_nothing() {
    let mut zombie = started(9, 1, &["node", "-e", &sink()], 1);
    zombie.identity.as_mut().unwrap().zombie = true;
    let refused = Process { argv_unreadable: true, ..process(6, &["sh", "-c", &sink()]) };
    assert!(finder(&[9]).find(&table(vec![zombie, refused])).unwrap().found.is_empty());
    let unsupported = Snapshot { supported: false, ..table(vec![process(1, &["node", "-e", &sink()])]) };
    assert!(finder(&[]).find(&unsupported).unwrap().found.is_empty());
}

#[test]
fn standard_input_and_a_program_gone_from_disk_are_live_code() {
    let found = finder(&[43]).find(&table(vec![process(40, &["node", "-"]), process(42, &["node", "app.js"]), process(43, &["some-daemon"])])).unwrap().found;
    let shown: Vec<(u32, &str)> = found.iter().map(|live| (live.process.pid, live.reason.as_str())).collect();
    assert_eq!(shown, vec![(40, "a program handed to it on standard input"), (43, "a program that is no longer on this disk")]);
}

#[test]
fn the_vms_disk_helper_is_not_reported_and_every_near_miss_is() {
    let vm = ["/usr/lib/erlang/erts-14.2/bin/beam.smp", "--", "-root", "/usr/lib/erlang"];
    let helper = ["erl_child_setup", "1048576"];
    let port = ["sh", "-s", "disksup"];
    let theirs = table(vec![started(10, 9, &vm, 1), started(11, 10, &helper, 2), started(12, 11, &port, 3)]);
    assert!(finder(&[]).find(&theirs).unwrap().found.is_empty());
    let late_helper = table(vec![started(10, 9, &vm, 1), started(11, 10, &helper, 9), started(12, 11, &port, 3)]);
    assert_eq!(finder(&[]).find(&late_helper).unwrap().found.len(), 1);
    let other_port = table(vec![started(10, 9, &vm, 1), started(11, 10, &helper, 2), started(12, 11, &["bash", "-s", "disksup"], 3)]);
    assert_eq!(finder(&[]).find(&other_port).unwrap().found.len(), 1);
}

#[test]
fn a_process_whose_code_cannot_be_graded_leaves_the_others_found() {
    let identified = ["glo", "bal['_V']='0';var t=1;"].concat();
    let blinding = table(vec![process(1, &["node", "-e", &identified]), process(2, &["node", "-e", &past_the_last_code_point()])]);
    let findings = finder(&[]).find(&blinding).unwrap();
    let found: Vec<(u32, bool)> = findings.found.iter().map(|live| (live.process.pid, live.confirmed)).collect();
    assert_eq!(found, vec![(1, true)]);
    let not_graded: Vec<(u32, &str, &str)> =
        findings.not_graded.iter().map(|ungraded| (ungraded.process.pid, ungraded.stopped.kind.as_str(), ungraded.stopped.message.as_str())).collect();
    assert_eq!(not_graded, vec![(2, "ValueError", "chr() arg not in range(0x110000)")]);
    let issues = check_live_processes(&blinding, |snapshot| finder(&[]).find(snapshot)).unwrap();
    let shown: Vec<(&str, &str)> = issues.iter().map(|issue| (issue.id.as_str(), issue.severity.as_str())).collect();
    assert_eq!(shown, vec![("live-obfuscated-process", "warning"), ("process-arguments-not-readable", "unknown")]);
    assert_eq!(issues[1].detail, "pid 2 (node): ValueError: chr() arg not in range(0x110000). No result covers that process.".into());
    let outcome = run_probe("running processes", || check_live_processes(&blinding, |snapshot| finder(&[]).find(snapshot)), None, true);
    assert_eq!((outcome.state, outcome.issues.len()), (CheckState::Unknown, 2));
}

#[test]
fn a_process_whose_code_cannot_be_graded_is_found_running_a_gone_program_and_still_not_examined() {
    let gone = table(vec![process(4, &["node", "-e", &past_the_last_code_point()])]);
    let findings = finder(&[4]).find(&gone).unwrap();
    assert_eq!(findings.found[0].reason, "a program that is no longer on this disk");
    assert_eq!(findings.not_graded.len(), 1);
    let outcome = run_probe("running processes", || check_live_processes(&gone, |snapshot| finder(&[4]).find(snapshot)), None, true);
    let shown: Vec<&str> = outcome.issues.iter().map(|issue| issue.id.as_str()).collect();
    assert_eq!((outcome.state, shown), (CheckState::Unknown, vec!["live-obfuscated-process", "process-arguments-not-readable"]));
}

#[test]
fn a_program_gone_from_disk_is_found_with_no_arguments_or_hidden_ones() {
    let hidden = Process { argv_unreadable: true, ..process(8, &[]) };
    let bare = table(vec![process(5, &[]), process(6, &[]), process(7, &["cat"]), hidden]);
    let named = |pid: u32| (pid == 5).then(|| "catcopy".to_string());
    let findings = finder(&[5, 7, 8]).with_short_name(Box::new(named)).find(&bare).unwrap();
    let shown: Vec<(u32, &str, Option<&str>)> =
        findings.found.iter().map(|live| (live.process.pid, live.reason.as_str(), live.short_name.as_deref())).collect();
    let gone = "a program that is no longer on this disk";
    assert_eq!(shown, vec![(7, gone, None), (5, gone, Some("catcopy")), (8, gone, None)]);
}

#[test]
fn a_process_with_no_arguments_is_named_by_its_short_name_or_by_its_pid_alone() {
    let named = check_live_processes(&table(vec![process(5, &[])]), |snapshot| {
        finder(&[5]).with_short_name(Box::new(|_| Some("catcopy".to_string()))).find(snapshot)
    })
    .unwrap();
    assert_eq!(named[0].detail, "pid 5 (catcopy): a program that is no longer on this disk.".into());
    let unnamed = check_live_processes(&table(vec![process(5, &[])]), |snapshot| finder(&[5]).with_short_name(Box::new(|_| None)).find(snapshot)).unwrap();
    assert_eq!(unnamed[0].detail, "pid 5: a program that is no longer on this disk.".into());
}

#[test]
fn the_shipped_port_programs_load_and_a_list_missing_a_part_is_refused() {
    assert!(port_programs().unwrap().helpers.contains("erl_child_setup"));
    let shipped = include_str!("../../../src/stayawake/bots/security/data/erlang_port_programs.yml");
    for part in ["helpers:", "vms:", "shells:", "spawned_as:"] {
        let broken: Vec<&str> = shipped.lines().filter(|line| !line.contains(part)).collect();
        assert!(port_programs_from_text(&broken.join("\n")).is_err(), "{part}");
    }
}

#[test]
fn code_an_operators_signature_names_is_identified() {
    let isolated = Isolated::new("live-code-operator").unwrap();
    let database = "version: 1\nsignatures:\n  - id: operator-probe-loader\n    category: code-loader\n    severity: critical\n    matcher: content\n    pattern: 'operatorprobeloader'\n    description: \"An operator's loader marker\"\n    confidence: confirmed\n";
    let signatures = isolated.file("signatures.yml", database.as_bytes()).unwrap();
    let config = isolated.file("config.yml", format!("settings:\n  signatures_path: {}\n", signatures.display()).as_bytes()).unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the host", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let found = LiveCodeFinder::for_this_host(policy.signatures()).find(&table(vec![process(1, &["node", "-e", "operatorprobeloader"])])).unwrap().found;
    assert_eq!(found.iter().map(|live| (live.process.pid, live.confirmed)).collect::<Vec<_>>(), vec![(1, true)]);
}

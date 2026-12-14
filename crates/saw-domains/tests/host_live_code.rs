//! The live-code finder picks the processes holding code with no file behind it, and the Erlang VM's
//! own disk helper is not one of them.

use saw_domains::host::live_code::LiveCodeFinder;
use saw_domains::host::live_code::erlang_port::{port_programs, port_programs_from_text};
use saw_platform::processes::{Identity, Process, Snapshot};

fn process(pid: u32, argv: &[&str]) -> Process {
    Process { pid, argv: argv.iter().map(|word| word.to_string()).collect(), argv_unreadable: false, identity: None }
}

fn started(pid: u32, ppid: u32, argv: &[&str], start_time: i64) -> Process {
    Process { identity: Some(Identity { pid, ppid, uid: 501, start_time, zombie: false, held_uids: Vec::new() }), ..process(pid, argv) }
}

fn table(processes: Vec<Process>) -> Snapshot {
    Snapshot { processes, unreadable: 0, supported: true }
}

fn finder(gone: &'static [u32]) -> LiveCodeFinder {
    LiveCodeFinder::for_this_host().unwrap().with_program_is_gone(Box::new(move |pid| gone.contains(&pid)))
}

fn sink() -> String {
    ["ev", "al(String.from", "CharCode(118,97,114,32,120))"].concat()
}

#[test]
fn identified_code_is_confirmed_and_a_shape_is_not() {
    let identified = ["glo", "bal['_V']='0';var t=1;"].concat();
    let found = finder(&[]).find(&table(vec![process(1, &["node", "-e", &identified]), process(2, &["node", "-e", &sink()]), process(3, &["node", "-e", "console.log(1)"])])).unwrap();
    let shown: Vec<(u32, bool)> = found.iter().map(|live| (live.process.pid, live.confirmed)).collect();
    assert_eq!(shown, vec![(1, true), (2, false)]);
    assert_eq!(found[0].reason, "code this tool has identified");
}

#[test]
fn a_zombie_an_unreadable_process_and_an_unread_table_hold_nothing() {
    let mut zombie = started(9, 1, &["node", "-e", &sink()], 1);
    zombie.identity.as_mut().unwrap().zombie = true;
    let refused = Process { argv_unreadable: true, ..process(6, &["sh", "-c", &sink()]) };
    assert!(finder(&[9, 6]).find(&table(vec![zombie, refused])).unwrap().is_empty());
    let unsupported = Snapshot { supported: false, ..table(vec![process(1, &["node", "-e", &sink()])]) };
    assert!(finder(&[]).find(&unsupported).unwrap().is_empty());
}

#[test]
fn standard_input_and_a_program_gone_from_disk_are_live_code() {
    let found = finder(&[43]).find(&table(vec![process(40, &["node", "-"]), process(42, &["node", "app.js"]), process(43, &["some-daemon"])])).unwrap();
    let shown: Vec<(u32, &str)> = found.iter().map(|live| (live.process.pid, live.reason.as_str())).collect();
    assert_eq!(shown, vec![(40, "a program handed to it on standard input"), (43, "a program that is no longer on this disk")]);
}

#[test]
fn the_vms_disk_helper_is_not_reported_and_every_near_miss_is() {
    let vm = ["/usr/lib/erlang/erts-14.2/bin/beam.smp", "--", "-root", "/usr/lib/erlang"];
    let helper = ["erl_child_setup", "1048576"];
    let port = ["sh", "-s", "disksup"];
    let theirs = table(vec![started(10, 9, &vm, 1), started(11, 10, &helper, 2), started(12, 11, &port, 3)]);
    assert!(finder(&[]).find(&theirs).unwrap().is_empty());
    let late_helper = table(vec![started(10, 9, &vm, 1), started(11, 10, &helper, 9), started(12, 11, &port, 3)]);
    assert_eq!(finder(&[]).find(&late_helper).unwrap().len(), 1);
    let other_port = table(vec![started(10, 9, &vm, 1), started(11, 10, &helper, 2), started(12, 11, &["bash", "-s", "disksup"], 3)]);
    assert_eq!(finder(&[]).find(&other_port).unwrap().len(), 1);
}

#[test]
fn an_escape_run_past_the_last_code_point_stops_the_finder() {
    let code = format!("{}\\u{{110000}}{}", "\\x41".repeat(10), "\\xff".repeat(60));
    let stopped = finder(&[]).find(&table(vec![process(1, &["node", "-e", &code])])).unwrap_err();
    assert_eq!((stopped.kind.as_str(), stopped.message.as_str()), ("ValueError", "chr() arg not in range(0x110000)"));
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

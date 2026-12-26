#![cfg(unix)]
//! The commands of saw that stay running go on with the new program after an upgrade, and lose no request in between.

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use support::{run_in, sandbox_path, sandbox_variables, variable, work_folder};

const SAW: &str = env!("CARGO_BIN_EXE_saw");
const SAW_MCP: &str = env!("CARGO_BIN_EXE_saw-mcp");
const PING: &str = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
/// The commands that answer one request a line, with a request each answers at once.
const SERVERS: [(&str, &[&str], &str); 4] = [
    (SAW, &["mcp"], PING),
    (SAW_MCP, &[], PING),
    (SAW, &["serve", "--stdio"], r#"{"id":1,"method":"no such question"}"#),
    (SAW, &["govern", "classify", "--serve"], r#"{"tool":"git","args":["status"]}"#),
];

/// Starts a program from a file of its own, with what the steps write for its input. `upgrade` puts a program there that names its
/// arguments and each line it reads, and `wait_for` waits until that many lines of the output start with a word.
const SCRIPT: &str = r#"
program=$1 place=$2 out=$3 steps=$4; shift 4
/bin/cp "$program" "$place"
printf '#!/bin/sh\n[ "$1" = --version ] && echo saw && exit; echo "new: $*"\nwhile read -r line; do echo "new: $line"; done\n' > "$place.new"
/bin/chmod 755 "$place.new"
: > "$out"
upgrade() { /bin/mv "$place.new" "$place"; }
wait_for() { until [ "$(/usr/bin/grep -c "^$1" "$out")" -ge "$2" ]; do /bin/sleep 0.2; done; }
eval "$steps" | "$place" "$@" >> "$out"
"#;

/// Run a command of saw while the steps upgrade it, and give the lines it wrote.
fn answers(sandbox: &Isolated, program: &str, args: &[&str], steps: &str) -> Vec<String> {
    let (place, out) = (sandbox.folder("installed").unwrap().join("saw"), sandbox.root().join("answers"));
    let fixed = ["-c", SCRIPT, "sh", program, place.to_str().unwrap(), out.to_str().unwrap(), steps];
    let variables = [sandbox_variables(sandbox), vec![variable("PATH", sandbox_path(sandbox))]].concat();
    let done = run_in(Path::new("/bin/sh"), &[&fixed[..], args].concat(), &work_folder(sandbox), &variables);
    assert!(done.success(), "{args:?}: {}", done.said());
    fs::read_to_string(out).unwrap().lines().map(str::to_string).collect()
}

/// Tell how many lines the program answered before the new one said the rest.
fn split_at_the_new_program(lines: &[String]) -> (usize, Vec<&str>) {
    let old = lines.iter().take_while(|line| line.starts_with('{')).count();
    (old, lines[old..].iter().map(String::as_str).collect())
}

#[test]
fn a_server_goes_on_with_the_new_program_and_its_own_arguments() {
    for (at, (program, args, request)) in SERVERS.into_iter().enumerate() {
        let sandbox = Isolated::new(&format!("renewed-server-{at}")).unwrap();
        let lines = answers(&sandbox, program, args, &format!("echo '{request}'; wait_for '{{' 1; upgrade; wait_for new 1; echo 'asked later'"));
        let named = format!("new: {}", args.join(" "));
        assert_eq!(split_at_the_new_program(&lines), (1, vec![named.as_str(), "new: asked later"]), "{args:?}");
    }
}

#[test]
fn each_program_that_can_take_its_place_names_the_version_of_saw() {
    let sandbox = Isolated::new("renewed-names-its-version").unwrap();
    for program in [SAW, SAW_MCP] {
        let done = run_in(Path::new(program), &["--version"], &work_folder(&sandbox), &sandbox_variables(&sandbox));
        assert!(done.success() && done.stdout.starts_with(b"saw (stayawakebot) "), "{program}: {}", done.said());
    }
}

#[test]
fn every_request_around_the_upgrade_is_answered_once() {
    let sandbox = Isolated::new("renewed-between-requests").unwrap();
    let (half, rest) = PING.split_at(20);
    let steps = format!("printf '%s\\n%s\\n%s' '{PING}' '{PING}' '{half}'; wait_for '{{' 2; upgrade; /bin/sleep 6; echo '{rest}'; wait_for new 1; printf 'first\\nsecond\\n'");
    let lines = answers(&sandbox, SAW, &["mcp"], &steps);
    assert_eq!(split_at_the_new_program(&lines), (3, vec!["new: mcp", "new: first", "new: second"]));
}

#[test]
#[cfg(target_os = "linux")]
fn a_server_upgraded_the_moment_it_starts_goes_on_with_the_new_program() {
    let sandbox = Isolated::new("renewed-at-its-start").unwrap();
    let lines = answers(&sandbox, SAW, &["mcp"], "upgrade; wait_for new 1; echo later");
    assert_eq!(split_at_the_new_program(&lines), (0, vec!["new: mcp", "new: later"]));
}

#[test]
fn a_server_whose_program_was_uninstalled_goes_on() {
    let sandbox = Isolated::new("renewed-uninstalled").unwrap();
    let lines = answers(&sandbox, SAW, &["mcp"], &format!("echo '{PING}'; wait_for '{{' 1; /bin/rm \"$place\"; /bin/sleep 6; echo '{PING}'"));
    assert_eq!(split_at_the_new_program(&lines), (2, Vec::new()));
}

#[test]
fn a_server_goes_on_itself_while_the_new_program_is_cut_off_and_with_it_once_it_is_whole() {
    let sandbox = Isolated::new("renewed-cut-off").unwrap();
    let cut_off = "/usr/bin/head -c 1000000 \"$program\" > \"$place.cut\"; /bin/chmod 755 \"$place.cut\"; /bin/mv \"$place.cut\" \"$place\"";
    let lines = answers(&sandbox, SAW, &["mcp"], &format!("echo '{PING}'; wait_for '{{' 1; {cut_off}; /bin/sleep 6; echo '{PING}'; wait_for '{{' 2; upgrade; wait_for new 1; echo later"));
    assert_eq!(split_at_the_new_program(&lines), (2, vec!["new: mcp", "new: later"]));
}

#[test]
fn a_server_whose_input_cannot_be_read_ends_like_at_the_end_of_its_input() {
    let sandbox = Isolated::new("renewed-no-input").unwrap();
    let variables = [sandbox_variables(&sandbox), vec![variable("PATH", sandbox_path(&sandbox))]].concat();
    for (program, args, _) in SERVERS {
        let done = run_in(Path::new("/bin/sh"), &[&["-c", "exec \"$0\" \"$@\" 0>/dev/null", program][..], args].concat(), &work_folder(&sandbox), &variables);
        assert_eq!((done.success(), done.stdout.is_empty()), (true, true), "{args:?}: {}", done.said());
    }
}

#[test]
fn the_old_program_leaves_no_temporary_folder_behind() {
    let sandbox = Isolated::new("renewed-temporary-folders").unwrap();
    let work = work_folder(&sandbox);
    fs::write(work.join("a.js"), "1\n").unwrap();
    let scan = serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "saw_scan_folder", "arguments": {"path": work.to_str().unwrap()}}});
    let lines = answers(&sandbox, SAW, &["mcp"], &format!("echo '{scan}'; wait_for '{{' 1; upgrade; wait_for new 1"));
    assert_eq!(split_at_the_new_program(&lines), (1, vec!["new: mcp"]));
    assert!(lines[0].contains("clean"), "{}", lines[0]);
    let temporary = sandbox_variables(&sandbox).into_iter().find(|(name, _)| name == "TMPDIR").map(|(_, folder)| PathBuf::from(folder)).unwrap();
    let left: Vec<_> = fs::read_dir(temporary).unwrap().map(|entry| entry.unwrap().file_name()).collect();
    assert!(left.is_empty(), "{left:?}");
}

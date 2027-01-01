//! Tests that every command shows its work live where that is asked for: a spinner beside each step that can take
//! a while, gone when the result appears, and a report written out word by word. A run nobody watches gets neither.

#[path = "support/running.rs"]
mod running;

use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use saw_platform::programs::{Asker, FolderAsker};
use saw_platform::sandbox::Isolated;

use running::{real_git, run_in, sandbox_path, sandbox_variables, variable, work_folder};

const SAW: &str = env!("CARGO_BIN_EXE_saw");
const WIPED: &str = "\r\x1b[K";

/// A repository of one commit in a sandbox saw runs in.
struct Place {
    repository: PathBuf,
    git: PathBuf,
    variables: Vec<(OsString, OsString)>,
    _sandbox: Isolated,
}

impl Place {
    fn new(name: &str) -> Place {
        let sandbox = Isolated::new(name).unwrap();
        let (git, repository) = (real_git(&sandbox), work_folder(&sandbox));
        let mut variables = sandbox_variables(&sandbox);
        variables.extend([variable("PATH", sandbox_path(&sandbox)), variable("GIT_CONFIG_NOSYSTEM", "1")]);
        let place = Place { repository, git, variables, _sandbox: sandbox };
        fs::write(place.repository.join("readme.txt"), "hello\n").unwrap();
        for args in [&["init", "-q", "-b", "main"][..], &["add", "-A"], &["-c", "user.name=a", "-c", "user.email=a@example.com", "commit", "-q", "-m", "one"]] {
            place.git(args);
        }
        place
    }

    fn git(&self, args: &[&str]) -> String {
        let done = run_in(&self.git, args, &self.repository, &self.variables);
        assert!(done.success(), "{args:?}: {}", done.said());
        String::from_utf8(done.stdout).unwrap().trim().to_string()
    }

    /// Run saw with these words on its input, and give what it wrote to the error stream.
    fn said(&self, args: &[&str], input: &str) -> String {
        let asker = FolderAsker {
            folder: self.repository.clone(),
            environment: self.variables.iter().cloned().collect(),
            input: Some(input.as_bytes().to_vec()),
            timeout: Duration::from_secs(120),
        };
        let argv: Vec<String> = [SAW].iter().chain(args).map(|word| word.to_string()).collect();
        String::from_utf8(asker.ask(&argv).expect("saw ran and finished").stderr).unwrap()
    }
}

/// Give what each frame of a spinner said.
fn frames(said: &str) -> Vec<&str> {
    said.split(WIPED).filter(|frame| frame.chars().next().is_some_and(|sign| ('\u{2800}'..='\u{28ff}').contains(&sign))).collect()
}

#[test]
fn each_slow_step_shows_what_saw_works_on_and_only_where_it_is_asked_for() {
    let place = Place::new("slow-steps");
    let head = place.git(&["rev-parse", "HEAD"]);
    let none = "0".repeat(40);
    let pushed = format!("refs/heads/main {head} refs/heads/main {none}\n");
    let steps: [(&[&str], &str, &str); 9] = [
        (&["scan", ".", "--no-advisories"], "", "Scanning"),
        (&["db", "status"], "", "reading the advisory cache…"),
        (&["hook", "install"], "", "installing scan-on-clone…"),
        (&["hook", "status"], "", "checking scan-on-clone…"),
        (&["hook", "repair"], "", "putting the hooks back…"),
        (&["hook", "run", "pre-push", "origin", "https://example.com/a.git"], &pushed, "checking what this push would publish…"),
        (&["hook", "run", "post-checkout", &none, &head, "1"], "", "for supply-chain worms…"),
        (&["hook", "uninstall"], "", "removing scan-on-clone…"),
        (&["discard", "--branch", "."], "", "discarding in "),
    ];
    for (args, input, words) in steps {
        let shown = |option: &str| {
            let at = args.len().min(3);
            let words: Vec<&str> = if args[1] == "run" { [&args[..2], &[option], &args[2..]].concat() } else { [&args[..at], &[option], &args[at..]].concat() };
            place.said(&words, input)
        };
        let live = shown("--stream");
        assert!(live.contains(WIPED), "{args:?} turned no spinner: {live:?}");
        let (drawn, before) = (frames(&live), ["Discovering targets…"]);
        assert!(drawn.iter().all(|frame| frame.contains(words) || before.iter().any(|step| frame.ends_with(step))), "{args:?}: {drawn:?}");
        assert!(!live.rsplit(WIPED).next().unwrap().contains(words), "{args:?} left its line: {live:?}");
        let quiet = shown("--no-stream");
        assert!(!quiet.contains(WIPED), "{args:?} drew for nobody: {quiet:?}");
    }
}

#[test]
fn a_scan_of_one_repository_says_how_many_files_it_reads() {
    let place = Place::new("slow-steps-files");
    for number in 0..200 {
        fs::write(place.repository.join(format!("module-{number}.js")), format!("export const value = {number};\n").repeat(40)).unwrap();
    }
    let said = place.said(&["scan", ".", "--no-advisories", "--stream"], "");
    assert!(frames(&said).iter().any(|frame| frame.contains("Scanning ") && frame.ends_with(" 201 files…")), "{said:?}");
}

/// Count how often a command wrote to a stream before it ended, and give what it wrote.
fn writes(place: &Place, args: &[&str], from_error: bool) -> (usize, String) {
    let mut command = Command::new(SAW);
    command.args(args).current_dir(&place.repository).env_clear().envs(place.variables.iter().cloned());
    command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = if from_error { command.stderr(Stdio::piped()).spawn() } else { command.stdout(Stdio::piped()).spawn() }.unwrap();
    let mut stream: Box<dyn Read> = if from_error { Box::new(child.stderr.take().unwrap()) } else { Box::new(child.stdout.take().unwrap()) };
    let (mut writes, mut said, mut piece) = (0, Vec::new(), [0; 4096]);
    while let Ok(read @ 1..) = stream.read(&mut piece) {
        said.extend_from_slice(&piece[..read]);
        writes += usize::from(!piece[..read].starts_with(WIPED.as_bytes()));
    }
    child.wait().unwrap();
    (writes, String::from_utf8(said).unwrap())
}

/// Check that a command writes its report word by word where live output is on, and draws nothing where it is off.
fn written_live(place: &Place, args: &[&str], from_error: bool) {
    let words = |option| [args, &[option][..]].concat();
    let (live, said) = writes(place, &words("--stream"), from_error);
    let enough = said.split_whitespace().count().min(12) / 2;
    assert!(enough > 0 && live > enough, "{args:?} wrote its report in {live} piece(s): {said:?}");
    let (_, quiet) = writes(place, &words("--no-stream"), from_error);
    assert!(!quiet.contains(WIPED), "{args:?} drew for nobody: {quiet:?}");
}

#[test]
fn each_report_is_written_out_live_and_at_once_where_nobody_watches() {
    let place = Place::new("live-reports");
    let on_the_output: [&[&str]; 9] =
        [&["scan", ".", "--no-advisories"], &["doctor"], &["db", "status"], &["watch", "status"], &["guard", "check", "."], &["capabilities"], &["search", "scan"], &["intro"], &["completion", "bash"]];
    let on_the_error_stream: [&[&str]; 2] = [&["fix", "."], &["discard", "--branch", "."]];
    thread::scope(|scope| {
        for (reports, from_error) in [(&on_the_output[..], false), (&on_the_error_stream[..], true)] {
            for args in reports {
                let place = &place;
                scope.spawn(move || written_live(place, args, from_error));
            }
        }
    });
}

#[test]
fn each_report_of_the_hooks_is_written_out_live() {
    let place = Place::new("live-hook-reports");
    for command in ["install", "status", "repair", "uninstall"] {
        written_live(&place, &["hook", command], false);
    }
}

#[test]
fn a_run_with_no_terminal_draws_nothing_by_itself() {
    let place = Place::new("slow-steps-unwatched");
    for args in [&["scan", ".", "--no-advisories"][..], &["db", "status"], &["hook", "status"]] {
        let said = place.said(args, "");
        assert!(!said.contains(WIPED), "{args:?}: {said:?}");
    }
}

#[test]
fn a_scan_with_progress_events_or_json_keeps_its_streams_for_the_program_that_reads_them() {
    let place = Place::new("slow-steps-events");
    let events = place.said(&["scan", ".", "--no-advisories", "--progress", "jsonl", "--stream"], "");
    assert!(events.contains("\"event\"") && !events.contains(WIPED), "{events:?}");
}

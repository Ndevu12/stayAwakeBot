//! Tests that each step that can take a while turns a spinner beside what saw works on where live output is asked for,
//! that the line is gone when the result appears, and that a run nobody watches writes none of it.

#[path = "support/running.rs"]
mod running;

use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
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

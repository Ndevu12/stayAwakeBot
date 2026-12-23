//! Tests for `saw guard check` and `saw guard drift` through the command line, GitHub answered from a
//! script: grading a gate, an unreachable release, the drift document and a repository out of reach.

use std::fs;
use std::path::Path;

use serde_json::Value as Json;

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::guard::{self, GuardRun};
use saw_platform::network::github::sign_in::{SignIn, TokenSource};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::sandbox::Isolated;

const LATEST_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// What GitHub answers: each address with its JSON, every other address unreachable.
fn answered<'a>(script: &'a [(&'a str, &'a str)]) -> impl Fn(&Request) -> Result<Response, NetworkError> + Sync + 'a {
    move |request| match script.iter().find(|(url, _)| request.url.ends_with(url)) {
        Some((_, body)) => Ok(Response { status: 200, headers: Vec::new(), body: body.as_bytes().to_vec() }),
        None => Err(NetworkError::Failed { code: Some(6), detail: "unreachable".into() }),
    }
}

const RELEASES: [(&str, &str); 3] = [
    ("/repos/Ndevu12/SAW_GUARD/releases/latest", r#"{"tag_name": "v1.4.0"}"#),
    ("/repos/Ndevu12/SAW_GUARD/commits/refs/tags/v1.4.0", r#"{"sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#),
    ("/repos/Ndevu12/stayAwakeBot/releases/latest", r#"{"tag_name": "v0.21.0"}"#),
];

/// The base token for every repository but `acme/shut`, which no sign-in reaches.
fn acting_token(base: Option<&str>, _source: Option<&str>, slug: Option<&str>) -> (Option<String>, Option<String>) {
    if slug == Some("acme/shut") { (None, Some("no GitHub sign-in can reach acme/shut".into())) } else { (base.map(String::from), None) }
}

fn run(isolated: &Isolated, argv: &[&str], script: &[(&str, &str)], sign_in: Option<TokenSource>) -> (String, String, u8) {
    run_through(isolated, argv, &answered(script), sign_in)
}

/// Run a guard command with GitHub answered by a function.
fn run_through(isolated: &Isolated, argv: &[&str], transport: &(dyn Fn(&Request) -> Result<Response, NetworkError> + Sync), sign_in: Option<TokenSource>) -> (String, String, u8) {
    let argv: Vec<String> = std::iter::once("guard").chain(argv.iter().copied()).map(String::from).collect();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { panic!("refused: {argv:?}") };
    let signed = move || SignIn { token: sign_in.map(|_| "fake".to_string()), source: sign_in, reported: Vec::new() };
    let needs = GuardRun { environment: isolated.sandbox().env(), output_is_terminal: false, error_is_terminal: false, transport, sign_in: &signed, acting_token: &acting_token };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = guard::run(&parsed, &needs, &mut out, &mut err);
    (String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap(), status)
}

/// A folder holding `.git` and one workflow.
fn repository(isolated: &Isolated, name: &str, workflow: &str) -> String {
    let repo = isolated.root().join("home").join(name);
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::write(repo.join(".github/workflows/scan.yml"), workflow).unwrap();
    repo.display().to_string()
}

/// A repository with one workflow whose origin is `acme/app` on GitHub.
fn tracked_repository(isolated: &Isolated, name: &str, workflow: &str) -> String {
    let repo = repository(isolated, name, workflow);
    let dot_git = Path::new(&repo).join(".git");
    for folder in ["objects", "refs"] {
        fs::create_dir(dot_git.join(folder)).unwrap();
    }
    fs::write(dot_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(dot_git.join("config"), "[remote \"origin\"]\n\turl = git@github.com:acme/app.git\n").unwrap();
    repo
}

/// The open drift issue of `acme/app`, and what GitHub answers when it is changed.
fn open_issue() -> [(&'static str, &'static str); 3] {
    let issue = r#"[{"title": "SAW Guard protection needs attention", "number": 4}]"#;
    [("/issues?state=open&per_page=100&labels=saw-guard-drift", issue), ("/repos/acme/app/issues/4", "{}"), ("/repos/acme/app/issues/4/comments", "{}")]
}

fn pinned_gate() -> String {
    format!("on: pull_request\njobs:\n  scan:\n    permissions: {{contents: read}}\n    steps:\n      - uses: Ndevu12/SAW_GUARD@{LATEST_SHA}\n        with: {{pr-comment: true, version: 0.21.0}}\n")
}

#[test]
fn a_pinned_current_gate_is_healthy_and_its_repository_is_shown_from_home() {
    let isolated = Isolated::new("guard-healthy").unwrap();
    let repo = repository(&isolated, "app", &pinned_gate());
    let (out, err, status) = run(&isolated, &["check", &repo, "--fail"], &RELEASES, None);
    assert_eq!(status, 0, "{err}");
    assert!(out.starts_with("Checking 1 local repository\u{2026}\n  [1/1] ~/app\n    \u{2713} SAW Guard gate found"), "{out}");
    assert!(out.contains("\u{2713} up to date  (latest v1.4.0)"), "{out}");
    assert!(out.ends_with("Checked 1 repository: 1 with a worm gate, 1 a verified SHA-pinned SAW Guard gate.\n"), "{out}");
}

#[test]
fn a_gate_whose_release_cannot_be_read_is_not_counted_clean() {
    let isolated = Isolated::new("guard-offline").unwrap();
    let behind = pinned_gate().replace("0.21.0", "0.20.1");
    let repo = repository(&isolated, "app", &behind);
    let (out, _, status) = run(&isolated, &["check", &repo, "--fail"], &RELEASES, None);
    assert_eq!(status, 1, "{out}");
    let (out, _, _) = run(&isolated, &["check", &repo], &[], None);
    assert!(out.contains("\u{2022} freshness unknown  \u{2014} couldn't reach the SAW Guard releases API"), "{out}");
}

#[test]
fn a_pin_not_compared_with_its_latest_release_is_not_verified() {
    let isolated = Isolated::new("guard-not-compared").unwrap();
    let repo = repository(&isolated, "app", &pinned_gate());
    for reached in [&RELEASES[..0], &RELEASES[..2], &RELEASES[2..]] {
        let (out, err, status) = run(&isolated, &["check", &repo, "--fail"], reached, None);
        assert_eq!(status, 1, "{out}{err}");
        assert!(out.contains("0 a verified SHA-pinned SAW Guard gate, 1 not compared with the latest release.\nGitHub's release list could not be read. Check your connection or run `gh auth login`"), "{out}");
        let scanner_line = "\u{2022} saw version not compared  \u{2014} couldn't reach the saw releases API\n";
        assert_eq!(out.contains(scanner_line), !reached.contains(&RELEASES[2]), "{out}");
        assert_eq!(run(&isolated, &["check", &repo], reached, None).2, 0);
    }
}

#[test]
fn a_gate_that_pins_nothing_to_compare_does_not_fail_for_an_unread_release() {
    let isolated = Isolated::new("guard-nothing-to-compare").unwrap();
    for (name, version) in [("absent", ""), ("blank", ", version: ''"), ("null", ", version:")] {
        let repo = repository(&isolated, name, &pinned_gate().replace(", version: 0.21.0", version));
        let (out, err, status) = run(&isolated, &["check", &repo, "--fail"], &RELEASES[..2], None);
        assert!(status == 0 && out.ends_with("1 a verified SHA-pinned SAW Guard gate.\n"), "{name}: {out}{err}");
        let (out, err, status) = run(&isolated, &["drift", &repo], &RELEASES[..2], None);
        assert!(status == 0 && out.ends_with("Checked 1 repository: 0 UNPROTECTED.\n"), "{name}: {out}{err}");
    }
    let moving = pinned_gate().replace(LATEST_SHA, "v1").replace(", version: 0.21.0", "");
    let (out, err, status) = run(&isolated, &["drift", &repository(&isolated, "moving", &moving)], &[], None);
    assert!(status == 0 && out.contains("gated \u{b7} pin floating"), "{out}{err}");
}

#[test]
fn a_saw_version_that_is_no_release_number_is_not_verified() {
    let isolated = Isolated::new("guard-version-unreadable").unwrap();
    for (at, version) in ["v0.10.0", "0.10", "0.10.0rc1", "==0.10.0", "latest", "${{ inputs.saw }}"].iter().enumerate() {
        let repo = repository(&isolated, &format!("app-{at}"), &pinned_gate().replace("0.21.0", &format!("'{version}'")));
        let (out, err, status) = run(&isolated, &["check", &repo, "--fail"], &RELEASES, None);
        assert_eq!(status, 1, "{version}: {out}{err}");
        assert!(out.contains("\u{2022} saw version not compared  \u{2014} the workflow's `version` is not a release number; write it in full and without a `v`, such as 0.21.0\n"), "{version}: {out}");
        assert!(out.ends_with("0 a verified SHA-pinned SAW Guard gate, 1 not compared with the latest release.\n"), "{version}: {out}");
        assert_eq!(run(&isolated, &["drift", &repo], &RELEASES, None).2, 2, "{version}");
    }
}

#[test]
fn a_sweep_reads_the_saw_release_once_and_names_a_known_problem_first() {
    let isolated = Isolated::new("guard-sweep-tags").unwrap();
    for (name, workflow) in [
        ("behind", pinned_gate().replace(LATEST_SHA, &"b".repeat(40))),
        ("old-saw", pinned_gate().replace("0.21.0", "0.20.1")),
        ("write-all", pinned_gate().replace("{contents: read}", "write-all")),
        ("current", pinned_gate()),
    ] {
        repository(&isolated, name, &workflow);
    }
    let home = isolated.root().join("home").display().to_string();
    let read = std::sync::atomic::AtomicUsize::new(0);
    let sweep = |script: &[(&str, &str)]| {
        let transport = |request: &Request| {
            if request.url.ends_with(RELEASES[2].0) {
                read.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            answered(script)(request)
        };
        run_through(&isolated, &["check", &home, "-j", "4"], &transport, None).0
    };
    let (without, with) = (sweep(&RELEASES[..2]), sweep(&RELEASES));
    assert_eq!(read.load(std::sync::atomic::Ordering::SeqCst), 2);
    let tag = |out: &str, name: &str| out.lines().find(|line| line.trim_end().ends_with(&format!("~/{name}"))).and_then(|line| line.split('[').nth(2)).map(|tag| tag[..8].trim().to_string()).unwrap_or_else(|| panic!("{name}: {out}"));
    let tags = |out: &str| ["behind", "old-saw", "write-all", "current"].map(|name| tag(out, name));
    assert_eq!(tags(&without), ["stale", "unknown", "stale", "unknown"], "{without}");
    assert_eq!(tags(&with), ["stale", "stale", "stale", "guarded"], "{with}");
    assert!(with.contains("\u{26a0} saw version behind  \u{2014} pins saw 0.20.1, latest release is 0.21.0\n"), "{with}");
}

#[test]
fn drift_that_could_not_compare_a_pin_says_so_and_fails() {
    let isolated = Isolated::new("guard-drift-not-compared").unwrap();
    let repo = repository(&isolated, "app", &pinned_gate());
    for reached in [&RELEASES[..0], &RELEASES[..2], &RELEASES[2..]] {
        let (out, err, status) = run(&isolated, &["drift", &repo], reached, None);
        assert_eq!(status, 2, "{out}{err}");
        assert!(out.contains("\u{2022} freshness unknown \u{2014} couldn't reach"), "{out}");
        assert!(out.contains("Checked 1 repository: 0 UNPROTECTED, 1 not compared with the latest release.\nGitHub's release list could not be read."), "{out}");
    }
    assert_eq!(run(&isolated, &["drift", &repo], &RELEASES, None).2, 0);
}

#[test]
fn drift_says_why_an_outdated_pin_has_no_issue() {
    let isolated = Isolated::new("guard-drift-behind").unwrap();
    let repo = repository(&isolated, "app", &pinned_gate().replace("0.21.0", "0.20.1"));
    let (out, err, status) = run(&isolated, &["drift", &repo], &RELEASES, None);
    assert_eq!(status, 2, "{out}{err}");
    assert!(out.contains("\u{26a0}  pin behind (couldn't resolve owner/repo to file the issue)"), "{out}");
    assert!(out.contains("Checked 1 repository: 0 UNPROTECTED, 1 with a stale pin, 1 issue(s) not filed.\nTo file an issue for a repository whose GitHub name is not known, run `saw guard drift --repo OWNER/NAME`.\n"), "{out}");
}

#[test]
fn drift_fails_and_says_why_when_an_outdated_gate_was_not_compared_in_full() {
    let isolated = Isolated::new("guard-drift-behind-unread").unwrap();
    let outdated = pinned_gate().replace(LATEST_SHA, &"b".repeat(40));
    let repo = tracked_repository(&isolated, "app", &outdated);
    let (out, err, status) = run(&isolated, &["drift", &repo], &[&open_issue()[..], &RELEASES[..2]].concat(), Some(TokenSource::Gh));
    assert_eq!(status, 2, "{out}{err}");
    assert!(out.contains("pin behind \u{2014} updated drift issue #4 \u{b7} not compared in full: couldn't reach the saw releases API"), "{out}");
    assert!(out.contains("1 with a stale pin, 1 not compared with the latest release.\nGitHub's release list could not be read."), "{out}");
    let (out, err, status) = run(&isolated, &["drift", &repo], &[&open_issue()[..], &RELEASES[..]].concat(), Some(TokenSource::Gh));
    assert!(status == 0 && !out.contains("not compared"), "{out}{err}");
}

#[test]
fn a_release_read_at_the_second_try_is_not_called_unread() {
    let isolated = Isolated::new("guard-second-try").unwrap();
    let repo = repository(&isolated, "app", &pinned_gate().replace("0.21.0", "latest"));
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let transport = |request: &Request| match request.url.ends_with(RELEASES[1].0) && asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
        true => answered(&[])(request),
        false => answered(&RELEASES)(request),
    };
    let (out, _, status) = run_through(&isolated, &["check", &repo, "--fail"], &transport, None);
    assert_eq!(status, 1, "{out}");
    assert!(out.contains("up to date  (latest v1.4.0)") && !out.contains("could not be read"), "{out}");
}

#[test]
fn an_open_drift_issue_stays_open_while_a_pin_is_not_compared() {
    let isolated = Isolated::new("guard-drift-issue-stays").unwrap();
    let repo = tracked_repository(&isolated, "app", &pinned_gate());
    let open = open_issue();
    let (out, _, status) = run(&isolated, &["drift", &repo], &[&open[..], &RELEASES[..2]].concat(), Some(TokenSource::Gh));
    assert!(status == 2 && !out.contains("closed"), "{out}");
    let (out, err, status) = run(&isolated, &["drift", &repo], &[&open[..], &RELEASES[..]].concat(), Some(TokenSource::Gh));
    assert!(status == 0 && out.contains("(closed the issue)"), "{out}{err}");
}

#[test]
fn a_workflow_running_saw_is_a_gate_that_cannot_be_tracked() {
    let isolated = Isolated::new("guard-saw-run").unwrap();
    let repo = repository(&isolated, "app", "on: push\njobs:\n  a:\n    steps:\n      - run: saw scan . # here\n");
    let (out, _, status) = run(&isolated, &["check", &repo, "--fail"], &RELEASES, None);
    assert_eq!(status, 1);
    assert!(out.contains("runs a worm scan via a direct `saw` step."), "{out}");
}

/// The pinned gate, started as given.
fn pinned_gate_started(starts: &str) -> String {
    let jobs = pinned_gate();
    format!("{starts}\n{}", jobs.strip_prefix("on: pull_request\n").unwrap())
}

const RUNS_ON_NO_PULL_REQUEST: &str = "runs on no pull request  \u{2014} its workflow starts on neither a pull request nor a push, so it cannot stop an infected change. Add `pull_request:` under its `on:`.";

#[test]
fn a_gate_that_starts_on_no_change_is_named_and_not_verified() {
    let isolated = Isolated::new("guard-no-change").unwrap();
    let saw_step = "jobs:\n  a:\n    steps:\n      - run: saw scan .\n";
    for (at, starts) in ["on: workflow_dispatch", "on: [schedule, workflow_dispatch]", "on:\n  schedule:\n    - cron: '0 6 * * 1'\n  release:"].into_iter().enumerate() {
        for (kind, workflow) in [("action", pinned_gate_started(starts)), ("step", format!("{starts}\n{saw_step}"))] {
            let repo = repository(&isolated, &format!("{kind}-{at}"), &workflow);
            let (out, err, status) = run(&isolated, &["check", "--fail", &repo], &RELEASES, None);
            assert_eq!((out.matches(RUNS_ON_NO_PULL_REQUEST).count(), status), (1, 1), "{starts} {kind}: {out}{err}");
        }
    }
}

#[test]
fn a_gate_that_may_start_on_a_change_is_not_said_to_scan_none() {
    let isolated = Isolated::new("guard-some-change").unwrap();
    for (at, starts) in ["on: pull_request", "on: [schedule, push]", "on: merge_group", "on: workflow_call", "on:\n  workflow_run:\n    workflows: [CI]"].into_iter().enumerate() {
        let repo = repository(&isolated, &format!("app-{at}"), &pinned_gate_started(starts));
        let (out, err, status) = run(&isolated, &["check", "--fail", &repo], &RELEASES, None);
        assert!(!out.contains("runs on no pull request") && status == 0, "{starts}: {out}{err}");
    }
}

#[test]
fn a_scheduled_gate_beside_one_that_scans_pull_requests_is_not_named() {
    let isolated = Isolated::new("guard-scheduled-beside").unwrap();
    let beside = [("a saw step", "on: pull_request\njobs:\n  a:\n    steps:\n      - run: saw scan .\n".to_string()), ("a reusable workflow", pinned_gate_started("on: workflow_call"))];
    for (at, (kind, second)) in beside.into_iter().enumerate() {
        let repo = repository(&isolated, &format!("app-{at}"), &pinned_gate_started("on: schedule"));
        fs::write(Path::new(&repo).join(".github/workflows/second.yml"), second).unwrap();
        let (out, err, status) = run(&isolated, &["check", "--fail", &repo], &RELEASES, None);
        assert!(!out.contains("runs on no pull request") && status == 0, "{kind}: {out}{err}");
    }
}

#[test]
fn drift_without_a_repository_to_file_in_prints_its_document_and_touches_no_issue() {
    let isolated = Isolated::new("guard-drift").unwrap();
    let repo = repository(&isolated, "app", "on: push\njobs: {}\n");
    let (out, err, status) = run(&isolated, &["drift", &repo, "--json"], &RELEASES, None);
    assert_eq!(status, 2, "{err}");
    let document: Json = serde_json::from_str(&out).unwrap();
    assert_eq!(document["schema_version"], 1);
    assert_eq!(document["results"][0]["state"], "no-gate");
    assert_eq!(document["results"][0]["issue_action"], "none");
    assert_eq!(document["results"][0]["detail"], "couldn't resolve owner/repo to file the issue");
    assert!(err.contains("\u{26a0}  UNPROTECTED \u{2014} no worm gate (couldn't resolve owner/repo to file the issue)"), "{err}");
    assert!(!err.contains('\u{fe0f}'), "{err}");
}

#[test]
fn a_repository_no_sign_in_reaches_is_named_and_the_others_are_still_checked() {
    let isolated = Isolated::new("guard-app").unwrap();
    for command in ["check", "drift"] {
        let (out, err, _) = run(&isolated, &[command, "--remote", "acme/shut", "acme/app", "-j", "1"], &RELEASES, Some(TokenSource::GithubApp));
        assert!(out.contains("[2/2] acme/shut") && out.contains("no GitHub sign-in can reach acme/shut"), "{out}{err}");
        assert!(out.contains("[1/2] acme/app"), "{out}{err}");
        assert!(!err.contains("not yet available"), "{err}");
    }
}

/// Add a workflow beside the gate of a repository, with a step of its own pinned as given.
fn weekly_step(repo: &str, action_ref: &str, version: &str) {
    let text = pinned_gate().replace("on: pull_request", "on: schedule").replace("  scan:", "  weekly:").replace(LATEST_SHA, action_ref).replace("0.21.0", version);
    fs::write(Path::new(repo).join(".github/workflows/weekly.yml"), text).unwrap();
}

#[test]
fn every_step_is_compared_and_an_outdated_one_fails_the_check() {
    let isolated = Isolated::new("guard-every-step").unwrap();
    let repo = repository(&isolated, "app", &pinned_gate());
    weekly_step(&repo, LATEST_SHA, "0.21.0");
    let (out, _, status) = run(&isolated, &["check", &repo, "--fail"], &RELEASES, None);
    assert!(status == 0 && !out.contains("another step"), "{out}");
    weekly_step(&repo, &"b".repeat(40), "0.20.1");
    let (out, _, status) = run(&isolated, &["check", &repo, "--fail"], &RELEASES, None);
    assert_eq!(status, 1, "{out}");
    let place = "`.github/workflows/weekly.yml` (job \u{201c}weekly\u{201d}): ";
    assert!(out.contains(&format!("another step is behind latest  \u{2014} {place}pinned bbbbbbbbbbbb\u{2026}, v1.4.0 is aaaaaaaaaaaa\u{2026}")), "{out}");
    assert!(out.contains(&format!("another step's saw version is behind  \u{2014} {place}pins saw 0.20.1, latest release is 0.21.0")), "{out}");
    assert!(out.contains("Run `saw guard setup` to update it."), "{out}");
    weekly_step(&repo, "v1", "latest");
    let (out, _, status) = run(&isolated, &["check", &repo, "--fail"], &RELEASES, None);
    assert!(status == 1 && out.contains("another step is not pinned to a commit SHA") && out.contains("uses @v1; pin a SHA"), "{out}");
    assert!(out.contains(&format!("another step not compared  \u{2014} {place}")), "{out}");
}

#[test]
fn an_outdated_step_beside_a_current_gate_keeps_the_drift_issue_open_and_is_named_in_it() {
    let isolated = Isolated::new("guard-drift-every-step").unwrap();
    let repo = tracked_repository(&isolated, "app", &pinned_gate());
    weekly_step(&repo, &"b".repeat(40), "0.21.0");
    let sent = std::sync::Mutex::new(Vec::new());
    let script = [&RELEASES[..], &open_issue()].concat();
    let answers = answered(&script);
    let transport = |request: &Request| {
        if let Some(body) = &request.body {
            sent.lock().unwrap().push(String::from_utf8_lossy(body).into_owned());
        }
        answers(request)
    };
    let (out, err, status) = run_through(&isolated, &["drift", &repo], &transport, Some(TokenSource::Gh));
    let sent = sent.into_inner().unwrap();
    assert!(status == 0 && out.contains("pin behind \u{2014} updated drift issue #4"), "{out}{err}");
    assert!(sent.len() == 1 && sent[0].contains("The SAW Guard step of job `weekly` in `.github/workflows/weekly.yml` is out of date: its action pin") && !sent[0].contains("closed"), "{sent:?}");
}

#[test]
fn an_issue_names_the_first_outdated_steps_and_counts_the_others() {
    let isolated = Isolated::new("guard-drift-many-steps").unwrap();
    let repo = tracked_repository(&isolated, "app", &pinned_gate());
    let outdated = pinned_gate().replace("on: pull_request", "on: schedule").replace(LATEST_SHA, &"b".repeat(40));
    let sent_for = |steps: usize| {
        for at in 0..steps {
            fs::write(Path::new(&repo).join(format!(".github/workflows/step-{at}.yml")), &outdated).unwrap();
        }
        let sent = std::sync::Mutex::new(String::new());
        let script = [&RELEASES[..], &open_issue()].concat();
        let answers = answered(&script);
        let transport = |request: &Request| {
            sent.lock().unwrap().push_str(&request.body.as_deref().map(String::from_utf8_lossy).unwrap_or_default());
            answers(request)
        };
        run_through(&isolated, &["drift", &repo], &transport, Some(TokenSource::Gh));
        sent.into_inner().unwrap()
    };
    let named = |sent: &str| sent.matches("The SAW Guard step of job").count();
    let (twenty, one_more, many) = (sent_for(20), sent_for(21), sent_for(60));
    assert!(named(&twenty) == 20 && !twenty.contains("out of date."), "{twenty}");
    assert!(named(&one_more) == 20 && one_more.contains("One more step is out of date."), "{one_more}");
    assert!(named(&many) == 20 && many.contains("40 more steps are out of date."), "{many}");
}

#[cfg(unix)]
#[test]
fn names_from_a_repository_reach_the_terminal_without_control_characters() {
    let isolated = Isolated::new("guard-names").unwrap();
    let hostile = pinned_gate().replace("  scan:\n", "  scan:\n    name: \"scan\\e[2J\\a\"\n").replace("pr-comment: true", "pr-comment: true, \"x\\e[2J\": 1");
    let repo = repository(&isolated, "a\u{1b}[2Jb", &hostile);
    let workflows = Path::new(&repo).join(".github/workflows");
    fs::rename(workflows.join("scan.yml"), workflows.join("s\u{1b}]0;t\u{7}.yml")).unwrap();
    let beside = repository(&isolated, "beside", &hostile);
    for argv in [&["check", &repo][..], &["check", &repo, &beside, "-j", "2"], &["drift", &repo]] {
        let (out, err, _) = run(&isolated, argv, &RELEASES, None);
        assert!(argv[0] == "drift" || out.contains("SAW Guard gate found \u{2014} .github/workflows/s ]0;t .yml (job \u{201c}scan [2J \u{201d})"), "{out:?}");
        assert!(!(out.clone() + &err).contains(|ch: char| ch.is_control() && ch != '\n'), "{out:?}{err:?}");
    }
}

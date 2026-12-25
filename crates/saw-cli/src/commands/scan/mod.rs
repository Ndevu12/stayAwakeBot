//! `saw scan`: the command line it accepts, and its run.

mod database_gate;
mod delivery;
mod github_sign_in;
mod local;
mod nothing_found;
mod planning;
mod progress;
mod remote;
mod run;
mod targets;
mod this_system;

use crate::arguments::{Command, Count, Opt, Positional};
use crate::commands::shared_options;

pub use github_sign_in::{github_sign_in, signed_out, with_app_minting};
pub use run::{ScanRun, run};
pub use this_system::scanned_into;

/// Return the `scan` command.
pub fn command() -> Command {
    Command {
        name: "scan",
        aliases: &["s", "sc"],
        help: Some("hunt supply-chain worms (read-only)"),
        description: "Hunt supply-chain worms across repositories or directories. Read-only. The full report renders to the terminal, and its last line is the verdict; a scan that could not complete never reports clean. `saw fix` removes what it finds.",
        examples: &[
            ("saw scan", "the last line of the report is the verdict"),
            ("saw scan ./svc-a ./svc-b", "specific local paths"),
            ("saw scan src/app/loader.js", "one directory, or one file"),
            ("saw scan --org your-org -j 8", "a whole org, 8 repos at once"),
            ("saw scan --deep", "content-scan installed dependency code"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::repeated(&["-p", "--path"], "extra_paths", Some("PATH"), "additional target (repeatable)").naming_a_path(),
            Opt::value(&["-c", "--config"], "config", None, "config file (default: config/security.yml when present)").naming_a_path(),
            Opt::flag(&["-r", "--remote"], "remote", "scan GitHub repos instead of local: ad-hoc --user/--org/owner-repo, else configured targets, else your own repos"),
            Opt::repeated(&["--user"], "user", Some("USER"), "scan this GitHub user's repos (repeatable; implies --remote)"),
            Opt::repeated(&["--org"], "org", Some("ORG"), "scan this GitHub org's repos (repeatable; implies --remote)"),
            Opt::flag(&["--no-advisories"], "no_advisories", "suppress the dependency CVE-advisory section. A scan reports malware AND known CVEs (from the offline DB) by default; advisories never change the verdict, so this only quiets the output."),
            Opt::flag(&["-x", "--external"], "external_audit", "also run INSTALLED external auditors (osv-scanner, …) and fold their vulns into the advisory tier. OPT-IN — this leaves the offline sandbox: it spawns subprocesses and a tool may send your dependency list to its own servers. Absent tools are skipped; never changes the verdict."),
            Opt::flag(&["--deep"], "deep", "also content-scan the CODE of installed npm dependency packages (node_modules), not just their entry points, for known loader fingerprints. Catches a payload buried in a non-entry file of a vendored package. OPT-IN — it reads every dependency source file, so a large node_modules adds 10–60s; FP-safe (confirmed fingerprints only, never the heuristics that flag minified code). Without it, the scan notes what it skipped."),
            Opt::flag(&["--history"], "history", "also read what the repository still stores on other branches, tags and earlier commits. Reported as coverage; never changes the verdict, because nothing stored there runs on clone or on build."),
            Opt::flag(&["--branches"], "branches", "also judge the files of every branch this clone holds, each as if it were checked out, and name the branches on each finding. Counts in the verdict. A branch that cannot be read is listed, and the result is then not clean."),
            Opt::value(&["--base"], "base", Some("REF"), "say of each finding whether REF already has it or this change brings it, for a pull request check. REF is a whole name, such as refs/remotes/origin/main, or a whole commit id. Never changes the verdict."),
            Opt::flag(&["--require-db"], "require_db", "fail if the advisory DB is absent, was saved by an older saw, or fails its integrity check, instead of falling back to the inline malware seed — for CI gates that must not silently lose coverage. Default is fail-open (degrade to the seed)."),
            shared_options::deadline("stop the scan after SECONDS; the report keeps the targets it finished and marks the rest incomplete"),
            shared_options::jobs_option("scan up to N targets concurrently (a multi-repo sweep). Default AUTO: one target runs sequentially, several use one worker per CPU core. Pass a number to cap it, `-j 1` to force sequential (reproducible / low-load), or `auto`."),
            Opt::flag(&["--pager"], "pager", "page the report through $PAGER (less); off by default — the report prints straight through and a big sweep's full detail goes to a file"),
            Opt::flag(&["--json"], "json", "emit machine-readable JSON to stdout (full evidence; progress on stderr)"),
            shared_options::progress(),
            Opt::value(&["--sarif"], "sarif", Some("FILE"), "write a SARIF 2.1.0 report to FILE for code-scanning (evidence redacted)").naming_a_path(),
            Opt::value(&["-d", "--reports-dir"], "reports_dir", Some("DIR"), "also write latest.json + latest.md into DIR (evidence redacted)").naming_a_path(),
            Opt::flag(&["--alert"], "alert", "push the durable record in-pass: GitHub issue + Slack"),
        ],
        positionals: vec![Positional::new("paths", Count::AnyNumber).naming_paths().shown_as("TARGETS").explained("local paths — a repository, a directory or a single file; or, with --remote, owner/repo slugs. Omit to scan configured targets, else every repository under your home folder; `.` is the folder you are in.")],
        ..Command::default()
    }
}

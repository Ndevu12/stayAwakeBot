//! `saw fix amend` in a sparse checkout takes a payload out of a file the folder leaves out.
#![cfg(unix)]

#[path = "../../saw-git/tests/support/mod.rs"]
mod support;

use std::cell::Cell;
use std::path::{Path, PathBuf};

use saw_act::amend::history::{CommittedFiles, Placing, VersionScan, VersionsScanned};
use saw_act::amend::rewrite::{Found, RewriteGithub, RewriteRun, Rewritten, rewrite_history};
use saw_act::fix::FolderScan;
use saw_act::remediation::changes::GitignoreMarkers;
use saw_act::remediation::oracle::ContentJudge;
use saw_git::history::GitRepo;
use saw_git::history::reads::ObjectReads;
use saw_git::pushed::Introduced;
use saw_git::{Folders, Git};
use saw_model::finding::Finding;
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;
use serde_json::json;

const MARK: &str = "a marked payload";

struct MarkJudge;

impl ContentJudge for MarkJudge {
    fn confirms(&self, content: &[u8], _path: &str, _is_symlink: bool) -> Option<String> {
        String::from_utf8_lossy(content).contains(MARK).then(|| "payload".to_string())
    }
}

/// Finds the mark in the versions and the commits of one repository.
struct MarkScan<'a> {
    objects: &'a GitRepo<'a>,
    commits_scanned: Cell<usize>,
}

impl MarkScan<'_> {
    fn carries(&self, version: &str) -> bool {
        self.objects.blob_bytes(version).is_some_and(|bytes| String::from_utf8_lossy(&bytes).contains(MARK))
    }
}

impl VersionScan for MarkScan<'_> {
    fn scan(&self, _repo: &Path, _display: &str, versions: &[Introduced]) -> VersionsScanned {
        let found = versions.iter().enumerate().filter(|(_, version)| self.carries(&version.oid));
        VersionsScanned { findings: found.map(|(at, version)| (finding(&version.path.with_surrogates_replaced()), Some(at))).collect(), ..VersionsScanned::default() }
    }
}

impl CommittedFiles for MarkScan<'_> {
    fn scan_commit(&self, _repo: &Path, commit: &str) -> Option<FolderScan> {
        self.commits_scanned.set(self.commits_scanned.get() + 1);
        let stored = |path: &&str| self.objects.entry_at(commit, &SurrogateText::from(*path)).flatten();
        let carried = ["near/a.txt", "far/b.txt"].into_iter().filter(|path| stored(path).is_some_and(|entry| self.carries(&entry.oid)));
        Some(FolderScan { findings: carried.map(finding).collect(), ..FolderScan::default() })
    }

    fn scan_checkout(&self, repo: &Path, commit: &str, _files: Vec<PathBuf>) -> Option<FolderScan> {
        self.scan_commit(repo, commit)
    }
}

fn sandboxed_git(isolated: &Isolated) -> Git {
    let mut environment = isolated.sandbox().env().os_variables().clone();
    environment.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    Git::new(Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() }, environment)
}

fn finding(path: &str) -> Finding {
    serde_json::from_value(json!({"signature_id": "payload", "category": "worm", "severity": "critical", "path": path,
        "description": "payload", "remediation": "remove-file", "confidence": "confirmed", "related_paths": [], "payload_paths": [],
        "refs": [], "composed_evidence": false, "advisory_only": false, "line": null, "evidence": null, "vector": null,
        "commit_sha": null, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null,
        "package_name": null, "reference": null, "also_reads": []}))
    .unwrap()
}

#[test]
fn a_payload_in_a_file_the_folder_leaves_out_is_taken_out_of_the_history() {
    let forms: [(&str, &[&str]); 3] = [("cone", &["--cone", "near"]), ("sparse-index", &["--cone", "--sparse-index", "near"]), ("patterns", &["--no-cone", "/*", "!/far/"])];
    for (name, options) in forms {
        let isolated = Isolated::new(&format!("amend-sparse-{name}")).unwrap();
        let repo = isolated.folder("repo").unwrap();
        let run = |args: &[&str]| support::fixture_git(isolated.sandbox().env().os_variables(), &repo, args, &[]);
        run(&["init", "-q", "-b", "main"]);
        for (key, value) in [("user.name", "Your Name"), ("user.email", "you@example.com"), ("commit.gpgsign", "false")] {
            run(&["config", key, value]);
        }
        for (file, text) in [("repo/near/a.txt", "one\n"), ("repo/far/b.txt", MARK), ("repo/near/a.txt", "two\n")] {
            isolated.file(file, text.as_bytes()).unwrap();
            run(&["add", "-A"]);
            run(&["commit", "-q", "-m", file]);
        }
        run(&[&["sparse-checkout", "set"], options].concat());
        assert!(!repo.join("far").exists(), "{name}");

        let git = sandboxed_git(&isolated);
        let objects = GitRepo::new(&repo, &git, None);
        let (markers, scan) = (GitignoreMarkers::new(&[]).unwrap(), MarkScan { objects: &objects, commits_scanned: Cell::new(0) });
        let placing = Placing { signatures: &[], gitignore_markers: &markers, judge: &MarkJudge };
        let github = RewriteGithub { signing_keys: &Vec::new, account: &|| None, remote_head: &|_| Some(None) };
        let rewrite = RewriteRun {
            git: &git,
            scratch: isolated.sandbox().scratch(),
            repo: &repo,
            display: "repo",
            slug: "your-org/your-repo",
            token: None,
            environment: isolated.sandbox().env(),
            placing: &placing,
            versions: &scan,
            committed: &scan,
            github: &github,
            operator_context: None,
            keep_operator_changes: true,
        };
        let rewritten = rewrite_history(&rewrite, &FolderScan::default(), None, &mut Found::default());
        let ready = match rewritten {
            Rewritten::Ready(ready) => ready,
            Rewritten::Refused(refusal) => panic!("{name}: {:?}", refusal.reasons),
        };
        assert_eq!((scan.commits_scanned.get(), ready.removed.as_slice()), (1, ["far/b.txt".to_string()].as_slice()), "{name}");
        assert_eq!(run(&["ls-tree", "-r", "--name-only", "HEAD"]).trim(), "near/a.txt", "{name}");
        assert_eq!(run(&["status", "--porcelain"]).trim(), "", "{name}");
        assert!(!repo.join("far").exists(), "{name}");
    }
}

//! Tests collecting evidence from local fixture repositories through stand-ins for GitHub: recovery,
//! the manifest and its verification, an empty repository, and one failure among several.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_domains::investigate::collect::{ActivitySource, CollectRun, Collected, RepositoryCopier, collect_accounts, collect_repositories, verify_evidence};
use saw_git::branch_deletion::BranchTip;
use saw_git::remote::GitRunner;
use saw_git::{Folders, Git};
use saw_platform::network::github::repositories::Account;
use saw_platform::programs::{Asker, FolderAsker};
use saw_platform::sandbox::Isolated;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

const SLUG: &str = "your-org/your-repo";
const EMPTY_SLUG: &str = "your-org/empty-repo";
const UNSERVED: &str = "dddddddddddddddddddddddddddddddddddddddd";
const NO_COMMIT: &str = "0000000000000000000000000000000000000000";

/// Runs the fixture's own git in a folder, hooks off, and gives whether it succeeded and what it printed.
fn git_in(git: &Git, folder: &Path, args: &[&str]) -> (bool, String, String) {
    let mut environment = git.inherited.clone();
    environment.insert("GIT_CONFIG_GLOBAL".into(), "/dev/null".into());
    let asker = FolderAsker { folder: folder.to_path_buf(), environment, input: None, timeout: Duration::from_secs(60) };
    let program = saw_git::real_git(&git.inherited).expect("git is on PATH").display().to_string();
    let settings = ["-c", "core.hooksPath=/dev/null", "-c", "user.name=Ada", "-c", "user.email=ada@example.test", "-c", "commit.gpgsign=false"];
    let argv: Vec<String> = std::iter::once(program).chain(settings.iter().chain(args).map(|arg| arg.to_string())).collect();
    let done = asker.ask(&argv).expect("git ran and finished in time");
    (done.code == Some(0), String::from_utf8_lossy(&done.stdout).trim().to_string(), String::from_utf8_lossy(&done.stderr).into_owned())
}

/// Runs the fixture's own git as `git_in` does, and gives what it printed once it succeeded.
fn must(git: &Git, folder: &Path, args: &[&str]) -> String {
    let (succeeded, printed, said) = git_in(git, folder, args);
    assert!(succeeded, "git {args:?}: {said}");
    printed
}

/// A fixture GitHub: the repositories by slug, their push logs, and saw's git for the mirrors.
struct FixtureGithub {
    git: Git,
    origins: Vec<(String, PathBuf, Option<String>)>,
}

impl FixtureGithub {
    fn new(isolated: &Isolated) -> FixtureGithub {
        let mut env = isolated.sandbox().env().os_variables().clone();
        env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        FixtureGithub { git: Git::new(folders, env), origins: Vec::new() }
    }

    fn origin(&self, slug: &str) -> &Path {
        &self.origins.iter().find(|(named, _, _)| named == slug).expect("a fixture repository").1
    }
}

impl ActivitySource for FixtureGithub {
    fn repositories(&self, _: Account<'_>) -> Result<Vec<String>, String> {
        Ok(self.origins.iter().map(|(slug, _, _)| slug.clone()).collect())
    }

    fn activity(&self, slug: &str) -> Result<Vec<Value>, String> {
        let log = self.origins.iter().find(|(named, _, _)| named == slug).and_then(|(_, _, log)| log.clone()).ok_or("GitHub API error: 404")?;
        Ok(loads(&log).unwrap().as_list().unwrap().iter().collect())
    }
}

impl RepositoryCopier for FixtureGithub {
    fn mirror(&self, slug: &str, destination: &Path) -> bool {
        must(&self.git, destination.parent().unwrap(), &["clone", "-q", "--mirror", "--no-local", &self.origin(slug).to_string_lossy(), &destination.to_string_lossy()]);
        true
    }

    fn branches(&self, slug: &str) -> Option<Vec<BranchTip>> {
        let listed = must(&self.git, self.origin(slug), &["for-each-ref", "--format=%(refname:strip=2) %(objectname)", "refs/heads"]);
        let tips = listed.lines().filter_map(|line| line.split_once(' ')).map(|(name, commit)| BranchTip { name: name.into(), commit: commit.into() });
        Some(tips.collect())
    }

    fn fetch_commits(&self, slug: &str, mirror: &Path, commits: &[String]) {
        let origin = self.origin(slug).to_string_lossy().into_owned();
        for commit in commits {
            git_in(&self.git, mirror, &["fetch", "-q", "--no-tags", &origin, commit]);
        }
    }

    fn runner(&self) -> &dyn GitRunner {
        &self.git
    }
}

/// Adds a repository whose push log names a commit on no ref, a pull-request head and an unserved id.
fn infected_repository(isolated: &Isolated, github: &mut FixtureGithub) -> (String, String) {
    let origin = isolated.folder("origins/your-repo").unwrap();
    let git = &github.git;
    must(git, &origin, &["init", "-q", "-b", "main"]);
    must(git, &origin, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
    fs::write(origin.join("a.txt"), "one\n").unwrap();
    must(git, &origin, &["add", "a.txt"]);
    must(git, &origin, &["commit", "-qm", "first"]);
    let first = must(git, &origin, &["rev-parse", "HEAD"]);
    must(git, &origin, &["commit", "-q", "--allow-empty", "-m", "pulled"]);
    let pulled = must(git, &origin, &["rev-parse", "HEAD"]);
    must(git, &origin, &["update-ref", "refs/pull/1/head", &pulled]);
    must(git, &origin, &["commit", "-q", "--allow-empty", "-m", "erased"]);
    let erased = must(git, &origin, &["rev-parse", "HEAD"]);
    must(git, &origin, &["reset", "-q", "--hard", &first]);
    let log = format!(
        r#"[{{"activity_type": "force_push", "ref": "refs/heads/main", "before": "{erased}", "after": "{first}", "actor": {{"login": "someone"}}}},
            {{"activity_type": "push", "ref": "refs/heads/main", "before": "{pulled}", "after": "{erased}"}},
            {{"activity_type": "branch_creation", "ref": "refs/heads/gone", "before": "{NO_COMMIT}", "after": "{UNSERVED}"}}]"#
    );
    github.origins.push((SLUG.into(), origin, Some(log)));
    (erased, pulled)
}

fn collect(isolated: &Isolated, github: &FixtureGithub, slugs: &[&str]) -> (Collected, PathBuf, Vec<String>) {
    let evidence = isolated.folder("out").unwrap().join("evidence");
    let mirrors = isolated.sandbox().scratch().new_dir("an investigation", None).unwrap();
    let run = CollectRun { saw_version: "9.9.9", collected_at: "2026-12-31T00:00:00Z", evidence: &evidence, mirrors: &mirrors };
    let mut warnings = Vec::new();
    let slugs: Vec<String> = slugs.iter().map(|slug| slug.to_string()).collect();
    let collected = collect_repositories(github, github, &["your-org".into()], &slugs, &run, &mut |said: &str| warnings.push(said.to_string())).unwrap();
    (collected, evidence, warnings)
}

#[test]
fn a_commit_only_the_push_log_names_is_pinned_and_an_unserved_one_is_unretrievable() {
    let isolated = Isolated::new("investigate-collect-recovery").unwrap();
    let mut github = FixtureGithub::new(&isolated);
    let (erased, pulled) = infected_repository(&isolated, &mut github);
    let (collected, evidence, warnings) = collect(&isolated, &github, &[SLUG]);
    let record = &collected.repositories[0].1;
    assert_eq!((record.recovered.clone(), record.unretrievable.clone()), (vec![erased.clone()], vec![UNSERVED.to_string()]));
    assert!(record.failure.is_none() && !record.empty_repository && warnings.is_empty(), "{record:?} {warnings:?}");
    let heads = must(&github.git, &evidence, &["bundle", "list-heads", "your-org/your-repo.bundle"]);
    assert!(heads.contains(&format!("{erased} refs/recovered/{erased}")), "{heads}");
    assert!(heads.contains(&format!("{pulled} refs/pull/1/head")) && !heads.contains(&format!("refs/recovered/{pulled}")), "{heads}");
    let written: Value = loads(&fs::read_to_string(evidence.join("your-org/your-repo.pushlog.json")).unwrap()).unwrap();
    assert_eq!(written.as_list().map(|events| events.iter().count()), Some(3));
}

#[test]
fn the_manifest_verifies_and_a_changed_byte_names_the_file_that_changed() {
    let isolated = Isolated::new("investigate-collect-manifest").unwrap();
    let mut github = FixtureGithub::new(&isolated);
    infected_repository(&isolated, &mut github);
    let (collected, evidence, _) = collect(&isolated, &github, &[SLUG]);
    let paths: Vec<&str> = collected.manifest.files.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(paths, ["your-org/your-repo.bundle", "your-org/your-repo.collect.json", "your-org/your-repo.pushlog.json"]);
    assert_eq!(verify_evidence(&evidence).map(|verified| verified.manifest), Ok(collected.manifest.clone()));
    let changed = evidence.join("your-org/your-repo.pushlog.json");
    let mut bytes = fs::read(&changed).unwrap();
    bytes[3] ^= 1;
    fs::write(&changed, bytes).unwrap();
    assert_eq!(verify_evidence(&evidence).unwrap_err().file, "your-org/your-repo.pushlog.json");
}

#[test]
fn an_empty_repository_holds_no_bundle_and_says_so_and_a_failed_one_leaves_the_rest() {
    let isolated = Isolated::new("investigate-collect-empty").unwrap();
    let mut github = FixtureGithub::new(&isolated);
    let empty = isolated.folder("origins/empty-repo").unwrap();
    must(&github.git, &empty, &["init", "-q", "-b", "main"]);
    github.origins.push((EMPTY_SLUG.into(), empty, Some("[]".into())));
    let unread = isolated.folder("origins/unread-repo").unwrap();
    github.origins.push(("your-org/unread-repo".into(), unread, None));
    let (collected, evidence, warnings) = collect(&isolated, &github, &["your-org/unread-repo", EMPTY_SLUG]);
    let (unread_record, empty_record) = (&collected.repositories[0].1, &collected.repositories[1].1);
    assert!(unread_record.failure.as_deref().is_some_and(|failure| failure.contains("push log could not be read")), "{unread_record:?}");
    assert!(warnings.iter().any(|said| said.contains("your-org/unread-repo")), "{warnings:?}");
    assert!(empty_record.empty_repository && empty_record.failure.is_none(), "{empty_record:?}");
    assert!(!evidence.join("your-org/empty-repo.bundle").exists());
    assert!(verify_evidence(&evidence).is_ok());
}

#[test]
fn a_named_repository_is_collected_alone_or_once_beside_its_account() {
    let isolated = Isolated::new("investigate-collect-named").unwrap();
    let mut github = FixtureGithub::new(&isolated);
    infected_repository(&isolated, &mut github);
    for (folder, accounts) in [("both", vec![Account::Organization("your-org")]), ("alone", Vec::new())] {
        let mirrors = isolated.sandbox().scratch().new_dir("an investigation", None).unwrap();
        let evidence = isolated.folder(folder).unwrap().join("evidence");
        let run = CollectRun { saw_version: "9.9.9", collected_at: "2026-12-31T00:00:00Z", evidence: &evidence, mirrors: &mirrors };
        let named = [SLUG.to_string(), SLUG.to_uppercase()];
        let collected = collect_accounts(&github, &github, &accounts, &named, &run, &mut |_: &str| {}).unwrap();
        let slugs: Vec<&str> = collected.repositories.iter().map(|(slug, _)| slug.as_str()).collect();
        assert_eq!((slugs, collected.manifest.accounts.clone()), (vec![SLUG], vec!["your-org".to_string()]), "{folder}");
        assert!(evidence.join("your-org").join("your-repo.bundle").is_file(), "{folder}");
    }
}

#[test]
fn a_link_an_unlisted_folder_or_accounts_that_differ_from_its_folders_are_refused_before_any_digest() {
    use saw_model::documents::evidence_manifest::{EvidenceFile, EvidenceManifest};
    let isolated = Isolated::new("investigate-collect-hostile").unwrap();
    let mut github = FixtureGithub::new(&isolated);
    infected_repository(&isolated, &mut github);
    let (collected, evidence, _) = collect(&isolated, &github, &[SLUG]);
    let outside = isolated.folder("outside").unwrap();
    fs::write(outside.join("id_rsa"), "not a real key\n").unwrap();
    let rewrite = |change: &dyn Fn(&mut EvidenceManifest)| {
        let mut manifest = collected.manifest.clone();
        change(&mut manifest);
        fs::write(evidence.join("manifest.json"), serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
    };

    std::os::unix::fs::symlink(&outside, evidence.join("leak")).unwrap();
    let sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string();
    rewrite(&|manifest| manifest.files.push(EvidenceFile { path: "leak/id_rsa".into(), sha256: sha256.clone(), bytes: 15, source: "x".into(), collected_at: "x".into() }));
    let refusal = verify_evidence(&evidence).unwrap_err();
    assert_eq!((refusal.file.as_str(), refusal.reason.as_str()), ("leak", "is a link: an evidence folder holds none"));
    fs::remove_file(evidence.join("leak")).unwrap();

    rewrite(&|manifest| manifest.files.push(EvidenceFile { path: "../outside/id_rsa".into(), sha256: sha256.clone(), bytes: 15, source: "x".into(), collected_at: "x".into() }));
    assert_eq!(verify_evidence(&evidence).unwrap_err().reason, "names a place outside the evidence folder");

    rewrite(&|manifest| manifest.accounts.push("other-org".into()));
    assert_eq!(verify_evidence(&evidence).unwrap_err().file, "other-org");
    rewrite(&|_| {});
    fs::create_dir(evidence.join("stray")).unwrap();
    assert_eq!(verify_evidence(&evidence).unwrap_err().file, "stray");
    fs::remove_dir(evidence.join("stray")).unwrap();
    let account = SLUG.split('/').next().unwrap();
    fs::create_dir_all(evidence.join(account).join("unlisted").join("deeper")).unwrap();
    let refusal = verify_evidence(&evidence).unwrap_err();
    assert_eq!((refusal.file, refusal.reason.as_str()), (format!("{account}/unlisted"), "is a folder the manifest lists no file in: it was added after collection"));
    fs::remove_dir_all(evidence.join(account).join("unlisted")).unwrap();
    assert_eq!(verify_evidence(&evidence).map(|verified| verified.manifest), Ok(collected.manifest.clone()));
}

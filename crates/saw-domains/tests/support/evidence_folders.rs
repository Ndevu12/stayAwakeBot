//! Builds evidence folders for the tests: real repositories made with the sandbox's git, bundled,
//! with a synthetic push log and collection record beside each.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use saw_engine::policy::{Policy, PolicyRequest, Switches, resolve};
use saw_engine::scan::ScanSession;
use saw_git::real_git;
use saw_platform::deadline::Deadline;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::programs::{Asker, FolderAsker};
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;

/// 2026-12-15T12:00:00Z.
const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };

/// Auditors none of which is installed.
struct NoneInstalled;

impl AuditorPrograms for NoneInstalled {
    fn installed(&self, _name: &str) -> bool {
        false
    }

    fn inside(&self, _name: &str, _folder: &Path) -> bool {
        false
    }

    fn printed(&self, _argv: &[String], _folder: &Path) -> Option<Vec<u8>> {
        None
    }
}

/// Build the inert loader sample saw confirms, from its pieces, like the suite's samples.
pub fn loader_line() -> String {
    ["glo", "bal['!']='inert';", "var _$_", "1e42= 'inert';", "func", "tion s", "fL(w){return w}; var x =s",
     "fL(\"inert\"); ", "glo", "bal[_$_", "1e42[0]]= req", "uire;", "String.from", "CharCode(127);"]
        .concat()
}

/// Resolve the policy of an empty config and open a session over the sandbox.
pub fn opened(isolated: &Isolated) -> (Policy, ScanSession) {
    let config = isolated.file("saw.yml", b"{}\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let session = ScanSession::open(isolated.sandbox().env().clone(), &policy, NOW, Deadline::none(), Arc::new(NoneInstalled)).unwrap();
    (policy, session)
}

/// Run the sandbox's git in a repository with no system or global config and its hooks off, giving what it wrote.
pub fn git(isolated: &Isolated, repo: &Path, args: &[&str]) -> String {
    let inherited = isolated.sandbox().env().os_variables();
    let mut environment: BTreeMap<OsString, OsString> = inherited.clone();
    environment.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    environment.insert("GIT_CONFIG_GLOBAL".into(), "/dev/null".into());
    let asker = FolderAsker { folder: repo.to_path_buf(), environment, input: None, timeout: Duration::from_secs(120) };
    let program = real_git(inherited).expect("a git on the sandbox's PATH").display().to_string();
    let settings = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"];
    let argv: Vec<String> = std::iter::once(program).chain(settings.iter().chain(args).map(|arg| arg.to_string())).collect();
    let out = asker.ask(&argv).expect("git ran and finished in time");
    assert!(out.code == Some(0), "git failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// Make a repository on branch main in the sandbox.
pub fn repository(isolated: &Isolated, name: &str) -> PathBuf {
    let repo = isolated.folder(name).unwrap();
    git(isolated, &repo, &["init", "-q", "-b", "main"]);
    repo
}

/// Write or remove files and commit them, giving the commit's id.
pub fn committed(isolated: &Isolated, repo: &Path, files: &[(&str, Option<&str>)], message: &str) -> String {
    for (name, text) in files {
        let path = repo.join(name);
        match text {
            Some(text) => {
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, text).unwrap();
            }
            None => fs::remove_file(&path).unwrap(),
        }
    }
    git(isolated, repo, &["add", "-A"]);
    git(isolated, repo, &["commit", "-q", "-m", message]);
    git(isolated, repo, &["rev-parse", "HEAD"])
}

/// Bundle a repository into an evidence folder, with its push log and an empty collection record.
pub fn collected(isolated: &Isolated, repo: &Path, evidence: &Path, account: &str, name: &str, push_log: &str) {
    let folder = evidence.join(account);
    fs::create_dir_all(&folder).unwrap();
    let bundle = folder.join(format!("{name}.bundle"));
    git(isolated, repo, &["bundle", "create", "-q", bundle.to_str().unwrap(), "--all"]);
    fs::write(folder.join(format!("{name}.pushlog.json")), push_log).unwrap();
    fs::write(folder.join(format!("{name}.collect.json")), r#"{"recovered": [], "unretrievable": []}"#).unwrap();
}

/// Give one push-log entry as GitHub's activity list writes it.
pub fn logged(kind: &str, actor: &str, time: &str, before: &str, after: &str) -> String {
    format!(r#"{{"id": 1, "before": "{before}", "after": "{after}", "ref": "refs/heads/main", "timestamp": "{time}", "activity_type": "{kind}", "actor": {{"login": "{actor}"}}}}"#)
}

/// Write the manifest collection writes: every file under the evidence with its size and sha256.
pub fn manifested(evidence: &Path, accounts: &[&str]) {
    use saw_model::documents::evidence_manifest::{EvidenceFile, EvidenceManifest, MANIFEST_FILE};
    use sha2::{Digest, Sha256};
    let mut files = Vec::new();
    for account in accounts {
        let mut names: Vec<String> = fs::read_dir(evidence.join(account)).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        for name in names {
            let bytes = fs::read(evidence.join(account).join(&name)).unwrap();
            let sha256: String = Sha256::digest(&bytes).iter().map(|byte| format!("{byte:02x}")).collect();
            let (path, collected_at) = (format!("{account}/{name}"), "2026-12-31T00:00:00Z".to_string());
            files.push(EvidenceFile { source: format!("https://github.com/{path}"), path, sha256, bytes: bytes.len() as u64, collected_at });
        }
    }
    let manifest = EvidenceManifest { saw_version: "test".into(), collected_at: "2026-12-31T00:00:00Z".into(), accounts: accounts.iter().map(|account| account.to_string()).collect(), unlisted_accounts: Vec::new(), files };
    fs::write(evidence.join(MANIFEST_FILE), serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
}

//! Scans of real repositories in a sandbox, giving the judgement, and the inert loader sample they find.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use saw_engine::judge::Judgement;
use saw_engine::planner::PlannedTarget;
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::{LocalRun, ScanSession};
use saw_platform::deadline::Deadline;
use saw_platform::files::path_text;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;

use super::real_repositories::{as_typed, committed, git};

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

/// Scan the target planned for a session's run under a config, giving the judgement.
pub fn judged_under(isolated: &Isolated, config: &str, switches: Switches, planned: &dyn Fn(&LocalRun<'_>) -> PlannedTarget) -> Judgement {
    let config = isolated.file("saw.yml", config.as_bytes()).unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches };
    let policy = resolve(&request).policy.unwrap();
    let session = ScanSession::open(isolated.sandbox().env().clone(), &policy, NOW, Deadline::none(), Arc::new(NoneInstalled)).unwrap();
    let run = session.local_run(&policy, false);
    run.judged(&planned(&run), &"target".into())
}

/// Scan a folder under a config, or its changes after a commit, giving the judgement.
pub fn scanned_with(isolated: &Isolated, folder: &Path, config: &str, switches: Switches, since: Option<(&str, &[&str])>) -> Judgement {
    judged_under(isolated, config, switches, &|run| {
        let plan = run.plan(&[path_text(folder)]).unwrap();
        let whole = plan.targets.first().expect("one target").clone();
        match since {
            Some((commit, files)) => whole.changes_since(commit.to_string(), files.iter().map(Into::into).collect(), Vec::new()),
            None => whole,
        }
    })
}

/// Scan a whole folder under the plain config.
pub fn scanned(isolated: &Isolated, folder: &Path) -> Judgement {
    scanned_with(isolated, folder, "{}\n", Switches::default(), None)
}

/// Make a repository with one clean commit and a `dist` folder.
pub fn repository(isolated: &Isolated) -> PathBuf {
    let repo = as_typed(isolated.folder("repo").unwrap());
    git(isolated, &repo, &["init", "-q", "-b", "main"]);
    fs::create_dir_all(repo.join("dist")).unwrap();
    committed(isolated, &repo, &[("index.js", "module.exports = 1;\n")], "first");
    repo
}

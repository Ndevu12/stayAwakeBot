//! A repository whose hooks scan with a config, and the hooks git runs in it.

use std::path::PathBuf;

use saw_platform::sandbox::Isolated;

use super::Output;
use super::payload_repository::{NO_COMMIT, git, repository, saw};

/// A repository whose hooks were installed with a config.
pub struct Hooked {
    pub sandbox: Isolated,
    pub repo: PathBuf,
    pub config: PathBuf,
}

impl Hooked {
    /// Make a repository, and a config with this text in a folder of its own.
    pub fn with_config(name: &str, config: &str) -> Hooked {
        let sandbox = Isolated::new(name).unwrap();
        let repo = repository(&sandbox);
        let config = sandbox.file("operator/saw.yml", config.as_bytes()).unwrap();
        Hooked { sandbox, repo, config }
    }

    /// Run one of the hooks in the repository, with the config its script names.
    pub fn hook(&self, event: &str, args: &[&str], input: Option<&str>) -> Output {
        let given = [&["hook", "run", "--config", self.config.to_str().unwrap(), event], args].concat();
        saw(&self.sandbox, &self.repo, &given, input.map(str::as_bytes))
    }

    /// Give the commit the repository has checked out.
    pub fn head(&self) -> String {
        git(&self.sandbox, &self.repo, &["rev-parse", "HEAD"])
    }

    /// Run the hook git runs once a clone is checked out.
    pub fn clone_hook(&self) -> Output {
        self.hook("post-checkout", &[NO_COMMIT, &self.head(), "1"], None)
    }

    /// Run the hook git runs before the branch is pushed for the first time.
    pub fn push_hook(&self) -> Output {
        let pushed = format!("refs/heads/main {} refs/heads/main {NO_COMMIT}\n", self.head());
        self.hook("pre-push", &["origin", "https://example.invalid/repo.git"], Some(&pushed))
    }
}

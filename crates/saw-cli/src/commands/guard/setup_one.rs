//! Sets up the gate of one repository: reads its workflows, plans the change, then writes it into the
//! working tree or opens a pull request with it.

use std::path::{Path, PathBuf};

use saw_act::guard_setup::{propose_workflow, write_workflow, Proposing};
use saw_domains::gate::local_files::{local_action, local_workflows};
use saw_domains::gate::{plan_refusal, plan_setup, CommittedFiles, GateWanted, ReleasePin};
use saw_git::inside_a_repository::is_bare_repository;
use saw_git::origin::{default_branch, origin_slug, origin_url};
use saw_git::remote::{OriginFetch, fetch_origin_branch, origin_pushes_over_ssh, GithubCloner, GithubToken};
use saw_git::Git;
use saw_model::gate::{SETUP_BRANCH, SetupAction, SetupPlan, SetupResult};
use saw_model::identity::intents::Intent;
use saw_platform::env::Environment;
use saw_platform::network::github::minted_permissions::permissions_for;
use saw_platform::network::github::sign_in::{SignIn, TokenSource};
use saw_platform::sandbox::scratch::Scratch;
use saw_present::guard_output::setup_proposal;
use saw_ui::live_output::show_spinner_while;

use super::run::SharedFetch;
use crate::commands::auth::session::refusal_of;

/// The folder a refused push's patch is kept in, below the folder saw runs in.
const PATCHES_DIR: &str = "sab-patches";

/// What every repository of a run is set up with.
pub(super) struct SettingUp<'a> {
    pub environment: &'a Environment,
    pub git: &'a Git,
    pub scratch: &'a Scratch,
    pub transport: SharedFetch<'a>,
    pub sign_in: &'a SignIn,
    pub pin: &'a ReleasePin,
    /// The branches the line names, the first one the base.
    pub branches: &'a [String],
    pub by_pull_request: bool,
    pub dry_run: bool,
    pub spin: bool,
}

impl SettingUp<'_> {
    /// Set up one repository, acting on GitHub with a token.
    pub fn set_up(&self, repo: &Path, token: Option<&str>) -> SetupResult {
        let base = self.branches.first().cloned().unwrap_or_else(|| default_branch(self.git, repo));
        let mut push_branches = if self.branches.is_empty() { vec![base.clone()] } else { self.branches.to_vec() };
        push_branches.sort();
        push_branches.dedup();
        let wanted = GateWanted { pin: self.pin, push_branches: &push_branches };
        if self.by_pull_request && base == SETUP_BRANCH {
            return SetupResult::failed(format!("`{SETUP_BRANCH}` is the branch the pull request comes from. Name the branch it goes to with -b."));
        }
        if !self.by_pull_request && is_bare_repository(self.git, None, repo) == Some(true) {
            return SetupResult::failed("a bare repository has no working tree to write the gate into. Run this with --pr.");
        }
        if base.contains(char::REPLACEMENT_CHARACTER) {
            return SetupResult::failed("the default branch's name cannot be written in a workflow. Name the branches to scan with -b.");
        }
        let mut revision = format!("refs/heads/{base}");
        let planned = if self.by_pull_request {
            let cloner = GithubCloner::new(self.git, token.map(|token| GithubToken::new(token.to_string())));
            match fetch_origin_branch(self.git, self.scratch, repo, &base, Some(&cloner)) {
                OriginFetch::Fetched => revision = format!("refs/remotes/origin/{base}"),
                OriginFetch::NotStored => return SetupResult::failed(format!("couldn't update `{base}` from origin. Run `git remote prune origin` in this repository, then run this again.")),
                OriginFetch::NotFetched if origin_url(self.git, repo).is_some() => {
                    return SetupResult::failed(format!("couldn't fetch `{base}` from origin. Check the branch's name, your connection and your sign-in, then run this again."));
                }
                OriginFetch::NotFetched => {}
            }
            self.planned_at(repo, &revision, wanted)
        } else {
            planned_from_the_working_tree(repo, wanted)
        };
        let plan = match planned {
            Ok(plan) => plan,
            Err(why) => return SetupResult::failed(why),
        };
        if plan.action == SetupAction::AlreadyGuarded {
            return SetupResult::planned(plan);
        }
        if let Some(refusal) = plan_refusal(&plan) {
            return SetupResult::planned(plan).stopped(refusal);
        }
        if plan.action == SetupAction::UpToDate || self.dry_run {
            return SetupResult { dry_run: self.dry_run, ..SetupResult::planned(plan) };
        }
        if self.by_pull_request { self.proposed(repo, (&base, &revision), plan, token) } else { write_workflow(self.git, repo, plan) }
    }

    /// Plan against the workflows a revision stores, or say why it could not be planned.
    fn planned_at(&self, repo: &Path, revision: &str, wanted: GateWanted<'_>) -> Result<SetupPlan, String> {
        let unread = |missed: String| format!("couldn't read {missed} — not planning the gate without it; run this again");
        let files = CommittedFiles::at(self.git, repo, revision).map_err(unread)?;
        let workflows = files.workflows().map_err(unread)?;
        plan_setup(&workflows, &|uses| files.local_action(uses), wanted).map_err(|why| files.unread().map_or_else(|| format!("setup failed — {why}"), unread))
    }

    /// Open or update the pull request that carries a plan, once the sign-in may open it.
    fn proposed(&self, repo: &Path, base: (&str, &str), plan: SetupPlan, token: Option<&str>) -> SetupResult {
        let Some(slug) = origin_slug(self.git, repo) else {
            return SetupResult::planned(plan).stopped("no GitHub origin — cannot open a PR (drop --pr to write the file locally, or add a remote)");
        };
        let intent = if origin_pushes_over_ssh(self.git, repo) { Intent::OpenFixPr } else { Intent::OpenGuardPr };
        let refusal = refusal_of(intent, &self.acting_sign_in(token), Some(&slug), self.transport, self.environment);
        let (None, Some(token)) = (&refusal, token) else {
            return SetupResult { slug: Some(slug), ..SetupResult::planned(plan) }.stopped(refusal.unwrap_or_default());
        };
        let words = setup_proposal(&plan);
        let show = |label: &str, work: &mut dyn FnMut()| show_spinner_while(label, &mut std::io::stderr(), self.spin, work);
        let patches_dir = PathBuf::from(PATCHES_DIR);
        let proposing = Proposing { git: self.git, scratch: self.scratch, fetch: self.transport, token, patches_dir: &patches_dir, show: &show };
        propose_workflow(&proposing, repo, &slug, base, plan, &words)
    }

    /// Name where a repository's token came from: the run's own source, or the GitHub CLI's when an
    /// App that cannot reach the repository left it to act.
    fn acting_sign_in(&self, token: Option<&str>) -> SignIn {
        let from_the_app = token == self.sign_in.token.as_deref() || token.is_some_and(|token| permissions_for(token).is_some());
        let source = match self.sign_in.source {
            Some(TokenSource::GithubApp) if !from_the_app => Some(TokenSource::Gh),
            source => source,
        };
        SignIn { token: token.map(String::from), source: source.filter(|_| token.is_some()), reported: Vec::new() }
    }
}

/// Plan against the workflows of the working tree, or say why it could not be planned.
fn planned_from_the_working_tree(repo: &Path, wanted: GateWanted<'_>) -> Result<SetupPlan, String> {
    let workflows = local_workflows(repo);
    if let Some(file) = workflows.unread.first() {
        return Err(format!("{}. Once it can be read, run this again.", file.said()));
    }
    plan_setup(&workflows.texts, &|uses| local_action(repo, uses).map_err(|file| file.said()), wanted).map_err(|why| format!("setup failed — {why}"))
}

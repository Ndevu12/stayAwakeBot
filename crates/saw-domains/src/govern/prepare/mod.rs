//! `saw govern prepare`: replays a command in a holding copy saw owns and judges what it would
//! write into the open folder, before anything reaches it.

mod answers;
mod arrived;
pub mod arrived_state;
mod before_replay;
mod checking;
mod continuing;
mod judge;
mod lockfiles_after;
mod push_and_ls_remote;
mod scan;
mod sent_for_what_it_names;
pub mod state;

use std::fs;
use std::path::Path;

use saw_git::command_typing::runs_directly::gh_brings_files;
use saw_git::Git;
use saw_git::command_typing::Environment;
use saw_git::command_typing::typed_command;
use saw_git::governed::holding::{self, BUSY};
use saw_git::governed::in_progress::arrived_in_progress;
use saw_git::governed::replay::NOT_REPLAYED;
use saw_git::governed::{ReplayedCommand, locate, replay, replay_gh, reproduce};
use saw_model::documents::govern::{GovernField, Refusal};

pub use answers::{Answer, CLEAN, FINDINGS, INCOMPLETE, in_words};
pub use before_replay::Before;
pub use checking::{CHECK_DID_NOT_FINISH, Checking, PrepareNeeds, PrepareRequest, checking_git};
use answers::{decision, git_stopped, said, unchecked};
use before_replay::before_replay;

/// Replay a command in a holding copy saw owns and judge what it would write into the open folder.
pub fn prepare(request: &PrepareRequest<'_>, needs: &PrepareNeeds<'_>) -> Answer {
    checking::with_checking(request, needs, |checking| {
        let into = checking.into;
        let git = checking.git;
        let holding_refusal = holding::in_a_repository(git, into).or_else(|| holding::holds_other_files(git, into));
        let mut held = None;
        if holding_refusal.is_none() {
            let made = fs::create_dir_all(into).map_err(|error| in_words(&error.to_string())).and_then(|()| holding::hold(into));
            match made {
                Ok(hold) => held = Some(hold),
                Err(why) if why == BUSY => {
                    return (vec![GovernField::Reason(BUSY.into()), GovernField::Outcome("busy".into()), GovernField::Decision(decision(checking.repo))], INCOMPLETE);
                }
                Err(why) => return unchecked(checking.status, checking.repo, &format!("the holding directory could not be used: {}", in_words(&why)), None),
            }
        }
        let answer = prepare_held(checking, holding_refusal);
        drop(held);
        answer
    })
}

/// Prepare while holding the holding folder, or without it when it cannot be used.
fn prepare_held(checking: &Checking<'_>, holding_refusal: Option<&'static str>) -> Answer {
    let (repo, status, git) = (checking.repo, checking.status, checking.git);
    if holding_refusal.is_none() {
        let _ = holding::clear(git, checking.into);
    }
    let mut command = ReplayedCommand::default();
    if checking.tool == "gh" {
        if !gh_brings_files(checking.args) {
            return unchecked(status, repo, NOT_REPLAYED, None);
        }
    } else {
        let (read, before) = match read_before_replay(git, Path::new(repo), checking.args, checking.command_environment, checking.brings_no_files) {
            Ok(answered) => answered,
            Err(why) => return unchecked(status, repo, why, None),
        };
        if let Some(before) = before {
            return answered_before_replay(checking, before);
        }
        command = read;
    }
    status.write(Path::new(repo), "checking", None, &[], Some("checking the incoming update"));
    let location = match locate(git, Path::new(repo), &command) {
        Ok(location) => location,
        Err(why) => return unchecked(status, repo, &why, None),
    };
    let places: Vec<_> = [Some(location.folder.clone()), location.work_tree.clone(), Some(location.git_dir.clone()), Some(location.common_dir.clone())].into_iter().flatten().collect();
    if let Some(refused) = holding_refusal.or_else(|| holding::overlaps(checking.into, &places)) {
        return unchecked(status, repo, refused, None);
    }
    let holding = match reproduce(git, &location, checking.into, &command, command.sub != "fetch") {
        Ok(holding) => holding,
        Err(why) => return unchecked(status, repo, &why, None),
    };
    let signing = checking.signing(location.folder_repository.as_deref().unwrap_or(Path::new(repo)));
    let replayed = if checking.tool == "gh" { Ok(replay_gh(git, &holding, checking.args)) } else { replay(git, &holding, &command, &signing) };
    let result = match replayed {
        Ok(result) => result,
        Err(why) => return unchecked(status, repo, &why, None),
    };
    if !result.state_left.is_empty() && result.holding.location.writable {
        let kind = if command.sub.is_empty() { "gh" } else { command.sub.as_str() };
        let holding = &result.holding;
        let left = arrived_in_progress(git, checking.scratch, &holding.work, &holding.bare, &holding.base, kind, result.finished);
        return arrived::judge_arrived(checking, &result, left);
    }
    if !result.finished && result.exit_code.is_some_and(|code| code > 0) && result.unchanged() && result.holding.holds_the_operation_state() {
        let (mut fields, code) = unchecked(status, repo, &git_stopped(&result.said), None);
        fields.push(GovernField::Refused(Refusal { exit: result.exit_code.map(i64::from) }));
        fields.push(said(&result.output));
        return (fields, code);
    }
    if !result.finished && result.changes_nothing_but_refs() && result.refs.is_empty() {
        return unchecked(status, repo, &git_stopped(&result.said), None);
    }
    judge::judge_replayed(checking, &result)
}

/// Read a git command line and give prepare's answer to it in `folder` before any replay: None for
/// one saw replays, Err with why for a line that cannot be read.
pub fn read_before_replay(git: &Git, folder: &Path, args: &[String], command_environment: &Environment, brings_no_files: bool) -> Result<(ReplayedCommand, Option<Before>), &'static str> {
    let command = ReplayedCommand::of(typed_command::read(args, command_environment)?);
    let before = before_replay(git, folder, &command, brings_no_files);
    Ok((command, before))
}

/// Turn an answer given before a replay into prepare's answer.
fn answered_before_replay(checking: &Checking<'_>, before: Before) -> Answer {
    match before {
        Before::Passthrough(reason) => (vec![GovernField::Passthrough(true), GovernField::Reason(reason)], CLEAN),
        Before::ContinuesARebase => continuing::continuing_a_rebase(checking),
        Before::Asks(reason) => {
            let (mut fields, code) = unchecked(checking.status, checking.repo, &reason, None);
            fields.push(GovernField::Checked(true));
            (fields, code)
        }
        Before::Unchecked(reason, created) => unchecked(checking.status, checking.repo, &reason, created.as_deref()),
    }
}

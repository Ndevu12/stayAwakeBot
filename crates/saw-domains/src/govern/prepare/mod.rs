//! `saw govern prepare`: replays a command in a holding copy saw owns and judges what it would
//! write into the open folder, before anything reaches it.

mod answers;
mod before_replay;
mod checking;
mod judge;
mod scan;
pub mod seams;
pub mod state;

use std::fs;
use std::path::Path;

use saw_git::command_typing::runs_directly::gh_brings_files;
use saw_git::command_typing::typed_command;
use saw_git::governed::holding::{self, BUSY};
use saw_git::governed::replay::NOT_REPLAYED;
use saw_git::governed::{ReplayedCommand, locate, replay, replay_gh, reproduce};
use saw_model::documents::govern::{GovernField, Refusal};

pub use answers::{Answer, CLEAN, FINDINGS, INCOMPLETE};
pub use checking::{Checking, PrepareNeeds, PrepareRequest};
use answers::{decision, git_stopped, in_words, said, unchecked};
use before_replay::{Before, before_replay};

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
        command = match typed_command::read(checking.args, checking.command_environment) {
            Ok(read) => ReplayedCommand::of(read),
            Err(why) => return unchecked(status, repo, why, None),
        };
        if let Some(before) = before_replay(git, Path::new(repo), &command, checking.brings_no_files) {
            return answered_before_replay(checking, before);
        }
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
    let Some(signing) = checking.signing(location.folder_repository.as_deref().unwrap_or(Path::new(repo))) else {
        return unchecked(status, repo, seams::SIGNS_ITS_COMMITS, None);
    };
    let replayed = if checking.tool == "gh" { Ok(replay_gh(git, &holding, checking.args)) } else { replay(git, &holding, &command, &signing) };
    let result = match replayed {
        Ok(result) => result,
        Err(why) => return unchecked(status, repo, &why, None),
    };
    if !result.state_left.is_empty() && result.holding.location.writable {
        return unchecked(status, repo, seams::CONTINUES_A_REBASE, None);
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

/// Turn an answer given before a replay into prepare's answer.
fn answered_before_replay(checking: &Checking<'_>, before: Before) -> Answer {
    match before {
        Before::Passthrough(reason) => (vec![GovernField::Passthrough(true), GovernField::Reason(reason)], CLEAN),
        Before::ContinuesARebase => unchecked(checking.status, checking.repo, seams::CONTINUES_A_REBASE, None),
        Before::Asks(reason) => {
            let (mut fields, code) = unchecked(checking.status, checking.repo, &reason, None);
            fields.push(GovernField::Checked(true));
            (fields, code)
        }
        Before::Unchecked(reason, created) => unchecked(checking.status, checking.repo, &reason, created.as_deref()),
    }
}

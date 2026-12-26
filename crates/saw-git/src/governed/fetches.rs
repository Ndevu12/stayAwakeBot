//! Replays a fetch or a pull in its copy through the operator's own transports, from the
//! `FETCH_HEAD` the folder holds, and reads what it changed.

use std::fs;

use super::command::ReplayedCommand;
use super::pull::{self, PullCopy};
use super::replay::{
    FETCH_HEAD_NOT_COPIED, FETCH_HEAD_UNREAD, MERGE_OPTIONS_SET, NO_REMOTE, VersionReader, chooses_how_to_merge, ended, leaving_other_checkouts, settings_listed,
};
use super::reproduce::Holding;
use super::result::{Ending, Replayed, read_result};
use super::{ran, state_bytes, text_of};
use crate::calls::{CONFIG_PULL_SETTINGS, OPERATOR_PULL_SETTINGS, REMOTE_NAMES_IN_A_COPY, REPLAYED_FETCH};
use crate::{Git, Request};
use saw_platform::files::presence::anything_at;

const IN_PLACE_OF_AN_UNREAD_FETCH_HEAD: &[u8] = b"0000000000000000000000000000000000000000\tnot-for-merge\t\n";

/// Run a fetch or a pull in its copy from the `FETCH_HEAD` the folder holds, and read what it
/// changed. A pull signs its commits with `signing` and reads the version of git with `version_of_git`.
pub(super) fn replay_what_fetches(git: &Git, holding: &Holding, command: &ReplayedCommand, signing: &[String], version_of_git: &VersionReader) -> Result<Replayed, String> {
    if command.sub == "pull"
        && let Some(refused) = super::refusal::refusal(command)
    {
        return Err(refused);
    }
    let refused = |said: &str| Ending { output: (String::new(), said.to_string()), ..Ending::default() };
    if text_of(git, &Request::new(Some(&holding.work), REMOTE_NAMES_IN_A_COPY.call())).is_empty() {
        return Ok(read_result(git, holding, refused(NO_REMOTE)));
    }
    let held = holding.location.git_dir.join("FETCH_HEAD");
    let read = state_bytes(&held);
    let unread = read.is_none() && anything_at(&held);
    let before = if unread { Some(IN_PLACE_OF_AN_UNREAD_FETCH_HEAD.to_vec()) } else { read };
    let copied = holding.bare.join("FETCH_HEAD");
    if let Some(before) = &before
        && fs::write(&copied, before).is_err()
    {
        return Ok(read_result(git, holding, refused(FETCH_HEAD_NOT_COPIED)));
    }
    let ending = if command.sub == "pull" {
        let seen = settings_listed(git, holding, command, CONFIG_PULL_SETTINGS.call(), OPERATOR_PULL_SETTINGS.call())?;
        if chooses_how_to_merge(&seen) {
            return Err(MERGE_OPTIONS_SET.into());
        }
        let mut settings = signing.to_vec();
        settings.extend(command.settings_given());
        let copy = PullCopy { work: holding.work.clone(), git_dir: holding.bare.clone(), object_format: holding.location.object_format.clone(), settings, identity: command.identity() };
        let (finished, output) = pull::replay(git, &copy, &command.rest, &seen, version_of_git(git)).map_err(|kind| super::refusal::sentence_for(&kind))?;
        Ending { finished, output, ..Ending::default() }
    } else {
        let words: Vec<&str> = command.rest.iter().map(String::as_str).collect();
        let mut request = Request::new(Some(&holding.work), REPLAYED_FETCH.with(&words));
        request.timeout = crate::NETWORK_TIMEOUT;
        ended(ran(git, &request))
    };
    let after = state_bytes(&copied);
    if after.is_none() && anything_at(&copied) {
        return Err(FETCH_HEAD_UNREAD.into());
    }
    if let (true, Some(after), Some(before)) = (unread, &after, &before)
        && after != before
        && after.starts_with(before)
    {
        return Err(FETCH_HEAD_UNREAD.into());
    }
    let fetch_head = if after != before { after } else { None };
    leaving_other_checkouts(git, holding, command, read_result(git, holding, Ending { fetch_head, ..ending }))
}

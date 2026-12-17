//! The lines that tell the operator what was done and what is left, one for each kind.

use std::collections::BTreeSet;
use std::path::PathBuf;

use super::{
    Action, BROKEN_LINK, CHANGED, HOOKS_FOLDER_REFUSED, HOOKS_FOLDER_UNKNOWN, NOT_PUT_IN_PLACE, NOT_SAWS, OUT_OF_DATE, PUT_BACK, RECORD_NOT_WRITTEN,
    REPOSITORYS_OWN, RUNS_FROM_ELSEWHERE, SAVED_COPY_IN_THE_WAY, SETTINGS_NOT_SET, SETTINGS_SWITCHED_OFF, STILL_IN_SETTINGS, YOUR_PUSH_HOOK_KEPT,
    YOURS_RUNS_AFTER,
};
use crate::hook_posture::HookAccount;

/// The colour level of a line that says all is well.
pub const OK: &str = "ok";
/// The colour level of a line that asks the operator to act.
pub const WARN: &str = "warning";
/// The colour level of a line that only informs.
pub const DIM: &str = "info";

/// The places each kind of thing was done: in repositories, or elsewhere.
struct Places {
    in_repositories: Vec<(&'static str, Vec<PathBuf>)>,
    elsewhere: BTreeSet<&'static str>,
}

impl Places {
    fn of(actions: &[&Action]) -> Places {
        let mut places = Places { in_repositories: Vec::new(), elsewhere: BTreeSet::new() };
        for action in actions {
            let Some(repository) = &action.repository else {
                places.elsewhere.insert(action.kind);
                continue;
            };
            let at = places.in_repositories.iter().position(|(kind, _)| *kind == action.kind).unwrap_or_else(|| {
                places.in_repositories.push((action.kind, Vec::new()));
                places.in_repositories.len() - 1
            });
            let repositories = &mut places.in_repositories[at].1;
            if !repositories.iter().any(|known| known.display().to_string() == repository.display().to_string()) {
                repositories.push(repository.clone());
            }
        }
        places
    }

    fn of_kind(&self, kind: &str) -> Vec<Vec<PathBuf>> {
        let elsewhere = self.elsewhere.contains(kind).then(Vec::new);
        let inside = self.in_repositories.iter().find(|(known, _)| *known == kind).map(|(_, repositories)| repositories.clone());
        elsewhere.into_iter().chain(inside).collect()
    }
}

/// The lines said up to now.
struct Saying<'a> {
    places: Places,
    account: &'a HookAccount<'a>,
    said: Vec<(String, &'static str)>,
}

impl Saying<'_> {
    fn say(&mut self, kind: &str, level: &'static str, text: impl Fn(&str) -> String) {
        for repositories in self.places.of_kind(kind) {
            let line = (text(&self.shown(&repositories)), level);
            if !self.said.contains(&line) {
                self.said.push(line);
            }
        }
    }

    fn shown(&self, paths: &[PathBuf]) -> String {
        paths.iter().map(|path| self.account.shown(path)).collect::<Vec<_>>().join(", ")
    }
}

/// Say what was done and what is left, one line for each kind, with its colour level, naming only
/// the repositories and folders the operator acts on.
pub fn lines(account: &HookAccount<'_>, actions: &[Action], again: &str, removing: bool) -> Vec<(String, &'static str)> {
    let refused: Vec<&Action> = actions.iter().filter(|action| action.kind == HOOKS_FOLDER_REFUSED).collect();
    let still_set: Vec<String> = actions.iter().filter(|action| action.kind == STILL_IN_SETTINGS).map(|action| action.path.display().to_string()).collect();
    let grouped: Vec<&Action> = actions.iter().filter(|action| ![HOOKS_FOLDER_REFUSED, STILL_IN_SETTINGS].contains(&action.kind)).collect();
    let mut saying = Saying { places: Places::of(&grouped), account, said: Vec::new() };
    let within = |into: &str, shown: &str| if shown.is_empty() { String::new() } else { format!(" {into} {shown}") };
    saying.say(CHANGED, WARN, |_| "One of saw's hooks had been changed; the changed copy was moved aside and kept. Run `saw audit` to check this machine.".to_string());
    saying.say(NOT_SAWS, WARN, |_| "Something that was not saw's stood where saw's hooks run; it was moved aside and kept. Run `saw audit` to check this machine.".to_string());
    saying.say(NOT_PUT_IN_PLACE, WARN, |shown| {
        if removing {
            format!("Not all of saw's hooks could be removed{}. Run `{again}` to try again.", within("from", shown))
        } else {
            format!("Not all of saw's hooks could be put in place{}. Run `{again}` to try again.", within("in", shown))
        }
    });
    let not_done = if removing { "removed from" } else { "put" };
    saying.say(HOOKS_FOLDER_UNKNOWN, WARN, |shown| format!("git reports an error in {shown}, so saw's hooks were not {not_done} there. Once git works there again, run `{again}`."));
    saying.say(SAVED_COPY_IN_THE_WAY, WARN, |shown| {
        let place = if shown.is_empty() { "a repository" } else { shown };
        format!("In {place}, one of your hooks also has a saved copy ending in .local, so saw's hooks were not added. Keep one of the two, then run `saw hook install` again.")
    });
    saying.say(RECORD_NOT_WRITTEN, WARN, |_| format!("What was installed was not recorded. Run `{again}` again so `saw hook repair` and `saw hook uninstall` can find it."));
    if !still_set.is_empty() {
        let commands = still_set.iter().map(|name| format!("`git config --global --remove-section {name}`")).collect::<Vec<_>>().join(" and ");
        saying.said.push((format!("saw's scan is still set in your git settings. Remove it with {commands}."), WARN));
    }
    saying.say(BROKEN_LINK, DIM, |_| "A link that led nowhere stood where one of saw's hooks goes; it was moved aside and kept.".to_string());
    saying.say(OUT_OF_DATE, DIM, |_| "saw's hooks were brought up to date.".to_string());
    saying.say(PUT_BACK, DIM, |_| "saw's hooks that were missing were put back.".to_string());
    saying.say(YOURS_RUNS_AFTER, DIM, |_| "Your own hooks keep running, after saw's.".to_string());
    saying.say(REPOSITORYS_OWN, DIM, |shown| {
        if shown.is_empty() { "Hooks that are not saw's were left as they are.".to_string() } else { format!("Hooks of their own in {shown} were left as they are.") }
    });
    saying.say(YOUR_PUSH_HOOK_KEPT, DIM, |shown| format!("Your own push hook was kept as it is{}, so saw does not check pushes there.", within("in", shown)));
    let not_put = if removing { "removed from" } else { "put in" };
    saying.say(RUNS_FROM_ELSEWHERE, DIM, |shown| format!("saw's hooks were not {not_put} {shown}: git runs their hooks from another folder."));
    saying.say(SETTINGS_NOT_SET, DIM, |_| "saw's scan could not be set in your git settings, so it runs only where saw's hooks are in place.".to_string());
    saying.say(SETTINGS_SWITCHED_OFF, DIM, |_| "saw's scan is switched off in your git settings, so it was left off.".to_string());
    for action in refused {
        let folder = account.shown(&action.path);
        let line = format!("saw's hooks were not put in {folder}, the folder git runs every repository's hooks from: it {}.", action.reason);
        saying.said.push((line, DIM));
    }
    saying.said
}

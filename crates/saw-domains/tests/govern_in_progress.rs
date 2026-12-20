//! Tests for what saw records about an update it carried into a folder in the middle of an
//! operation: the rebase it carried, and the words that say what is left to finish.

use std::collections::BTreeMap;

use saw_domains::govern::apply::with_governing;
use saw_domains::govern::carried::{carried, carried_onto, remember};
use saw_domains::govern::prepare::arrived_state::what_is_left;
use saw_git::governed::in_progress::{MERGE, REBASE, STAGED, Stopped};
use saw_platform::sandbox::Isolated;

const ONTO: &str = "1111111111111111111111111111111111111111";
const PICK: &str = "2222222222222222222222222222222222222222";

fn stopped(operation: &str, conflicted: &[&str]) -> Stopped {
    let stages = conflicted.iter().map(|path| (path.to_string(), "100644".into(), ONTO.into(), "2".into())).collect();
    Stopped { operation: operation.into(), stages, files: BTreeMap::new(), ..Stopped::default() }
}

#[test]
fn a_carried_rebase_is_known_by_what_it_replays_onto_and_what_is_left() {
    let isolated = Isolated::new("govern-carried").unwrap();
    let repo = isolated.folder("repo").unwrap();
    let answers = with_governing(isolated.sandbox().env(), |governing| {
        let status = governing.status;
        let before = (carried_onto(status, &repo), carried(status, &repo, ONTO, &[]));
        assert!(remember(status, &repo, ONTO, &[PICK.to_string()]));
        let picks = [PICK.to_string()];
        (before, carried_onto(status, &repo), carried(status, &repo, ONTO, &picks), carried(status, &repo, ONTO, &[]), carried(status, &repo, PICK, &picks))
    });
    assert_eq!(answers.unwrap(), ((None, false), Some(ONTO.to_string()), true, true, false));
}

#[test]
fn what_is_left_names_the_conflicts_and_the_command_that_finishes() {
    let conflicts = stopped(REBASE, &["a.txt", "b.txt", "c.txt", "d.txt"]);
    assert_eq!(what_is_left(&conflicts, false), "The update stops for conflicts in a.txt, b.txt, c.txt and 1 more. Once it is in the folder, resolve them, then run `git rebase --continue`.");
    assert_eq!(what_is_left(&stopped(MERGE, &[]), true), "The update is in the folder and stops before committing the merge. Run `git commit` to finish it.");
    assert_eq!(what_is_left(&stopped(STAGED, &[]), true), "The update is in the folder and stages its changes without committing them. Run `git commit` to commit them.");
}

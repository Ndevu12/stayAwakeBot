//! Tests for what `saw govern` tells the user about an update it held.

use std::path::Path;

use saw_domains::govern::held::{INFECTED, LET_IN, LEAVE_UNCHANGED, SUSPICIOUS, decision, next_steps};

#[test]
fn an_infected_update_asks_for_the_folder_name_and_a_suspicious_one_for_yes() {
    let infected = decision(Path::new("/work/app"), Path::new("/hold"), "0123456789abcdef", INFECTED);
    assert_eq!(infected.choices, [LET_IN, LEAVE_UNCHANGED]);
    assert_eq!(infected.let_in, ["saw", "govern", "apply", "--repo", "/work/app", "--into", "/hold", "--accept", "0123456789abcdef"]);
    assert_eq!((infected.confirm.as_str(), infected.type_to_confirm.as_deref()), ("typed", Some("app")));
    let suspicious = decision(Path::new("/work/app"), Path::new("/hold"), "0123456789abcdef", SUSPICIOUS);
    assert_eq!((suspicious.confirm.as_str(), suspicious.type_to_confirm), ("yes", None));
}

#[test]
fn an_infected_update_names_the_commit_not_to_run() {
    let steps = next_steps(INFECTED, &[], &[], "0123456789abcdef0123", true);
    assert_eq!(steps[0], "Do not merge, check out or run anything from 0123456789ab.");
    assert_eq!(steps.len(), 4);
    assert!(next_steps(SUSPICIOUS, &[], &[], "0123456789abcdef", false).is_empty());
    assert_eq!(next_steps(SUSPICIOUS, &[], &[], "0123456789abcdef", true), ["If it is, let 0123456789ab in; saw applies exactly the update it checked."]);
}

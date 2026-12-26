//! Tests that the git of a governed check and of an apply looks for hooks where no update and no
//! other account can put one, wherever saw's own folders lie.

use saw_domains::govern::apply::with_governing;
use saw_domains::govern::prepare::checking_git;
use saw_git::system_places::no_hooks_place;
use saw_platform::sandbox::{Isolated, Sandbox};

#[test]
fn a_check_and_an_apply_look_for_hooks_where_none_can_lie() {
    let isolated = Isolated::new("governed-hooks").unwrap();
    let applying = with_governing(isolated.sandbox().env(), |governing| governing.git.folders.empty_hooks.clone()).unwrap();
    let checking = checking_git(&Sandbox::new(isolated.sandbox().env().clone())).unwrap().folders.empty_hooks;
    assert_eq!((applying, checking), (no_hooks_place(), no_hooks_place()));
}

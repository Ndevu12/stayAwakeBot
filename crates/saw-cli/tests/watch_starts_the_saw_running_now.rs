//! `saw watch` writes its item again for the saw running now when the item still starts an older saw.
#![cfg(unix)]

use std::path::Path;

use saw_platform::sandbox::Isolated;
use saw_platform::watch::schedule::{service_manager_runner, starts_this_saw, Placing, Settled};

#[test]
fn an_item_an_older_saw_placed_is_written_again_for_the_saw_running_now() {
    let sandbox = Isolated::new("watch-older-saw").unwrap();
    let stores = sandbox.sandbox().stores();
    let (item, install_record) = (stores.watch_schedule(), stores.watch_install());
    let runner = service_manager_runner();
    let home = Path::new("/home/someone");
    let older: Vec<String> = ["/opt/saw/bin/python", "-E", "-P", "-m", "stayawake", "watch", "run"].map(String::from).to_vec();
    let this: Vec<String> = ["/opt/saw/bin/saw", "watch", "run"].map(String::from).to_vec();
    let placing = |own_program: &[String]| Placing { item: &item, install_record: &install_record, own_program, manager: None, runner: &runner }.settle(home);
    assert_eq!(placing(&older), Settled::Placed { active: false });
    assert!(!starts_this_saw(&item, &this));
    assert_eq!(placing(&this), Settled::StartsThisSaw { active: false });
    assert!(starts_this_saw(&item, &this));
    assert_eq!(placing(&this), Settled::Replaced { active: false });
}

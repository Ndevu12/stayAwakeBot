//! A run that changes files waits for the others, and runs that only read them go on together.

use std::sync::mpsc;
use std::time::Duration;

use saw_platform::files::turns::{turn_to_change, turn_to_read};
use saw_platform::sandbox::Isolated;

const A_MOMENT: Duration = Duration::from_millis(300);

#[test]
fn a_change_waits_until_every_reader_and_every_other_change_ended() {
    let sandbox = Isolated::new("turns-waiting").unwrap();
    let file = sandbox.root().join("turn.lock");
    assert!(turn_to_read(&file).is_none(), "no run changed the files yet");
    drop(turn_to_change(&file).unwrap());
    let readers = [turn_to_read(&file).unwrap(), turn_to_read(&file).unwrap()];
    let (tell, told) = mpsc::channel();
    std::thread::scope(|all| {
        let changes = [tell.clone(), tell].map(|tell| {
            let file = &file;
            all.spawn(move || {
                let turn = turn_to_change(file).unwrap();
                tell.send("began").unwrap();
                std::thread::sleep(A_MOMENT);
                tell.send("ended").unwrap();
                drop(turn);
            })
        });
        assert!(told.recv_timeout(A_MOMENT).is_err(), "a change began while the files were read");
        drop(readers);
        for change in changes {
            change.join().unwrap();
        }
    });
    assert_eq!(told.iter().collect::<Vec<_>>(), ["began", "ended", "began", "ended"]);
}

#[test]
fn where_no_turn_can_be_had_the_run_goes_on_without_one() {
    let sandbox = Isolated::new("turns-none").unwrap();
    let folder = sandbox.folder("a folder at the name").unwrap();
    assert!(turn_to_change(&folder).is_none());
    assert!(turn_to_read(&folder).is_none());
    assert!(turn_to_change(&sandbox.root().join("missing").join("turn.lock")).is_none());
}

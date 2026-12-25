//! A watcher's record that is there but cannot be read is said, never taken for a quiet record.

use std::fs;

use saw_domains::host::watch_on_this_machine::open_in_record;
use saw_domains::host::watching::OpenMatter;
use saw_platform::sandbox::Isolated;

#[test]
fn a_record_that_is_not_a_record_leaves_only_that_open() {
    let sandbox = Isolated::new("watch-record-unread").unwrap();
    let folder = sandbox.folder("state").unwrap();
    let acknowledgement = folder.join("acknowledgement.json");
    let corrupt = folder.join("corrupt.json");
    fs::write(&corrupt, "not a record").unwrap();
    let a_list = folder.join("list.json");
    fs::write(&a_list, "[1, 2]").unwrap();
    let a_folder = folder.join("folder.json");
    fs::create_dir(&a_folder).unwrap();
    for record in [&corrupt, &a_list, &a_folder] {
        assert_eq!(open_in_record(record, &acknowledgement, 0.0, true, None), vec![OpenMatter::RecordUnread], "{}", record.display());
    }
}

#[test]
fn a_record_not_there_yet_is_read_as_an_empty_one() {
    let sandbox = Isolated::new("watch-record-missing").unwrap();
    let folder = sandbox.folder("state").unwrap();
    let missing = folder.join("watch-events.json");
    let acknowledgement = folder.join("acknowledgement.json");
    assert_eq!(open_in_record(&missing, &acknowledgement, 1000.0, true, Some(900.0)), Vec::<OpenMatter>::new());
    assert_eq!(open_in_record(&missing, &acknowledgement, 100_000.0, true, Some(900.0)), vec![OpenMatter::NotChecking]);
}

//! Tests that a branch is stamped with the local time to the second, the date and time joined by a dash.

use saw_utils::local_time::{Now, branch_stamp};

#[test]
fn a_branch_is_stamped_with_the_local_time() {
    let two_hours_ahead = Now { utc_microseconds: 1_767_315_845_999_999, local_offset_seconds: 7_200 };
    assert_eq!(branch_stamp(&two_hours_ahead), "2026-01-02-030405");
    assert_eq!(branch_stamp(&Now { local_offset_seconds: -7_200, ..two_hours_ahead }), "2026-01-01-230405");
}

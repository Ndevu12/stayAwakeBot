use std::rc::Rc;
use std::thread;

use saw_utils::data_value::{Shared, Value};

const DEPTH: usize = 200_000;

#[test]
fn a_deep_value_dropped_by_its_last_owner_with_weak_handles_alive_does_not_overflow() {
    let done = thread::spawn(|| {
        let mut handles = Vec::new();
        let value = (0..DEPTH).fold(Value::Null, |inner, _| {
            let list = Value::list(vec![inner]);
            if let Value::List(Shared::Own(items)) = &list {
                handles.push(Rc::downgrade(items));
            }
            list
        });
        drop(value);
        handles.len() == DEPTH && handles.iter().all(|handle| handle.upgrade().is_none())
    });
    assert!(done.join().expect("the thread ends without overflowing"));
}

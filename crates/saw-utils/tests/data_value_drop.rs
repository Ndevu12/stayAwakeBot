use std::cell::RefCell;
use std::rc::Rc;
use std::thread;

use saw_utils::data_value::{Shared, Value};

const DEPTH: usize = 200_000;

fn deep_list() -> Value {
    (0..DEPTH).fold(Value::Null, |inner, _| Value::list(vec![inner]))
}

struct DroppedLate(Option<Value>);

impl Drop for DroppedLate {
    fn drop(&mut self) {
        drop(self.0.take());
    }
}

thread_local! {
    static HELD_TO_THE_END: RefCell<Option<DroppedLate>> = const { RefCell::new(None) };
}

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

#[test]
fn a_deep_value_dropped_from_a_thread_local_destructor_does_not_overflow() {
    let done = thread::spawn(|| {
        HELD_TO_THE_END.with(|held| *held.borrow_mut() = Some(DroppedLate(None)));
        drop(Value::list(vec![Value::list(vec![Value::Null])]));
        let value = deep_list();
        HELD_TO_THE_END.with(|held| *held.borrow_mut() = Some(DroppedLate(Some(value))));
    });
    assert!(done.join().is_ok());
}

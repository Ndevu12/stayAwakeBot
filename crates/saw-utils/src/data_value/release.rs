//! Drops the collections of values one at a time from a queue: a value nested to any depth is
//! dropped without overflowing the stack.

use std::cell::RefCell;
use std::rc::Rc;

use super::Value;
use super::shared::{Element, Shared};

thread_local! {
    static RELEASING: RefCell<Option<Vec<Value>>> = const { RefCell::new(None) };
}

impl<E: Element> Shared<E> {
    /// Take the items out when this is their last owner. Takes where to put the values they hold.
    fn take_values(&mut self, values: &mut Vec<Value>) {
        let Shared::Own(items) = self else { return };
        if Rc::strong_count(items) != 1 {
            return;
        }
        let taken = match Rc::get_mut(items) {
            Some(items) => std::mem::take(items),
            None => Rc::into_inner(std::mem::take(items)).unwrap_or_default(),
        };
        for item in taken {
            item.into_values(values);
        }
    }
}

impl<E: Element> Drop for Shared<E> {
    fn drop(&mut self) {
        let mut values = Vec::new();
        self.take_values(&mut values);
        if !values.is_empty() {
            release(values);
        }
    }
}

/// Take out the values a value's collection holds when the value is its last owner. Takes the value
/// and where to put them.
fn take_children(value: &mut Value, values: &mut Vec<Value>) {
    match value {
        Value::List(items) | Value::Set(items) => items.take_values(values),
        Value::Map(entries) => entries.take_values(values),
        _ => {}
    }
}

/// Drop values one at a time from one queue: the items of a value join the queue and are dropped
/// after it, at any depth of nesting. Takes the values.
fn release(values: Vec<Value>) {
    let mut values = Some(values);
    let started = RELEASING.try_with(|queue| {
        let mut queue = queue.borrow_mut();
        let values = values.take().unwrap_or_default();
        match queue.as_mut() {
            Some(waiting) => {
                waiting.extend(values);
                false
            }
            None => {
                *queue = Some(values);
                true
            }
        }
    });
    match started {
        Ok(false) => {}
        Ok(true) => {
            while let Some(value) = RELEASING.try_with(|queue| queue.borrow_mut().as_mut().and_then(Vec::pop)).ok().flatten() {
                drop(value);
            }
            let _ = RELEASING.try_with(|queue| *queue.borrow_mut() = None);
        }
        Err(_) => release_without_queue(values.unwrap_or_default()),
    }
}

/// Drop values one at a time from a worklist of this call, for a thread whose queue is gone: the
/// items of a value join the worklist before the value is dropped. Takes the values.
fn release_without_queue(mut values: Vec<Value>) {
    while let Some(mut value) = values.pop() {
        take_children(&mut value, &mut values);
        drop(value);
    }
}

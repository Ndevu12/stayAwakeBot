//! Runs a piece of work over each item of a list on up to a number of worker threads pulling from
//! one queue: each item's value kept in the list's order, a panicking item given its stopped value.

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;

/// The stack each worker thread gets, at least the main thread's on every OS.
const WORKER_STACK_BYTES: usize = 8 << 20;

/// The work a sweep runs on each item, with the state each worker builds once for its items.
pub trait Work<Item> {
    /// What a worker builds before its first item.
    type State;
    /// What the work gives for one item.
    type Value;

    /// Build a worker's state.
    fn state(&self) -> Self::State;

    /// Run the work on one item with the worker's state, giving the item's value.
    fn run(&self, state: &mut Self::State, item: &Item) -> Self::Value;

    /// Give the value of an item whose work panicked, from the text the panic carried, None for none.
    fn stopped(&self, item: &Item, why: Option<String>) -> Self::Value;
}

/// Run work over each item on this thread, in order, calling `finished` as each finishes, and give
/// each item's value in the items' order.
pub fn run_inline<Item, W: Work<Item>>(items: &[Item], work: &W, mut finished: impl FnMut(usize, &W::Value)) -> Vec<W::Value> {
    let mut state = state_of(work);
    items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let value = value_of(work, &mut state, item);
            finished(index, &value);
            value
        })
        .collect()
}

/// Run work over each item on up to a number of worker threads, giving values in the items' order.
/// `finished` and any item no worker took run on this thread, as do one worker and one item.
pub fn run_ordered<Item, W>(items: &[Item], workers: usize, work: &W, mut finished: impl FnMut(usize, &W::Value)) -> Vec<W::Value>
where
    Item: Sync,
    W: Work<Item> + Sync,
    W::Value: Send,
{
    if workers <= 1 || items.len() <= 1 {
        return run_inline(items, work, finished);
    }
    let next = AtomicUsize::new(0);
    let (sender, finishing) = mpsc::channel::<(usize, W::Value)>();
    let mut values: Vec<Option<W::Value>> = items.iter().map(|_| None).collect();
    thread::scope(|scope| {
        for _ in 0..workers.min(items.len()) {
            let (sender, next) = (sender.clone(), &next);
            let spawned = thread::Builder::new().stack_size(WORKER_STACK_BYTES).spawn_scoped(scope, move || {
                let mut state = state_of(work);
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(index) else { break };
                    if sender.send((index, value_of(work, &mut state, item))).is_err() {
                        break;
                    }
                }
            });
            if spawned.is_err() {
                break;
            }
        }
        drop(sender);
        for (index, value) in finishing {
            finished(index, &value);
            values[index] = Some(value);
        }
    });
    let mut leftover_state = None;
    let mut values_in_order = Vec::with_capacity(items.len());
    for (index, (value, item)) in values.into_iter().zip(items).enumerate() {
        let value = value.unwrap_or_else(|| {
            let value = value_of(work, leftover_state.get_or_insert_with(|| state_of(work)), item);
            finished(index, &value);
            value
        });
        values_in_order.push(value);
    }
    values_in_order
}

/// Build a worker's state, giving the text a panic carried, None for none.
fn state_of<Item, W: Work<Item>>(work: &W) -> Result<W::State, Option<String>> {
    catch_unwind(AssertUnwindSafe(|| work.state())).map_err(|carried| panic_text(&*carried))
}

/// Run the work on one item, giving the stopped value for a panic in the work or the worker's state.
fn value_of<Item, W: Work<Item>>(work: &W, state: &mut Result<W::State, Option<String>>, item: &Item) -> W::Value {
    let ran = match state {
        Ok(state) => catch_unwind(AssertUnwindSafe(|| work.run(state, item))).map_err(|carried| panic_text(&*carried)),
        Err(why) => Err(why.clone()),
    };
    ran.unwrap_or_else(|why| work.stopped(item, why))
}

/// Read the text a panic carried, None for none.
pub fn panic_text(carried: &(dyn Any + Send)) -> Option<String> {
    carried.downcast_ref::<String>().cloned().or_else(|| carried.downcast_ref::<&str>().map(|text| (*text).to_string()))
}

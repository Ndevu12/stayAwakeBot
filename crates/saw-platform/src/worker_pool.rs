//! Runs a piece of work over each item of a list on worker threads pulling from one queue until a
//! deadline: each item's value kept in the list's order, a panicking item or one the deadline
//! stopped given its own.

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;

use crate::deadline::{Deadline, reached};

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

    /// Give the value of an item the deadline reached before its work began, or ended its work.
    fn past_deadline(&self, item: &Item) -> Self::Value;
}

/// A moment in one item's work, told on the thread that runs the sweep: its work began, or it
/// finished in time with its value.
pub enum Moment<'v, Value> {
    Started(usize),
    Finished(usize, &'v Value),
}

/// What a worker tells the thread that runs the sweep: an item's work began, or its value, None
/// for an item the deadline reached, and whether it came back before the deadline.
enum Told<Value> {
    Started(usize),
    Done(usize, Option<Value>, bool),
}

/// Run work over each item on this thread, in order, until a deadline, calling `finished` as each
/// finishes in time, and give each item's value in the items' order.
pub fn run_inline<Item, W: Work<Item>>(items: &[Item], work: &W, deadline: Deadline, mut finished: impl FnMut(usize, &W::Value)) -> Vec<W::Value> {
    run_inline_told(items, work, deadline, |moment| finished_only(moment, &mut finished))
}

/// Run work over each item on this thread, in order, until a deadline, telling when each item's
/// work begins and when it finishes in time, and give each item's value in the items' order.
pub fn run_inline_told<Item, W: Work<Item>>(items: &[Item], work: &W, deadline: Deadline, mut told: impl FnMut(Moment<'_, W::Value>)) -> Vec<W::Value> {
    let mut state = None;
    items.iter().enumerate().map(|(index, item)| value_finished(work, &mut state, item, deadline, index, &mut told)).collect()
}

/// Run work over each item on worker threads until a deadline, giving values in the items' order:
/// `finished`, each item no worker took, one worker and one item all run on this thread.
pub fn run_ordered<Item, W>(items: &[Item], workers: usize, work: &W, deadline: Deadline, mut finished: impl FnMut(usize, &W::Value)) -> Vec<W::Value>
where
    Item: Sync,
    W: Work<Item> + Sync,
    W::Value: Send,
{
    run_ordered_told(items, workers, work, deadline, |moment| finished_only(moment, &mut finished))
}

/// Run work over each item on worker threads until a deadline, telling on this thread when each
/// item's work begins and when it finishes in time, and give values in the items' order.
pub fn run_ordered_told<Item, W>(items: &[Item], workers: usize, work: &W, deadline: Deadline, mut told: impl FnMut(Moment<'_, W::Value>)) -> Vec<W::Value>
where
    Item: Sync,
    W: Work<Item> + Sync,
    W::Value: Send,
{
    if workers <= 1 || items.len() <= 1 {
        return run_inline_told(items, work, deadline, told);
    }
    let next = AtomicUsize::new(0);
    let (sender, finishing) = mpsc::channel::<Told<W::Value>>();
    let mut values: Vec<Option<W::Value>> = items.iter().map(|_| None).collect();
    thread::scope(|scope| {
        for _ in 0..workers.min(items.len()) {
            let (sender, next) = (sender.clone(), &next);
            let spawned = thread::Builder::new().stack_size(WORKER_STACK_BYTES).spawn_scoped(scope, move || {
                let mut state = None;
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(index) else { break };
                    let in_time = value_in_time(work, &mut state, item, deadline, || {
                        let _ = sender.send(Told::Started(index));
                    });
                    if sender.send(Told::Done(index, in_time, !deadline.passed())).is_err() {
                        break;
                    }
                }
            });
            if spawned.is_err() {
                break;
            }
        }
        drop(sender);
        for message in finishing {
            match message {
                Told::Started(index) => told(Moment::Started(index)),
                Told::Done(index, in_time, before_the_deadline) => {
                    if let Some(value) = in_time.as_ref().filter(|_| before_the_deadline) {
                        told(Moment::Finished(index, value));
                    }
                    values[index] = Some(in_time.unwrap_or_else(|| work.past_deadline(&items[index])));
                }
            }
        }
    });
    let mut leftover_state = None;
    values
        .into_iter()
        .zip(items)
        .enumerate()
        .map(|(index, (value, item))| value.unwrap_or_else(|| value_finished(work, &mut leftover_state, item, deadline, index, &mut told)))
        .collect()
}

/// Pass on a finished moment, dropping a started one.
fn finished_only<Value>(moment: Moment<'_, Value>, finished: &mut impl FnMut(usize, &Value)) {
    if let Moment::Finished(index, value) = moment {
        finished(index, value);
    }
}

/// A worker's state, built at its first item, or the text a panic carried while it was built.
type WorkerState<S> = Option<Result<S, Option<String>>>;

/// Give the value of one item at a place in the list run until a deadline, telling when its work
/// begins and when it finishes in time.
fn value_finished<Item, W: Work<Item>>(work: &W, state: &mut WorkerState<W::State>, item: &Item, deadline: Deadline, index: usize, told: &mut impl FnMut(Moment<'_, W::Value>)) -> W::Value {
    match value_in_time(work, state, item, deadline, || told(Moment::Started(index))) {
        Some(value) => {
            if !deadline.passed() {
                told(Moment::Finished(index, &value));
            }
            value
        }
        None => work.past_deadline(item),
    }
}

/// Run the work on one item, calling `started` first, giving the stopped value for a panic in the
/// work or the worker's state, and None for an item the deadline reached before it began or ended.
fn value_in_time<Item, W: Work<Item>>(work: &W, state: &mut WorkerState<W::State>, item: &Item, deadline: Deadline, started: impl FnOnce()) -> Option<W::Value> {
    if deadline.passed() {
        return None;
    }
    started();
    let ran = match state.get_or_insert_with(|| state_of(work)) {
        Ok(state) => match catch_unwind(AssertUnwindSafe(|| work.run(state, item))) {
            Ok(value) => Ok(value),
            Err(carried) if reached(&*carried) => return None,
            Err(carried) => Err(panic_text(&*carried)),
        },
        Err(why) => Err(why.clone()),
    };
    Some(ran.unwrap_or_else(|why| work.stopped(item, why)))
}

/// Build a worker's state, giving the text a panic carried, None for none.
fn state_of<Item, W: Work<Item>>(work: &W) -> Result<W::State, Option<String>> {
    catch_unwind(AssertUnwindSafe(|| work.state())).map_err(|carried| panic_text(&*carried))
}

/// Read the text a panic carried, None for none.
pub fn panic_text(carried: &(dyn Any + Send)) -> Option<String> {
    carried.downcast_ref::<String>().cloned().or_else(|| carried.downcast_ref::<&str>().map(|text| (*text).to_string()))
}

//! Runs one guard operation over each repository of a run and shows each result on completion,
//! in order on one worker, or on several workers under a plain line per repository or a live board.

use std::io::{self, Write};

use saw_platform::deadline::Deadline;
use saw_platform::worker_pool::{run_ordered_told, Moment, Work};
use saw_platform::workers::resolve_jobs;
use saw_present::guard_output::indented;
use saw_ui::live_output::{finished_line, SweepBoard, Typewriter};

/// How a sweep shows its progress: the board's verb, whether live output and colour are on, the
/// workers asked for, and what reads the terminal's width.
pub(super) struct SweepShape {
    pub verb: &'static str,
    pub live: bool,
    pub colour: bool,
    pub jobs: Option<i64>,
    pub width: Box<dyn Fn() -> usize + Send + Sync>,
}

/// One repository's work: its value and the lines its failed calls reported.
pub(super) type Done<V> = (V, Vec<String>);

/// What a sweep does to one repository and how it shows the value.
pub(super) struct Operation<'o, Item, V> {
    pub items: &'o [Item],
    pub labels: &'o [String],
    pub work: &'o (dyn Fn(&Item) -> Done<V> + Sync),
    pub dead: &'o (dyn Fn(&str, String) -> V + Sync),
    pub render: &'o dyn Fn(&V) -> String,
    pub tag: &'o dyn Fn(&V) -> &'static str,
}

/// The work run on each item's index, a panic given the dead value.
struct ByIndex<'o, Item, V> {
    items: &'o [Item],
    labels: &'o [String],
    work: &'o (dyn Fn(&Item) -> Done<V> + Sync),
    dead: &'o (dyn Fn(&str, String) -> V + Sync),
}

impl<Item: Sync, V: Send> Work<usize> for ByIndex<'_, Item, V> {
    type State = ();
    type Value = Done<V>;

    fn state(&self) {}

    fn run(&self, _state: &mut (), index: &usize) -> Done<V> {
        (self.work)(&self.items[*index])
    }

    fn stopped(&self, index: &usize, why: Option<String>) -> Done<V> {
        ((self.dead)(&self.labels[*index], why.unwrap_or_default()), Vec::new())
    }

    fn past_deadline(&self, index: &usize) -> Done<V> {
        self.stopped(index, None)
    }
}

/// Where a sweep writes: the report stream, and the error stream, none when it is the report's.
pub(super) struct SweepStreams<'s> {
    pub report: &'s mut (dyn Write + Send),
    pub err: Option<&'s mut (dyn Write + Send)>,
}

impl SweepStreams<'_> {
    /// Give the error stream.
    pub fn errors(&mut self) -> &mut dyn Write {
        match self.err.as_mut() {
            Some(err) => &mut **err,
            None => &mut *self.report,
        }
    }

    /// Write the lines failed calls reported to the error stream.
    fn reported(&mut self, lines: &[String]) -> io::Result<()> {
        for line in lines {
            writeln!(self.errors(), "{line}")?;
        }
        Ok(())
    }
}

/// Run an operation over every repository and give each value in the repositories' order.
pub(super) fn swept<Item: Sync, V: Send>(operation: &Operation<'_, Item, V>, shape: SweepShape, streams: &mut SweepStreams<'_>) -> io::Result<Vec<V>> {
    let total = operation.items.len();
    if resolve_jobs(shape.jobs, total) <= 1 {
        let mut values = Vec::new();
        for (index, item) in operation.items.iter().enumerate() {
            Typewriter::new(&mut *streams.report, shape.live).line(&format!("  [{}/{total}] {}", index + 1, operation.labels[index]))?;
            let (value, reported) = (operation.work)(item);
            streams.reported(&reported)?;
            Typewriter::new(&mut *streams.report, shape.live).line(&indented(&(operation.render)(&value)))?;
            values.push(value);
        }
        return Ok(values);
    }
    let indices: Vec<usize> = (0..total).collect();
    let workers = resolve_jobs(shape.jobs, total);
    let work = ByIndex { items: operation.items, labels: operation.labels, work: operation.work, dead: operation.dead };
    let done = if shape.live {
        let board = SweepBoard::new(shape.verb, total, shape.width, shape.colour);
        board.drawn_while(&mut *streams.report, || {
            run_ordered_told(&indices, workers, &work, Deadline::none(), |moment| match moment {
                Moment::Started(index) => board.started(&operation.labels[index]),
                Moment::Finished(index, (value, _)) => board.finished_with_block(&operation.labels[index], (operation.tag)(value), "", &indented(&(operation.render)(value))),
            })
        })
    } else {
        let (mut finished, mut unwritten) = (0, None);
        let report = &mut *streams.report;
        let done = run_ordered_told(&indices, workers, &work, Deadline::none(), |moment| {
            if let Moment::Finished(index, (value, _)) = moment {
                finished += 1;
                let line = finished_line(finished, total, (operation.tag)(value), &operation.labels[index], "");
                let block = indented(&(operation.render)(value));
                let written = if block.is_empty() { writeln!(report, "{line}") } else { writeln!(report, "{line}\n{}", block.trim_end_matches('\n')) };
                if unwritten.is_none() {
                    unwritten = written.err();
                }
            }
        });
        if let Some(error) = unwritten {
            return Err(error);
        }
        done
    };
    let mut values = Vec::new();
    for (value, reported) in done {
        streams.reported(&reported)?;
        values.push(value);
    }
    Ok(values)
}

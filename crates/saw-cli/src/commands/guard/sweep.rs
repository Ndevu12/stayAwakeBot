//! Runs one guard operation over each repository of a run and shows each result on completion,
//! in order on one worker, or on several workers under a plain line per repository or a live board.

use std::io::{self, Write};

use saw_platform::deadline::Deadline;
use saw_platform::worker_pool::{run_ordered_told, Moment, Work};
use saw_platform::workers::resolve_jobs;
use saw_present::guard_output::indented_text;
use saw_ui::live_output::{finished_line, SweepBoard, Typewriter};
use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::on_one_line;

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
    pub render: &'o dyn Fn(&V) -> SurrogateText,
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
        written_lines(self.errors(), lines)
    }
}

/// Give the bytes of a repository's indented report, a name that is not UTF-8 given its own bytes.
fn report_bytes(report: &SurrogateText) -> Vec<u8> {
    let indented = indented_text(report);
    encoded(&indented).unwrap_or_else(|| indented.with_surrogates_replaced().into_bytes())
}

/// Write a repository's indented report and end its line, a word at a time when live output is on
/// and the report is all text.
fn write_report(out: &mut dyn Write, live: bool, report: &SurrogateText) -> io::Result<()> {
    match indented_text(report).as_str() {
        Some(text) => Typewriter::new(out, live).line(text),
        None => {
            out.write_all(&report_bytes(report))?;
            out.write_all(b"\n")?;
            out.flush()
        }
    }
}

/// Write the lines a repository's failed calls reported.
fn written_lines(out: &mut dyn Write, lines: &[String]) -> io::Result<()> {
    for line in lines {
        writeln!(out, "{line}")?;
    }
    Ok(())
}

/// Run an operation over every repository and give each value in the repositories' order, writing
/// a repository's reported lines on its completion, ahead of its result.
pub(super) fn swept<Item: Sync, V: Send>(operation: &Operation<'_, Item, V>, shape: SweepShape, streams: &mut SweepStreams<'_>) -> io::Result<Vec<V>> {
    let total = operation.items.len();
    let labels: Vec<String> = operation.labels.iter().map(|label| on_one_line(&SurrogateText::from(label.as_str())).with_surrogates_replaced()).collect();
    if resolve_jobs(shape.jobs, total) <= 1 {
        let mut values = Vec::new();
        for (index, item) in operation.items.iter().enumerate() {
            Typewriter::new(&mut *streams.report, shape.live).line(&format!("  [{}/{total}] {}", index + 1, labels[index]))?;
            let (value, reported) = (operation.work)(item);
            streams.reported(&reported)?;
            write_report(&mut *streams.report, shape.live, &(operation.render)(&value))?;
            values.push(value);
        }
        return Ok(values);
    }
    let indices: Vec<usize> = (0..total).collect();
    let workers = resolve_jobs(shape.jobs, total);
    let work = ByIndex { items: operation.items, labels: &labels, work: operation.work, dead: operation.dead };
    let mut unwritten = None;
    let mut kept = |written: io::Result<()>| {
        if unwritten.is_none() {
            unwritten = written.err();
        }
    };
    let SweepStreams { report, err } = streams;
    let (done, held_back) = if shape.live {
        let board = SweepBoard::new(shape.verb, total, shape.width, shape.colour);
        let mut err = err.as_mut();
        let done = board.drawn_while(&mut **report, || {
            run_ordered_told(&indices, workers, &work, Deadline::none(), |moment| match moment {
                Moment::Started(index) => board.started(&labels[index]),
                Moment::Finished(index, (value, reported)) => {
                    if let Some(err) = err.as_mut() {
                        kept(written_lines(&mut **err, reported));
                    }
                    board.finished_with_block(&labels[index], (operation.tag)(value), "", &report_bytes(&(operation.render)(value)));
                }
            })
        });
        let held_back = err.is_none();
        (done, held_back)
    } else {
        let mut finished = 0;
        let done = run_ordered_told(&indices, workers, &work, Deadline::none(), |moment| {
            if let Moment::Finished(index, (value, reported)) = moment {
                finished += 1;
                match err.as_mut() {
                    Some(err) => kept(written_lines(&mut **err, reported)),
                    None => kept(written_lines(&mut **report, reported)),
                }
                let line = finished_line(finished, total, (operation.tag)(value), &labels[index], "");
                let block = report_bytes(&(operation.render)(value));
                let kept_block = block.iter().rposition(|byte| *byte != b'\n').map_or(0, |last| last + 1);
                kept(if block.is_empty() { writeln!(report, "{line}") } else { writeln!(report, "{line}").and_then(|()| report.write_all(&block[..kept_block])).and_then(|()| writeln!(report)) });
            }
        });
        (done, false)
    };
    if let Some(error) = unwritten {
        return Err(error);
    }
    let mut values = Vec::new();
    for (value, reported) in done {
        if held_back {
            written_lines(&mut **report, &reported)?;
        }
        values.push(value);
    }
    Ok(values)
}

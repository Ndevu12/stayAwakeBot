//! Runs programs as a pipeline, each reading what the one before it writes, with no output held in memory.

use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use super::{Invocation, RunError, program_to_start};

const WAIT_STEP: Duration = Duration::from_millis(20);

/// Run programs as a pipeline within the longest of their time limits, the last one's output discarded, giving whether every one exited with 0.
pub fn run_piped(invocations: &[Invocation]) -> Result<bool, RunError> {
    let mut children = Vec::new();
    let started = start_each(invocations, &mut children);
    let answer = started.and_then(|()| awaited(&mut children, invocations.iter().map(|invocation| invocation.timeout).max().unwrap_or_default()));
    stop(&mut children);
    answer
}

/// Start each program with its input joined to the output of the one before it.
fn start_each(invocations: &[Invocation], children: &mut Vec<Child>) -> Result<(), RunError> {
    let mut previous = None;
    for (at, invocation) in invocations.iter().enumerate() {
        let mut command = Command::new(program_to_start(invocation)?);
        command.args(invocation.arguments()).env_clear().envs(&invocation.env);
        if let Some(cwd) = &invocation.cwd {
            command.current_dir(cwd);
        }
        let input = match previous.take() {
            Some(output) => Stdio::from(output),
            None if invocation.stdin.is_some() => Stdio::piped(),
            None => Stdio::null(),
        };
        let output = if at + 1 == invocations.len() { Stdio::null() } else { Stdio::piped() };
        let mut child = command.stdin(input).stdout(output).stderr(Stdio::null()).spawn().map_err(RunError::NotStarted)?;
        if let Some((bytes, mut pipe)) = invocation.stdin.clone().zip(child.stdin.take()) {
            thread::spawn(move || {
                let _ = pipe.write_all(&bytes);
            });
        }
        previous = child.stdout.take();
        children.push(child);
    }
    Ok(())
}

/// Wait for every program, giving false as soon as one fails and a time-out when the limit passes first.
fn awaited(children: &mut [Child], limit: Duration) -> Result<bool, RunError> {
    let started = Instant::now();
    let mut exited = vec![None; children.len()];
    loop {
        for (child, status) in children.iter_mut().zip(exited.iter_mut()).filter(|(_, status)| status.is_none()) {
            *status = match child.try_wait() {
                Ok(Some(done)) => Some(done.success()),
                Ok(None) => None,
                Err(_) => Some(false),
            };
        }
        if exited.contains(&Some(false)) {
            return Ok(false);
        }
        if exited.iter().all(Option::is_some) {
            return Ok(true);
        }
        if started.elapsed() >= limit {
            return Err(RunError::TimedOut(limit));
        }
        thread::sleep(WAIT_STEP);
    }
}

/// Stop every program still running and reap them all.
fn stop(children: &mut [Child]) {
    for child in children {
        let _ = child.kill();
        let _ = child.wait();
    }
}

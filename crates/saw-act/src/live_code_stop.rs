//! Ends running code with no file behind it: freezes every process holding it until a look finds
//! nothing new, writes one record of it, then ends each process and reads back that it ended.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use saw_platform::elevate;
use saw_platform::processes::own::saws_own_processes;
use saw_platform::processes::stopping::{self, Outcome};
use saw_platform::processes::Identity;
use saw_platform::sandbox::write::{self, AtALink, Mode};
use saw_utils::json::quoting::quoted;

/// The most rounds of freezing before the stop goes on to end what it froze.
const MOST_ROUNDS: usize = 12;
const CODE_KEPT: usize = 20_000;
const PROGRAM_KEPT: usize = 300;

/// One running process holding live code, found by a look at the process table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldCode {
    pub pid: u32,
    pub identity: Option<Identity>,
    pub code: String,
    pub program: String,
    pub confirmed: bool,
}

/// Freezes, ends and reads back a process.
pub trait ProcessControl {
    /// Stop a process running without ending it, and say what that did.
    fn freeze(&self, process: &Identity) -> Outcome;
    /// End a process, and say what that did.
    fn end(&self, process: &Identity) -> Outcome;
    /// Tell whether a process is no longer running.
    fn has_ended(&self, process: &Identity) -> bool;
}

/// Controls processes through the system.
pub struct ThisMachine;

impl ProcessControl for ThisMachine {
    fn freeze(&self, process: &Identity) -> Outcome {
        stopping::freeze(process)
    }

    fn end(&self, process: &Identity) -> Outcome {
        stopping::end(process)
    }

    fn has_ended(&self, process: &Identity) -> bool {
        stopping::has_ended(process)
    }
}

/// What one stop did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ending {
    pub matched: usize,
    pub frozen: usize,
    pub ended: usize,
    pub survived: Vec<u32>,
    pub refused: Vec<u32>,
    pub asked_for: Vec<u32>,
    pub left_unidentified: Vec<u32>,
    pub frozen_left: Vec<u32>,
    pub quiet: bool,
    pub still_holding: usize,
    pub captured: Option<PathBuf>,
    /// How asking the administrator ended, none where the stop did not ask.
    pub asking: Option<elevate::Outcome>,
}

impl Ending {
    /// Tell whether nothing that held live code is executing and nothing was left unreachable.
    pub fn finished(&self) -> bool {
        self.quiet && self.survived.is_empty() && self.refused.is_empty() && self.left_unidentified.is_empty() && self.frozen_left.is_empty() && self.still_holding == 0
    }
}

/// A process the stop froze: who it is, the code it holds and the program it runs.
struct Frozen {
    identity: Identity,
    code: String,
    program: String,
}

/// How the stop asks the administrator, through the system's own prompt, to end identified code
/// saw's account cannot: the asking itself, and the reader of a process's signature it checks first.
pub struct AskingRoot<'a> {
    pub end_as_root: &'a dyn Fn(&[u32], &BTreeMap<u32, String>) -> (elevate::Outcome, Vec<u32>),
    pub signature: &'a dyn Fn(u32) -> Option<String>,
}

/// Where the stop keeps its record of what it froze, and the time stamp that names it.
pub struct Capture<'a> {
    pub folder: &'a Path,
    pub stamp: &'a str,
}

/// Freeze every process holding live code until a look finds nothing new, then end each one.
/// saw's own process and those above it are never touched, nor is unidentified code outside the acting account.
/// Identified code only the administrator can end is asked for once, when `asking_root` is given.
pub fn stop_live_code<E>(
    find: &mut dyn FnMut() -> Result<Vec<HeldCode>, E>,
    control: &dyn ProcessControl,
    also_protected: &BTreeSet<u32>,
    own_account: Option<i64>,
    capture: &Capture<'_>,
    asking_root: Option<&AskingRoot<'_>>,
) -> Result<Ending, E> {
    stop_live_code_keeping(find, control, saws_own_processes(), also_protected, own_account, capture, asking_root)
}

/// Stop live code as `stop_live_code` does, keeping out the given processes of saw's own. With
/// none, saw's own could not be told, and every process is left as refused.
#[allow(clippy::too_many_arguments)]
pub fn stop_live_code_keeping<E>(
    find: &mut dyn FnMut() -> Result<Vec<HeldCode>, E>,
    control: &dyn ProcessControl,
    saws_own: Option<BTreeSet<u32>>,
    also_protected: &BTreeSet<u32>,
    own_account: Option<i64>,
    capture: &Capture<'_>,
    asking_root: Option<&AskingRoot<'_>>,
) -> Result<Ending, E> {
    let own_known = saws_own.is_some();
    let mut keep_out = saws_own.unwrap_or_default();
    keep_out.extend(also_protected);
    let mut held: BTreeMap<u32, Frozen> = BTreeMap::new();
    let mut held_done: BTreeSet<u32> = BTreeSet::new();
    let mut needs_privilege: BTreeMap<u32, Option<String>> = BTreeMap::new();
    let mut refused: Vec<u32> = Vec::new();
    let mut out = Ending::default();
    let signature = asking_root.map(|asking| asking.signature);
    let rounds = freeze_rounds(find, control, own_known, own_account, signature, &mut keep_out, &mut held, &mut needs_privilege, &mut refused, &mut out);
    if let Err(stopped) = rounds {
        out.frozen_left = held.keys().copied().collect();
        return Err(stopped);
    }
    out.matched = held.len() + needs_privilege.len() + refused.len();
    out.frozen = held.len();
    out.captured = capture_held(&held, capture);
    for pid in deepest_first(&held) {
        let identity = &held[&pid].identity;
        control.end(identity);
        if control.has_ended(identity) {
            out.ended += 1;
            held_done.insert(pid);
        } else {
            out.survived.push(pid);
        }
    }
    out.asked_for = needs_privilege.keys().copied().collect();
    let ended_as_root = match asking_root {
        Some(asking) if !out.asked_for.is_empty() => {
            let signatures: BTreeMap<u32, String> = needs_privilege.iter().filter_map(|(pid, signature)| Some((*pid, signature.clone()?))).collect();
            let (asked, ended) = (asking.end_as_root)(&out.asked_for, &signatures);
            out.asking = Some(asked);
            ended
        }
        _ => Vec::new(),
    };
    out.ended += ended_as_root.len();
    refused.extend(out.asked_for.iter().copied().filter(|pid| !ended_as_root.contains(pid)));
    out.refused = refused.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
    out.frozen_left = held.keys().copied().filter(|pid| !held_done.contains(pid)).collect();
    out.still_holding = find()?.len();
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn freeze_rounds<E>(
    find: &mut dyn FnMut() -> Result<Vec<HeldCode>, E>,
    control: &dyn ProcessControl,
    own_known: bool,
    own_account: Option<i64>,
    signature: Option<&dyn Fn(u32) -> Option<String>>,
    keep_out: &mut BTreeSet<u32>,
    held: &mut BTreeMap<u32, Frozen>,
    needs_privilege: &mut BTreeMap<u32, Option<String>>,
    refused: &mut Vec<u32>,
    out: &mut Ending,
) -> Result<(), E> {
    for _ in 0..MOST_ROUNDS {
        let fresh: Vec<HeldCode> =
            find()?.into_iter().filter(|item| item.identity.is_some() && !held.contains_key(&item.pid) && !keep_out.contains(&item.pid)).collect();
        if fresh.is_empty() {
            out.quiet = true;
            break;
        }
        for item in fresh {
            let Some(identity) = item.identity else { continue };
            if !own_known {
                refused.push(item.pid);
                keep_out.insert(item.pid);
                continue;
            }
            if !item.confirmed && !only_of(&identity, own_account) {
                out.left_unidentified.push(item.pid);
                keep_out.insert(item.pid);
                continue;
            }
            match control.freeze(&identity) {
                Outcome::Signalled => {
                    let program = item.program.chars().take(PROGRAM_KEPT).collect();
                    held.insert(item.pid, Frozen { identity, code: item.code, program });
                }
                Outcome::NeedsPrivilege if item.confirmed => {
                    needs_privilege.insert(item.pid, signature.and_then(|read| read(item.pid)));
                    keep_out.insert(item.pid);
                }
                Outcome::NeedsPrivilege => {
                    out.left_unidentified.push(item.pid);
                    keep_out.insert(item.pid);
                }
                Outcome::Refused => {
                    refused.push(item.pid);
                    keep_out.insert(item.pid);
                }
                Outcome::AlreadyGone | Outcome::Recycled => {
                    keep_out.insert(item.pid);
                }
            }
        }
    }
    Ok(())
}

/// Tell whether a process holds no account but the given one.
fn only_of(identity: &Identity, own_account: Option<i64>) -> bool {
    let Some(own) = own_account else { return false };
    if identity.held_uids.is_empty() { identity.uid == own } else { identity.held_uids.iter().all(|uid| *uid == own) }
}

/// Order the frozen processes as they must be ended: children before parents.
fn deepest_first(held: &BTreeMap<u32, Frozen>) -> Vec<u32> {
    let depth = |pid: u32| {
        let (mut steps, mut seen, mut current) = (0usize, BTreeSet::new(), pid);
        while let Some(frozen) = held.get(&current) {
            if !seen.insert(current) || !held.contains_key(&frozen.identity.ppid) {
                break;
            }
            current = frozen.identity.ppid;
            steps += 1;
        }
        steps
    };
    let mut order: Vec<u32> = held.keys().copied().collect();
    order.sort_by_key(|pid| (std::cmp::Reverse(depth(*pid)), *pid));
    order
}

/// Write one record of what was frozen, with one representative piece of code, and give its path.
fn capture_held(held: &BTreeMap<u32, Frozen>, capture: &Capture<'_>) -> Option<PathBuf> {
    let (first_pid, first) = held.iter().next()?;
    let processes: Vec<String> = held
        .iter()
        .map(|(pid, frozen)| {
            format!(
                "    {{\n      \"pid\": {pid},\n      \"ppid\": {},\n      \"uid\": {},\n      \"start_time\": {},\n      \"program\": {}\n    }}",
                frozen.identity.ppid,
                frozen.identity.uid,
                frozen.identity.start_time,
                quoted(&frozen.program, true)
            )
        })
        .collect();
    let code: String = first.code.chars().take(CODE_KEPT).collect();
    let record = format!(
        "{{\n  \"captured_at\": {},\n  \"processes\": [\n{}\n  ],\n  \"representative_pid\": {first_pid},\n  \"code\": {},\n  \"code_bytes\": {}\n}}",
        quoted(capture.stamp, true),
        processes.join(",\n"),
        quoted(&code, true),
        first.code.chars().count()
    );
    let target = capture.folder.join(format!("live-code-{}-{first_pid}.json", capture.stamp));
    write::replace(&target, record.as_bytes(), Mode::AsAPlainWrite, AtALink::FollowTrusted).ok()?;
    Some(target)
}

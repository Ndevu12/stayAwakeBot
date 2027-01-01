//! Stops the live code `saw harden` found on this machine through the stop `saw watch` uses, asking
//! the administrator through the system's own prompt for identified code only root can end.

use std::collections::{BTreeMap, BTreeSet};

use saw_act::live_code_stop::{self, stop_live_code, AskingRoot, Capture, Ending, HeldCode};
use saw_domains::host::live_code::LiveCodeFinder;
use saw_engine::policy::Policy;
use saw_model::harden::{Asking, LiveCodeEnding, LiveCodeStop};
use saw_platform::elevate::{self, System};
use saw_platform::env::Environment;
use saw_platform::processes::hold::raise_open_file_limit;
use saw_platform::processes::own::account_saw_acts_for;
use saw_platform::processes::program_gone::maps_the_hosts_root;
use saw_platform::processes::{look_holding, ps_signature, stopping, Look};
use saw_platform::sandbox::stores::Stores;
use saw_utils::local_time::Now;

use crate::commands::watch::pass::{held_code, stamps};

/// Freeze and end every process holding live code under the policy's signatures, and say what that did.
pub fn stop_live_code_here(environment: &Environment, policy: &Policy, now: &Now) -> LiveCodeStop {
    raise_open_file_limit();
    let mut finder = LiveCodeFinder::for_this_host(policy.signatures());
    let mut find = || -> Result<Vec<HeldCode>, String> {
        let Look { snapshot, .. } = look_holding(&mut |_| true);
        if !snapshot.supported || snapshot.processes.is_empty() {
            return Ok(Vec::new());
        }
        let findings = finder.find(&snapshot).map_err(|stopped| format!("{}: {}", stopped.kind, stopped.message))?;
        Ok(findings.found.into_iter().map(held_code).collect())
    };
    let reaches_root = maps_the_hosts_root();
    let host = System { env: environment.os_variables().clone() };
    let run_as_root = |argv: &[String]| elevate::run_as_root(argv, &host);
    let end_as_root = |pids: &[u32], signatures: &BTreeMap<u32, String>| stopping::end_as_root(pids, signatures, &run_as_root, &ps_signature);
    let asking = AskingRoot { end_as_root: &end_as_root, signature: &ps_signature };
    let folder = Stores::new(environment).captured();
    let (_, stamp) = stamps(now);
    let capture = Capture { folder: &folder, stamp: &stamp };
    let own_account = account_saw_acts_for(environment);
    match stop_live_code(&mut find, &live_code_stop::ThisMachine, &BTreeSet::new(), own_account, &capture, reaches_root.then_some(&asking)) {
        Ok(ending) => LiveCodeStop::Ended(ending_reported(&ending, !reaches_root)),
        Err(stopped) => LiveCodeStop::Failed(stopped),
    }
}

/// Give what a stop did in the terms `saw harden`'s report reads.
pub fn ending_reported(ending: &Ending, cannot_reach_the_machines_root: bool) -> LiveCodeEnding {
    let asking = match ending.asking {
        Some(elevate::Outcome::NotAnAdministrator) => Asking::NotAnAdministrator,
        Some(elevate::Outcome::NotAvailable) => Asking::NotAvailable,
        _ => Asking::Other,
    };
    LiveCodeEnding {
        finished: ending.finished(),
        matched: ending.matched > 0,
        survived: !ending.survived.is_empty(),
        frozen_left: !ending.frozen_left.is_empty(),
        refused: !ending.refused.is_empty(),
        cannot_reach_the_machines_root,
        asking,
        left_unidentified: !ending.left_unidentified.is_empty(),
        quiet: ending.quiet,
    }
}

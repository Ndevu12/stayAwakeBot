//! Runs `saw govern install`, `status` and `uninstall`: the stand-in places itself, says whether it
//! is placed, or takes itself back out, told where this saw is.

use std::ffi::OsString;

use saw_engine::records::Records;
use saw_platform::env::Environment;
use saw_platform::programs::ExitCode;
use saw_platform::programs::attached::waited;
use saw_platform::sandbox::stores::Stores;
use saw_present::standin_messages::could_not_run;
use saw_present::standin_messages::placing::{standin_not_available, this_saw_not_found};

use super::standin_program::{standin_beside_this_saw, this_saw};
use crate::commands::hook::show_status::account_git;

const DID_NOT_RUN: u8 = 4;
const ENDED_BY_A_SIGNAL: u8 = 1;

/// Run a placement action in the stand-in, saying first, for status, when saw keeps no records.
pub fn run(action: &str) -> ExitCode {
    let environment = Environment::from_process();
    if action == "status" {
        say_when_records_are_not_kept(&environment);
    }
    let Some(standin) = standin_beside_this_saw() else {
        eprintln!("{}", standin_not_available());
        return ExitCode::from(DID_NOT_RUN);
    };
    let own = this_saw();
    if action == "install" && own.is_none() {
        eprintln!("{}", this_saw_not_found());
        return ExitCode::from(DID_NOT_RUN);
    }
    let mut args = vec![OsString::from(action)];
    if let Some(own) = own {
        args.extend([OsString::from("--saw"), own.into_os_string()]);
    }
    match waited(&standin, &args, &[]) {
        Ok(code) => ExitCode::from(code.and_then(|code| u8::try_from(code).ok()).unwrap_or(ENDED_BY_A_SIGNAL)),
        Err(error) => {
            eprintln!("{}", could_not_run(&standin.display().to_string(), &error.to_string()));
            ExitCode::from(DID_NOT_RUN)
        }
    }
}

fn say_when_records_are_not_kept(environment: &Environment) {
    let Ok(git) = account_git(environment) else { return };
    let folder = Stores::new(environment).records_folder();
    if let Err(not_kept) = Records::new(&folder, &git).kept() {
        eprintln!("{}", not_kept.says());
    }
}

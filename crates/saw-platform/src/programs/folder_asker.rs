//! Asks a program in a folder with exactly the environment and input given, and reads what it did.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use super::streaming::{self, Streaming};
use super::{run, Asker, Finished, Invocation};

/// Asks programs on this machine in one folder, with one environment and one input, each within a
/// time limit.
#[derive(Debug, Clone, Default)]
pub struct FolderAsker {
    pub folder: PathBuf,
    /// The whole environment the program sees.
    pub environment: BTreeMap<OsString, OsString>,
    /// What the program reads on its input, none for no input at all.
    pub input: Option<Vec<u8>>,
    pub timeout: Duration,
}

impl FolderAsker {
    /// Start a command whose standard output is read while it runs, none when it could not start.
    pub fn start(&self, argv: &[String]) -> Option<Streaming> {
        streaming::start(&self.invocation(argv)?).ok()
    }

    fn invocation(&self, argv: &[String]) -> Option<Invocation> {
        let (program, args) = argv.split_first()?;
        Some(Invocation {
            program: PathBuf::from(program),
            args: args.to_vec(),
            env: self.environment.clone(),
            cwd: Some(self.folder.clone()),
            stdin: self.input.clone(),
            timeout: self.timeout,
            ..Invocation::default()
        })
    }
}

impl Asker for FolderAsker {
    fn ask(&self, argv: &[String]) -> Option<Finished> {
        run(&self.invocation(argv)?).ok()
    }
}

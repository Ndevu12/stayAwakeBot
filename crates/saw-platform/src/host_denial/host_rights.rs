//! What saw may do on this host: the administrator's rights, the account it acts for, and the runner
//! of the immutable-flag tools.

use crate::env::Environment;
use crate::programs::{self, RunInvocation};

/// What saw may do on this host, handed to the acts that need the administrator's rights.
pub struct HostRights<'a> {
    pub privileged: bool,
    pub environment: &'a Environment,
    pub run: &'a RunInvocation<'a>,
}

impl<'a> HostRights<'a> {
    /// The rights this process has, the flag tools run for real.
    pub fn of_this_process(environment: &'a Environment) -> Self {
        HostRights { privileged: super::privileged(), environment, run: &programs::run }
    }
}

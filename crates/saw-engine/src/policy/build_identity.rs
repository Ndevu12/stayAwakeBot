//! Names the build a program was compiled from by its source commit, written into the program as
//! it is built, and by the system it was built for, so that a record of a judgement holds only for
//! the same code and the data built into it.

use std::env::consts::{ARCH, FAMILY, OS};

/// A build, named by the source commit it was compiled from and the system it was built for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildIdentity {
    commit: String,
    target: String,
}

impl BuildIdentity {
    /// Name the build this program was compiled from: the commit the build that ships it sets in
    /// `SAW_BUILD_COMMIT`, on the system it was built for. Returns the identity, or None for a
    /// build that does not name its commit.
    pub fn of_this_build() -> Option<BuildIdentity> {
        option_env!("SAW_BUILD_COMMIT").and_then(BuildIdentity::from_commit)
    }

    /// Name a build of a commit for the system this program was built for. Takes the commit as
    /// lower-case hex, 40 or 64 characters long. Returns the identity, or None for any other text.
    pub fn from_commit(commit: &str) -> Option<BuildIdentity> {
        BuildIdentity::for_target(commit, &this_target())
    }

    /// Name a build of a commit for a named system. Takes the commit as lower-case hex, 40 or 64
    /// characters long, and the system as its family, name and architecture. Returns the identity,
    /// or None for any other commit or an empty system.
    pub fn for_target(commit: &str, target: &str) -> Option<BuildIdentity> {
        let hex = commit.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        let named = hex && matches!(commit.len(), 40 | 64) && !target.is_empty();
        named.then(|| BuildIdentity { commit: commit.to_string(), target: target.to_string() })
    }

    /// Return the commit the build is named by.
    pub fn commit(&self) -> &str {
        &self.commit
    }

    /// Return the system the build is for, as its family, name and architecture.
    pub fn target(&self) -> &str {
        &self.target
    }
}

/// Return the system this program was built for, as its family, name and architecture.
pub fn this_target() -> String {
    format!("{FAMILY}-{OS}-{ARCH}")
}

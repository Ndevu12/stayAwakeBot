//! The names saw gives what it moves aside or removes where a host denial goes, and what putting
//! back what it moved aside did.

/// The mark in the name of what `saw harden` moved aside from a location.
pub const HELD_ASIDE_MARK: &str = ".saw-held-";
/// The mark in the name of what `saw harden` is removing from a location.
pub const REMOVING_MARK: &str = ".saw-removing-";
/// The most bytes of a staging kit's manifest read to tell the kit.
pub const LARGEST_KIT_MANIFEST: u64 = 64 * 1024;

/// What putting back what saw last moved aside from a location did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutBack {
    PutBack,
    KeptAside,
    PathTaken,
    NotPutBack,
    NothingHeld,
}

impl PutBack {
    /// Name the outcome as saw's records and reports name it.
    pub fn name(self) -> &'static str {
        match self {
            PutBack::PutBack => "put-back",
            PutBack::KeptAside => "kept-aside",
            PutBack::PathTaken => "path-taken",
            PutBack::NotPutBack => "not-put-back",
            PutBack::NothingHeld => "nothing-held",
        }
    }
}

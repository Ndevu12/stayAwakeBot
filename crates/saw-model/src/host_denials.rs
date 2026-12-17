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

/// Where a host denial stands at one location after `saw harden` placed or took it back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DenialState {
    Enforcing,
    EnforcingAsYou,
    NeedsRoot,
    InALiveInstall,
    NotHereYet,
    Removed,
    NothingToRemove,
    LockedOverContent,
    LeftOpenOverContent,
    HeldByAnotherAccount,
    NotWhereItWasNamed,
    Unknown,
    Occupied,
}

impl DenialState {
    /// Name the state as saw's reports name it.
    pub fn name(self) -> &'static str {
        match self {
            DenialState::Enforcing => "enforcing",
            DenialState::EnforcingAsYou => "enforcing-as-you",
            DenialState::NeedsRoot => "needs-root",
            DenialState::InALiveInstall => "in-a-live-install",
            DenialState::NotHereYet => "not-here-yet",
            DenialState::Removed => "removed",
            DenialState::NothingToRemove => "nothing-to-remove",
            DenialState::LockedOverContent => "locked-over-content",
            DenialState::LeftOpenOverContent => "left-open-over-content",
            DenialState::HeldByAnotherAccount => "held-by-another-account",
            DenialState::NotWhereItWasNamed => "not-where-it-was-named",
            DenialState::Unknown => "unknown",
            DenialState::Occupied => "occupied",
        }
    }

    /// Tell whether the location is held closed: a denial in place, or a lock left over content.
    pub fn is_held(self) -> bool {
        matches!(self, DenialState::Enforcing | DenialState::EnforcingAsYou | DenialState::LockedOverContent)
    }
}

/// What became of a known worm's staging kit met where a denial goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitRemoval {
    Removed,
    Left,
}

impl KitRemoval {
    /// Name the outcome as saw's reports name it.
    pub fn name(self) -> &'static str {
        match self {
            KitRemoval::Removed => "removed",
            KitRemoval::Left => "left",
        }
    }
}

/// What placing or taking back the denial at one location did, read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenialOutcome {
    pub path: std::path::PathBuf,
    pub state: DenialState,
    pub detail: String,
    pub moved_aside: bool,
    pub put_back: Option<PutBack>,
    pub kit: Option<KitRemoval>,
}

impl DenialOutcome {
    /// An outcome with nothing moved aside, put back or removed.
    pub fn new(path: &std::path::Path, state: DenialState, detail: &str) -> DenialOutcome {
        DenialOutcome { path: path.to_path_buf(), state, detail: detail.into(), moved_aside: false, put_back: None, kit: None }
    }
}

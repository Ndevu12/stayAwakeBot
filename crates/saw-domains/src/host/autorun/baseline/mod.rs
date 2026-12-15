//! The autorun baseline: what the last run saw, kept across runs to add a novelty signal. It is
//! never trusted for safety: an absent, corrupt or tampered baseline adds no novelty, and every
//! entry is still graded.

mod next_state;
mod stored;

use std::collections::HashMap;
use std::path::PathBuf;

use saw_platform::env::Environment;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::entry::AutorunEntry;

pub use next_state::{next_state, NextState, MAX_REMEMBERED};
pub use stored::{load_baseline, save_baseline, self_hash, VERSION};

/// How an entry compares with the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Novelty {
    New,
    Changed,
    Known,
    Returned,
}

impl Novelty {
    /// Name the comparison as main writes it. Returns the name.
    pub fn name(self) -> &'static str {
        match self {
            Novelty::New => "new",
            Novelty::Changed => "changed",
            Novelty::Known => "known",
            Novelty::Returned => "returned",
        }
    }
}

/// How the baseline read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaselineStatus {
    Absent,
    Corrupt,
    Tampered,
    Loaded,
}

impl BaselineStatus {
    /// Name the status as main writes it. Returns the name.
    pub fn name(self) -> &'static str {
        match self {
            BaselineStatus::Absent => "absent",
            BaselineStatus::Corrupt => "corrupt",
            BaselineStatus::Tampered => "tampered",
            BaselineStatus::Loaded => "loaded",
        }
    }
}

/// What a run recorded about one entry: its content fingerprint, its surface (empty for a row from
/// a version-1 snapshot), and whether that run enumerated it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub digest: SurrogateText,
    pub location: String,
    pub observed: bool,
}

/// A map that keeps its keys in first-insertion order, a later insert replacing the value in place,
/// like a Python dict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remembered<V> {
    items: Vec<(SurrogateText, V)>,
    positions: HashMap<SurrogateText, usize>,
}

impl<V> Default for Remembered<V> {
    fn default() -> Self {
        Remembered { items: Vec::new(), positions: HashMap::new() }
    }
}

impl<V> Remembered<V> {
    /// Set a key's value, keeping its first position. Takes the key and the value.
    pub fn insert(&mut self, key: SurrogateText, value: V) {
        match self.positions.get(&key) {
            Some(at) => self.items[*at].1 = value,
            None => {
                self.positions.insert(key.clone(), self.items.len());
                self.items.push((key, value));
            }
        }
    }

    /// Set a key's value if it has none yet. Takes the key and the value.
    pub fn insert_if_absent(&mut self, key: SurrogateText, value: V) {
        if !self.contains(&key) {
            self.insert(key, value);
        }
    }

    /// Look a key up. Takes the key. Returns its value, or None.
    pub fn get(&self, key: &SurrogateText) -> Option<&V> {
        self.positions.get(key).map(|at| &self.items[*at].1)
    }

    /// Tell whether a key is held. Takes the key. Returns the answer.
    pub fn contains(&self, key: &SurrogateText) -> bool {
        self.positions.contains_key(key)
    }

    /// Count the keys. Returns the count.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Tell whether no key is held. Returns the answer.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Walk the keys and values in order. Returns the walk.
    pub fn iter(&self) -> impl Iterator<Item = (&SurrogateText, &V)> {
        self.items.iter().map(|(key, value)| (key, value))
    }
}

/// The baseline as read: the entries the last run recorded, the removals it remembers with when
/// each was seen gone, and how it read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Baseline {
    pub entries: Remembered<Seen>,
    pub removed: Remembered<SurrogateText>,
    pub status: BaselineStatus,
}

impl Baseline {
    /// Build an empty baseline with a status. Takes the status. Returns the baseline.
    pub fn with_status(status: BaselineStatus) -> Baseline {
        Baseline { entries: Remembered::default(), removed: Remembered::default(), status }
    }

    /// Tell whether the baseline loaded cleanly, the only case it adds novelty. Returns the answer.
    pub fn trusted(&self) -> bool {
        self.status == BaselineStatus::Loaded
    }
}

/// Where the baseline lives, and whether this host is disposable and keeps no baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineStore {
    pub path: PathBuf,
    pub ephemeral: bool,
}

impl BaselineStore {
    /// Find the baseline for an environment: the path it names, else saw's state folder, and
    /// disposable under CI. Takes the environment. Returns the store.
    pub fn for_environment(env: &Environment) -> BaselineStore {
        let path = env.autorun_baseline_path().unwrap_or_else(|| env.xdg_state_home().join("saw").join("autorun-baseline.json"));
        BaselineStore { path, ephemeral: env.is_ci() }
    }
}

/// Compare this run's entries with the baseline. Takes the entries and the baseline. Returns each
/// key's novelty, all known when the baseline is not trusted.
pub fn novelty(entries: &[AutorunEntry], baseline: &Baseline) -> HashMap<SurrogateText, Novelty> {
    entries
        .iter()
        .map(|entry| {
            let key = entry.key();
            let found = if !baseline.trusted() {
                Novelty::Known
            } else if baseline.removed.contains(&key) {
                Novelty::Returned
            } else {
                match baseline.entries.get(&key) {
                    Some(seen) if seen.observed => {
                        if seen.digest == SurrogateText::from(entry.digest()) { Novelty::Known } else { Novelty::Changed }
                    }
                    _ => Novelty::New,
                }
            };
            (key, found)
        })
        .collect()
}

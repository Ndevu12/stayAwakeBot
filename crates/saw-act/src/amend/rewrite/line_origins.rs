//! Whose line each commit holds, followed through history from where it comes until it goes.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use saw_git::pushed::CommitWithParents;

use super::own_lines::KeptText;

/// What one commit holds of a repaired file.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Line {
    /// No file there, or one the repair leaves alone.
    Absent,
    /// The file is malware, alone or with a file beside it.
    Infected,
    /// The line is on, beside files none of which is malware.
    BesideClean,
    /// The line is on, with no file beside it or only a link beside it, and none of it malware.
    Alone,
    /// The line is on, beside a file not read whole.
    Unsure,
    /// The line would be harmless beside malware too.
    Harmless,
}

/// Whose line the settings of one history hold.
#[derive(Default)]
pub(super) struct Whose {
    pub kept: KeptText,
    /// The commits the repair starts from, on each line of history: where malware first lies beside the line, or where saw cannot tell.
    pub arrivals: BTreeSet<String>,
}

/// Tell whose line each commit holds, parents first. It is the operator's own from a commit with clean files beside it, unless malware
/// lay beside it earlier, or brought the same file earlier or on another line of history.
pub(super) fn whose_lines(graph: &[CommitWithParents], lines: &[Line], versions: &[Option<&str>]) -> Whose {
    let history = LineHistory::new(graph, lines, versions);
    let mut brought = Brought::new();
    loop {
        let (whose, found) = history.followed(&brought);
        if found == brought {
            return whose;
        }
        brought = found;
    }
}

/// The places of the commits a version of the file came with, on the way to one commit.
type Arrivals = Rc<BTreeSet<usize>>;

/// Each version malware brought, with the commits it came with there.
type Brought<'c> = BTreeMap<&'c str, BTreeSet<Arrivals>>;

/// One file through one history, each commit by its place: what it holds, its parents and the commits its version came with.
struct LineHistory<'c> {
    graph: &'c [CommitWithParents],
    lines: &'c [Line],
    versions: &'c [Option<&'c str>],
    parents: Vec<Vec<usize>>,
    arrivals: Vec<Arrivals>,
}

impl<'c> LineHistory<'c> {
    fn new(graph: &'c [CommitWithParents], lines: &'c [Line], versions: &'c [Option<&'c str>]) -> LineHistory<'c> {
        let places: BTreeMap<&String, usize> = graph.iter().enumerate().map(|(at, (commit, _))| (commit, at)).collect();
        let parents: Vec<Vec<usize>> = graph.iter().enumerate().map(|(at, (_, parents))| parents.iter().filter_map(|parent| places.get(parent).copied()).filter(|place| *place < at).collect()).collect();
        let mut arrivals: Vec<Arrivals> = Vec::with_capacity(graph.len());
        for (at, parents) in parents.iter().enumerate() {
            let same = parents.iter().filter(|parent| versions[**parent] == versions[at]);
            arrivals.push(same.map(|parent| Rc::clone(&arrivals[*parent])).reduce(joined).unwrap_or_else(|| Rc::new(BTreeSet::from([at]))));
        }
        LineHistory { graph, lines, versions, parents, arrivals }
    }

    /// Follow the line through every commit, parents first, given the versions malware is known to have brought. Gives them with those
    /// found on the way.
    fn followed(&self, brought: &Brought<'c>) -> (Whose, Brought<'c>) {
        let (mut whose, mut found) = (Whose::default(), brought.clone());
        let nowhere = vec![false; self.graph.len()];
        let (mut own, mut worms, mut repaired) = (nowhere.clone(), nowhere.clone(), nowhere);
        let mut worms_with: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (at, (commit, _)) in self.graph.iter().enumerate() {
            let (line, version) = (self.lines[at], self.versions[at]);
            let after = |marked: &[bool]| self.parents[at].iter().any(|parent| marked[*parent]);
            let is_on = matches!(line, Line::Infected | Line::BesideClean | Line::Alone | Line::Unsure);
            let came_with_malware = || after(&worms) || version.is_some_and(|version| self.came_back(at, worms_with.get(version)) || self.came_from_elsewhere(at, brought.get(version)));
            if is_on && after(&own) {
                own[at] = true;
            } else if is_on && (line == Line::Infected || came_with_malware()) {
                worms[at] = true;
                if let Some(version) = version {
                    worms_with.entry(version).or_default().push(at);
                    if line == Line::Infected {
                        found.entry(version).or_default().insert(Rc::clone(&self.arrivals[at]));
                    }
                }
            } else {
                own[at] = line == Line::BesideClean;
            }
            if line == Line::Harmless || (own[at] && !matches!(line, Line::Infected | Line::Unsure)) {
                whose.kept.commits.insert(commit.clone());
                whose.kept.blobs.extend(version.map(String::from));
            } else if line != Line::Absent {
                if matches!(line, Line::Infected | Line::Unsure) && !after(&repaired) {
                    whose.arrivals.insert(commit.clone());
                }
                repaired[at] = true;
            }
        }
        (whose, found)
    }

    /// Tell whether the version at a place comes after a commit where malware lay beside it.
    fn came_back(&self, at: usize, worms: Option<&Vec<usize>>) -> bool {
        (self.arrivals[at].contains(&at) || self.parents[at].len() > 1) && worms.is_some_and(|worms| self.comes_after(at, worms))
    }

    /// Tell whether the version that comes at a place came with malware on a line of history that does not start there.
    fn came_from_elsewhere(&self, at: usize, brought: Option<&BTreeSet<Arrivals>>) -> bool {
        let Some(brought) = brought.filter(|_| self.arrivals[at].contains(&at)) else { return false };
        let after = self.commits_after(at);
        brought.iter().any(|there| !there.contains(&at) && there.iter().any(|arrival| !after[*arrival]))
    }

    /// Mark each commit that comes after one.
    fn commits_after(&self, one: usize) -> Vec<bool> {
        let mut after = vec![false; self.parents.len()];
        for at in one + 1..after.len() {
            after[at] = self.parents[at].iter().any(|parent| *parent == one || after[*parent]);
        }
        after
    }

    /// Tell whether a commit comes after one of some others, given in order.
    fn comes_after(&self, later: usize, others: &[usize]) -> bool {
        let Some(first) = others.first() else { return false };
        let mut met = vec![false; later];
        let mut next = self.parents[later].clone();
        while let Some(place) = next.pop() {
            if place < *first || std::mem::replace(&mut met[place], true) {
                continue;
            }
            if others.binary_search(&place).is_ok() {
                return true;
            }
            next.extend(&self.parents[place]);
        }
        false
    }
}

/// Join two sets, sharing the one that already holds the other.
fn joined(one: Arrivals, other: Arrivals) -> Arrivals {
    if other.is_subset(&one) {
        one
    } else if one.is_subset(&other) {
        other
    } else {
        Rc::new(one.union(&other).copied().collect())
    }
}

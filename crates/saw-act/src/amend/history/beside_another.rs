//! Where a file that is malware only beside another one lies beside it.

use std::collections::BTreeSet;

use saw_git::history::GitRepo;
use saw_git::pushed::{Introduced, Role};
use saw_model::finding::Confidence;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::{Reading, every_copy};

/// List the commits where one of the files is malware beside another one, whichever versions the branches hold of either.
pub fn infected_beside_another(reading: &Reading<'_>, paths: &BTreeSet<SurrogateText>, commits: &[String], unread: &mut Vec<String>) -> BTreeSet<String> {
    let judged = paths.iter().filter(|path| !commits.is_empty() && reading.scan.is_judged_beside(path));
    judged.flat_map(|path| infected_with(reading, path, paths, commits, unread)).collect()
}

/// Tell whether a commit holds a version as malware: by itself, or beside another of the listed files.
pub fn is_malware_in(reading: &Reading<'_>, commit: &str, entry: &Introduced, listed: &BTreeSet<SurrogateText>, unread: &mut Vec<String>) -> bool {
    !reading.scan.is_judged_beside(&entry.path) || is_confirmed(reading, std::slice::from_ref(entry)) || !infected_with(reading, &entry.path, listed, &[commit.to_string()], unread).is_empty()
}

/// List the commits where a file is malware beside one of the listed files.
fn infected_with(reading: &Reading<'_>, path: &SurrogateText, listed: &BTreeSet<SurrogateText>, commits: &[String], unread: &mut Vec<String>) -> BTreeSet<String> {
    let in_each_view = reading.objects.with_and_without_missing_folders(|objects| Some(infected_in(objects, reading, path, listed, commits)));
    let mut infected = BTreeSet::new();
    for (in_this_view, unread_in_it) in in_each_view.into_iter().flatten() {
        infected.extend(in_this_view);
        unread.extend(unread_in_it);
    }
    infected
}

/// List the commits as `infected_with` does, asking the given objects, with what could not be read.
fn infected_in(objects: &GitRepo<'_>, reading: &Reading<'_>, path: &SurrogateText, listed: &BTreeSet<SurrogateText>, commits: &[String]) -> (BTreeSet<String>, Vec<String>) {
    let held = |path: &SurrogateText| objects.files_led_to(commits, std::slice::from_ref(path)).map(|held| held.into_iter().map(|mut here| here.pop().flatten()).collect::<Vec<_>>());
    let (mut infected, mut unread) = (BTreeSet::new(), Vec::new());
    let Some(own) = held(path) else {
        return (infected, vec![every_copy(path)]);
    };
    let versions: Vec<Introduced> = own.iter().flatten().collect::<BTreeSet<_>>().into_iter().map(|oid| version_in_history(path, oid)).collect();
    let together = reading.scan.held_together(reading.repo, &versions, listed, commits);
    unread.extend(together.unread.iter().map(every_copy));
    for pair in together.pairs.iter().filter(|pair| is_confirmed(reading, *pair)) {
        let [version, beside] = pair;
        let Some(others) = held(&beside.path) else {
            unread.push(every_copy(path));
            continue;
        };
        let holds_both = |at: usize| own[at].as_ref() == Some(&version.oid) && others[at].as_ref() == Some(&beside.oid);
        infected.extend((0..commits.len()).filter(|at| holds_both(*at)).map(|at| commits[at].clone()));
    }
    (infected, unread)
}

/// Tell whether saw confirms the first of some versions beside the others.
fn is_confirmed(reading: &Reading<'_>, versions: &[Introduced]) -> bool {
    let scanned = reading.scan.scan(reading.repo, reading.display, versions);
    scanned.findings.iter().any(|(finding, place)| *place == Some(0) && finding.confidence == Confidence::Confirmed && !finding.advisory_only)
}

/// Name a version of a file for a scan, whichever commit holds it.
fn version_in_history(path: &SurrogateText, oid: &str) -> Introduced {
    Introduced { path: path.clone(), oid: oid.to_string(), link: false, executable: false, commit: String::new(), role: Role::History }
}

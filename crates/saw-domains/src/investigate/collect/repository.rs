//! Collects one repository: its push log, a mirror checked against GitHub's branches, recovery of
//! every logged commit, a bundle of every ref, and the record of what collection found.

use saw_git::mirror_recovery::{branches_held, bundle_every_ref, holds_a_ref};
use saw_model::documents::evidence_manifest::{CollectRecord, EvidenceFile, WRITTEN_BY_SAW};
use saw_utils::json::value_writing::dumps;

use super::evidence_files::{entry, make_folder, write_bytes, write_document};
use super::recovery::{logged_commits, recover};
use super::{ActivitySource, CollectRun, RepositoryCopier};

const PUSH_LOG: &str = "pushlog.json";
const COLLECT_RECORD: &str = "collect.json";
const BUNDLE: &str = "bundle";

/// Collects one repository into the evidence folder under its owner's lowercase name, adding each file
/// it writes to the manifest's entries. Gives its record, none when its name cannot be a folder.
pub(super) fn collect_repository(source: &dyn ActivitySource, copier: &dyn RepositoryCopier, slug: &str, run: &CollectRun<'_>, files: &mut Vec<EvidenceFile>, warn: &mut dyn FnMut(&str)) -> Option<CollectRecord> {
    let Some((owner, name)) = slug.split_once('/').filter(|(owner, name)| safe_name(owner) && safe_name(name)) else {
        warn(&format!("{slug} was not collected: its name cannot be a folder name"));
        return None;
    };
    let source_url = format!("https://github.com/{slug}");
    let mut record = CollectRecord {
        recovered: Vec::new(), unretrievable: Vec::new(), collected_at: run.collected_at.into(), source: source_url.clone(), empty_repository: false, failure: None,
    };
    let owner = owner.to_ascii_lowercase();
    let collection = Collection { source, copier, slug, owner: &owner, name, run };
    if let Err(failure) = collection.gather(&mut record, files) {
        record.failure = Some(failure);
    }
    let written = make_folder(&run.evidence.join(&owner)).and_then(|()| collection.write_record(&record, files));
    if let Err(failure) = written {
        warn(&format!("the record of {slug} was not written: {failure}"));
    }
    Some(record)
}

/// One repository being collected.
struct Collection<'a> {
    source: &'a dyn ActivitySource,
    copier: &'a dyn RepositoryCopier,
    slug: &'a str,
    owner: &'a str,
    name: &'a str,
    run: &'a CollectRun<'a>,
}

impl Collection<'_> {
    /// Gives the path of one of the repository's evidence files inside the evidence folder.
    fn relative(&self, ending: &str) -> String {
        format!("{}/{}.{ending}", self.owner, self.name)
    }

    /// Reads the push log, mirrors the repository, recovers every logged commit and bundles the mirror.
    fn gather(&self, record: &mut CollectRecord, files: &mut Vec<EvidenceFile>) -> Result<(), String> {
        let events = self.source.activity(self.slug).map_err(|why| format!("GitHub's push log could not be read: {why}"))?;
        make_folder(&self.run.evidence.join(self.owner))?;
        let written: Option<Vec<String>> = events.iter().map(dumps).collect();
        let written = written.ok_or("GitHub's push log could not be written as JSON")?;
        let push_log = self.relative(PUSH_LOG);
        write_bytes(&self.run.evidence.join(&push_log), format!("[\n{}\n]\n", written.join(",\n")).as_bytes())?;
        let api_source = format!("https://api.github.com/repos/{}/activity", self.slug);
        files.push(entry(self.run.evidence, &push_log, &api_source, self.run.collected_at)?);
        let mirror = self.mirror()?;
        let recovered = recover(self.copier, self.slug, &mirror, &logged_commits(&events))?;
        record.recovered = recovered.pinned;
        record.unretrievable = recovered.unretrievable;
        let runner = self.copier.runner();
        if !holds_a_ref(runner, &mirror).map_err(|error| error.to_string())? {
            record.empty_repository = true;
            return Ok(());
        }
        let bundle = self.relative(BUNDLE);
        bundle_every_ref(runner, &mirror, &self.run.evidence.join(&bundle)).map_err(|error| format!("the bundle could not be written: {error}"))?;
        files.push(entry(self.run.evidence, &bundle, &record.source, self.run.collected_at)?);
        Ok(())
    }

    /// Mirrors the repository into the run folder and checks its branches match GitHub's.
    fn mirror(&self) -> Result<std::path::PathBuf, String> {
        let folder = self.run.mirrors.join(self.owner);
        make_folder(&folder)?;
        let mirror = folder.join(format!("{}.git", self.name));
        if !self.copier.mirror(self.slug, &mirror) {
            return Err("the repository could not be cloned".into());
        }
        let on_github = self.copier.branches(self.slug).ok_or("GitHub's branches could not be listed")?;
        let held = branches_held(self.copier.runner(), &mirror).map_err(|error| error.to_string())?;
        if held != on_github {
            return Err("the copy does not match GitHub's branches: the repository changed during collection".into());
        }
        Ok(mirror)
    }

    /// Writes the repository's collect record and adds it to the manifest's entries.
    fn write_record(&self, record: &CollectRecord, files: &mut Vec<EvidenceFile>) -> Result<(), String> {
        let relative = self.relative(COLLECT_RECORD);
        write_document(&self.run.evidence.join(&relative), record)?;
        files.push(entry(self.run.evidence, &relative, WRITTEN_BY_SAW, self.run.collected_at)?);
        Ok(())
    }
}

/// Tells whether a GitHub name can be a folder name: letters, digits, `.`, `-` and `_`, never `.` or `..` alone.
pub fn safe_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
}


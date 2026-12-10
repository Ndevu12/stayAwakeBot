//! Loads the advisory index from the database folder as main does: once per call, each records
//! file trusted only when its digest matches the manifest, and every record streamed a line at a
//! time. A file's records join the index only once the bytes they were read from match its digest.

use std::path::Path;

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;
use saw_utils::read_error::ReadErrorKind;

use super::corpus::{AdvisoryCorpus, CorpusBuilder};
use super::manifest::{SCHEMA, ecosystems, is_schema_compatible, read_manifest, saved_by_this_saw};
use super::osv::OsvRecord;
use super::raised::Raised;
use super::records_file::{RecordLines, RecordsFile, digest_and_rewind};
use super::stored_record::record_from_stored;
use super::values::{shown, stripped, text_of};
use super::verification::{RecordsVerification, UnverifiedRecordsFile, WhyUnverified};

const WITHDRAWN_BUT_KEPT_BY_AN_OLDER_DATABASE: [&str; 1] = ["MAL-2026-5187"];

/// What loading the database gave: the warnings main prints, in order; the index, None when there
/// is no usable database, or the exception main raises, which stops the scan; and whether every
/// records file the index was built from was verified against its digest.
#[derive(Debug)]
pub struct CorpusReading {
    pub warnings: Vec<String>,
    pub corpus: Result<Option<AdvisoryCorpus>, Raised>,
    pub verification: RecordsVerification,
}

/// Load the advisory index from a database folder. Takes the folder and the rule that writes an
/// advisory's ecosystem as the index keys it. Returns the warnings, the index (None when the
/// manifest is missing, unreadable or of another layout, or the exception main raises) and whether
/// every records file it was built from was verified.
pub fn load_corpus(cache_dir: &Path, ecosystem_key: &dyn Fn(&SurrogateText) -> SurrogateText) -> CorpusReading {
    let mut warnings = Vec::new();
    let mut unverified = Vec::new();
    let corpus = loaded(cache_dir, ecosystem_key, &mut warnings, &mut unverified);
    let verification = match &corpus {
        Ok(Some(_)) => RecordsVerification::of_built_index(unverified),
        Ok(None) | Err(_) => RecordsVerification::NoIndexBuilt,
    };
    CorpusReading { warnings, corpus, verification }
}

fn loaded(
    cache_dir: &Path,
    ecosystem_key: &dyn Fn(&SurrogateText) -> SurrogateText,
    warnings: &mut Vec<String>,
    unverified: &mut Vec<UnverifiedRecordsFile>,
) -> Result<Option<AdvisoryCorpus>, Raised> {
    let Some(manifest) = read_manifest(&cache_dir.join("manifest.json"))? else { return Ok(None) };
    if !is_schema_compatible(&manifest) {
        let schema = shown(&text_of(&manifest.get("schema").unwrap_or(Value::Null)));
        warnings.push(format!(
            "⚠️  saw: advisory cache is an older format (schema {schema}; this saw expects {SCHEMA}) — using the inline seed. Run `saw db update` to rebuild."
        ));
        return Ok(None);
    }
    let left_out: &[&str] = if saved_by_this_saw(&manifest) { &[] } else { &WITHDRAWN_BUT_KEPT_BY_AN_OLDER_DATABASE };
    let mut builder = CorpusBuilder::new(ecosystem_key);
    for (ecosystem, entry) in ecosystems(&manifest) {
        let records_file = RecordsFile::of(cache_dir, &ecosystem);
        let expected = entry.get("sha256").filter(Value::is_truthy);
        let opened = records_file.open()?;
        let mut unverified_because = |why: WhyUnverified| unverified.push(UnverifiedRecordsFile { ecosystem: ecosystem.clone(), why });
        let file = match (opened, expected.as_ref()) {
            (Some(mut file), Some(expected)) => match digest_and_rewind(&mut file) {
                Some(digest) if expected.as_text() == Some(digest.as_str()) => Ok(file),
                Some(_) => Err(WhyUnverified::DiffersFromItsDigest),
                None => Err(WhyUnverified::CouldNotBeRead),
            },
            (Some(file), None) => {
                unverified_because(WhyUnverified::LoadedWithoutADigest);
                Ok(file)
            }
            (None, None) => {
                unverified_because(WhyUnverified::CouldNotBeRead);
                continue;
            }
            (None, Some(_)) => Err(WhyUnverified::CouldNotBeRead),
        };
        let file = match file {
            Ok(file) => file,
            Err(why) => {
                unverified_because(why);
                warnings.push(format!(
                    "⚠️  saw: advisory-cache integrity check FAILED for {} ({}) — ignoring it; run `saw db update`.",
                    shown(&ecosystem),
                    records_file.name
                ));
                continue;
            }
        };
        let mut lines = RecordLines::new(file);
        let mut from_this_file = CorpusBuilder::new(ecosystem_key);
        while let Some(line) = lines.next_line()? {
            if let Some(record) = record_of_line(&line, left_out)? {
                from_this_file.add(record)?;
            }
        }
        if expected.as_ref().is_some_and(|expected| expected.as_text() != Some(lines.digest().as_str())) {
            unverified_because(WhyUnverified::DiffersFromItsDigest);
            warnings.push(format!(
                "⚠️  saw: advisory-cache integrity check FAILED for {} ({}) — ignoring it; run `saw db update`.",
                shown(&ecosystem),
                records_file.name
            ));
            continue;
        }
        builder.absorb(from_this_file);
    }
    let corpus = builder.finish();
    if !saved_by_this_saw(&manifest) {
        warnings.push(
            "⚠️  saw: this advisory database was saved by an older saw, so it can still report an advisory its publisher withdrew. Run `saw db update`."
                .to_string(),
        );
    }
    Ok(Some(corpus))
}

/// Read one line of a records file. Takes the line and the advisories to leave out. Returns the
/// record, None for a blank line, a line that is not JSON, a record with nothing to match or one
/// left out, or the exception main raises.
fn record_of_line(line: &str, left_out: &[&str]) -> Result<Option<OsvRecord>, Raised> {
    let line = stripped(&SurrogateText::Text(line.to_string()));
    let Some(line) = line.as_str().filter(|line| !line.is_empty()) else { return Ok(None) };
    let raw = match loads(line) {
        Ok(raw) => raw,
        Err(error) if error.exception() == ReadErrorKind::JSONDecodeError => return Ok(None),
        Err(error) => return Err(Raised::from_json(&error)),
    };
    match record_from_stored(&raw)? {
        Some(record) if !is_named_in(&record, left_out)? => Ok(Some(record)),
        _ => Ok(None),
    }
}

/// Tell whether an advisory is one of the given ids, by its own id or an alias. Takes the record and
/// the ids. Returns the answer, or the TypeError of an alias that is a list or a mapping.
fn is_named_in(record: &OsvRecord, ids: &[&str]) -> Result<bool, Raised> {
    if record.id.as_str().is_some_and(|id| ids.contains(&id)) {
        return Ok(true);
    }
    for alias in &record.aliases {
        if matches!(alias, Value::List(_) | Value::Map(_)) {
            return Err(Raised::unhashable(alias));
        }
        if alias.as_text().is_some_and(|alias| ids.contains(&alias)) {
            return Ok(true);
        }
    }
    Ok(false)
}

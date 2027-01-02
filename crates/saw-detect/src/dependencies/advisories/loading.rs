//! Loads the advisory index from the database folder. Each records file is read once, and those bytes
//! are checked against the digest its manifest entry gives before they join the index.

use std::path::Path;

use saw_platform::files::turns::turn_to_read;
use saw_ui::icons::WARNING;
use saw_utils::data_value::Value;

use super::corpus::{AdvisoryCorpus, CorpusBuilder};
use super::database::turn_file;
use super::manifest::{SCHEMA, ecosystems, is_schema_compatible, read_manifest, saved_by_this_saw};
use super::raised::Raised;
use super::records_file::{RecordsFile, decoded, digest_of, whole_content};
use super::values::{shown, text_of};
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

/// Load the advisory index from a database folder, each advisory's ecosystem keyed as its package
/// type. Takes the folder. Returns the warnings, the index (None when the manifest is missing,
/// unreadable or of another layout, or the exception main raises) and whether every records file it
/// was built from was verified.
pub fn load_corpus(cache_dir: &Path) -> CorpusReading {
    let mut warnings = Vec::new();
    let mut unverified = Vec::new();
    let corpus = loaded(cache_dir, &mut warnings, &mut unverified);
    let verification = match &corpus {
        Ok(Some(_)) => RecordsVerification::of_built_index(unverified),
        Ok(None) | Err(_) => RecordsVerification::NoIndexBuilt,
    };
    CorpusReading { warnings, corpus, verification }
}

fn loaded(
    cache_dir: &Path,
    warnings: &mut Vec<String>,
    unverified: &mut Vec<UnverifiedRecordsFile>,
) -> Result<Option<AdvisoryCorpus>, Raised> {
    let _turn = turn_to_read(&turn_file(cache_dir));
    let Some(manifest) = read_manifest(&cache_dir.join("manifest.json"))? else { return Ok(None) };
    if !is_schema_compatible(&manifest) {
        let schema = shown(&text_of(&manifest.get("schema").unwrap_or(Value::Null)));
        warnings.push(format!(
            "{WARNING}  saw: advisory cache is an older format (schema {schema}; this saw expects {SCHEMA}) — using the inline seed. Run `saw db update` to rebuild."
        ));
        return Ok(None);
    }
    let left_out: &[&str] = if saved_by_this_saw(&manifest) { &[] } else { &WITHDRAWN_BUT_KEPT_BY_AN_OLDER_DATABASE };
    let mut builder = CorpusBuilder::default();
    for (ecosystem, entry) in ecosystems(&manifest) {
        let records_file = RecordsFile::of(cache_dir, &ecosystem);
        let expected = entry.get("sha256").filter(Value::is_truthy);
        let read = records_file.open()?.map(|file| whole_content(&file));
        let mut unverified_because = |why: WhyUnverified| unverified.push(UnverifiedRecordsFile { ecosystem: ecosystem.clone(), why });
        let content = match (read, expected.as_ref()) {
            (Some(Ok(content)), Some(expected)) if expected.as_text() == Some(digest_of(&content).as_str()) => Ok(content),
            (Some(Ok(_)), Some(_)) => Err(WhyUnverified::DiffersFromItsDigest),
            (Some(read), None) => {
                unverified_because(WhyUnverified::LoadedWithoutADigest);
                Ok(read.map_err(|error| Raised::from_io(&error))?)
            }
            (None, None) => {
                unverified_because(WhyUnverified::CouldNotBeRead);
                continue;
            }
            (Some(Err(_)) | None, Some(_)) => Err(WhyUnverified::CouldNotBeRead),
        };
        match content {
            Ok(content) => builder.add_file(decoded(content)?, left_out)?,
            Err(why) => {
                unverified_because(why);
                warnings.push(format!(
                    "{WARNING}  saw: advisory-cache integrity check FAILED for {} ({}) — ignoring it; run `saw db update`.",
                    shown(&ecosystem),
                    records_file.name
                ));
            }
        }
    }
    let corpus = builder.finish();
    if !saved_by_this_saw(&manifest) {
        warnings.push(format!(
            "{WARNING}  saw: this advisory database was saved by an older saw, so it can still report an advisory its publisher withdrew. Run `saw db update`."
        ));
    }
    Ok(Some(corpus))
}

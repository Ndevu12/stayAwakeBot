//! Reads the artifacts a Java or Kotlin project's Gradle lockfiles and `pom.xml` pin.

use std::sync::LazyLock;

use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::{Pattern, PatternError};

use crate::dependencies::purl::ResolvedDependency;
use crate::lines::split_lines;
use crate::matchers::Target;

use super::reading::{LockfileError, LockfileReader, Pinned, read_each};
use super::{ResolveError, Resolver};

const GRADLE_LOCK_NAMES: [&str; 2] = ["gradle.lockfile", "buildscript-gradle.lockfile"];
const RANGE_CHARACTERS: [char; 5] = ['[', ']', '(', ')', ','];

static DEPENDENCY_BLOCK: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::ignoring_case(r"<dependency\b[^>]*>((?:(?!</dependency>)(?!<dependency\b)[\s\S])*)</dependency>"));
static GRADLE_LINE: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::new(r"^(?P<group>[^:\s#]+):(?P<artifact>[^:\s]+):(?P<version>[^=\s]+)(?:=|$)"));
static GROUP_TAG: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::ignoring_case(r"<groupId\b[^>]*>([^<]*)</groupId>"));
static ARTIFACT_TAG: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::ignoring_case(r"<artifactId\b[^>]*>([^<]*)</artifactId>"));
static VERSION_TAG: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::ignoring_case(r"<version\b[^>]*>([^<]*)</version>"));

/// The Java and Kotlin reader: Gradle lockfiles and `pom.xml`.
pub struct MavenResolver;

impl Resolver for MavenResolver {
    fn ecosystem(&self) -> &'static str {
        "maven"
    }

    fn label(&self) -> &'static str {
        "Java/Kotlin"
    }

    fn manifests(&self) -> &'static [&'static str] {
        &["pom.xml", "build.gradle", "build.gradle.kts"]
    }

    fn resolve(&self, target: &dyn Target) -> Result<Vec<ResolvedDependency>, ResolveError> {
        read_each(target, self.ecosystem(), &|path, base| {
            if is_gradle_lock(path, base) {
                Some(gradle_lock_artifacts as LockfileReader)
            } else {
                (base == "pom.xml").then_some(pom_artifacts as LockfileReader)
            }
        })
    }
}

/// Tell whether a file is a Gradle lockfile. Takes its path and name. Returns the answer.
fn is_gradle_lock(path: &str, base: &str) -> bool {
    GRADLE_LOCK_NAMES.contains(&base) || (base.ends_with(".lockfile") && path.contains("gradle/dependency-locks/"))
}

/// Read each `group:artifact:version` line of a Gradle lockfile. Takes its text. Returns the
/// artifacts, or why a search stopped.
fn gradle_lock_artifacts(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    let pattern = GRADLE_LINE.as_ref().map_err(Clone::clone)?;
    let mut pinned = Vec::new();
    for line in split_lines(text) {
        if let Some(found) = pattern.match_at(line.trim_matches(is_space), 0)? {
            let name = format!("{}:{}", found.group(1).unwrap_or_default(), found.group(2).unwrap_or_default());
            pinned.push((SurrogateText::Text(name), SurrogateText::Text(found.group(3).unwrap_or_default().to_string())));
        }
    }
    Ok(pinned)
}

/// Read the text of a `pom.xml` tag in a dependency block. Takes the tag's pattern and the block.
/// Returns the text stripped, None when the tag is absent or empty, or why a search stopped.
fn tag_text<'b>(tag: &LazyLock<Result<Pattern, PatternError>>, block: &'b str) -> Result<Option<&'b str>, PatternError> {
    let pattern = tag.as_ref().map_err(Clone::clone)?;
    let span = pattern.search(block)?.and_then(|found| found.group_span(1));
    Ok(span.map(|(start, end)| block[start..end].trim_matches(is_space)).filter(|text| !text.is_empty()))
}

/// Read each dependency of a `pom.xml` that names a literal version, not a property or a range.
/// Takes its text. Returns the artifacts, or why a search stopped.
fn pom_artifacts(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    let pattern = DEPENDENCY_BLOCK.as_ref().map_err(Clone::clone)?;
    let mut pinned = Vec::new();
    for found in pattern.find_all(text)? {
        let block = found.group(1).unwrap_or_default();
        let (group, artifact, version) = (tag_text(&GROUP_TAG, block)?, tag_text(&ARTIFACT_TAG, block)?, tag_text(&VERSION_TAG, block)?);
        if let (Some(group), Some(artifact), Some(version)) = (group, artifact, version)
            && !version.contains("${")
            && !version.contains(RANGE_CHARACTERS)
        {
            pinned.push((SurrogateText::Text(format!("{group}:{artifact}")), SurrogateText::Text(version.to_string())));
        }
    }
    Ok(pinned)
}

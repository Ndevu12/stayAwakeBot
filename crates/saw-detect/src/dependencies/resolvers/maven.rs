//! Reads the artifacts a Java or Kotlin project's Gradle lockfiles and `pom.xml` pin.

use std::sync::LazyLock;

use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::{Pattern, PatternError};

use crate::lines::split_lines;
use crate::tool_names::{file_name_ends_with, is_named, matches_in_any_case};
use crate::matchers::Target;

use super::reading::{LockfileError, LockfileReader, Pinned, read_each};
use super::{Declared, ResolveError, Resolved, Resolver};

const GRADLE_LOCK_NAMES: [&str; 2] = ["gradle.lockfile", "buildscript-gradle.lockfile"];
/// How a `pom.xml` writes the group and the version of its own modules.
const OWN_PROJECT: &str = "${project.";
const OWN_REVISION: &str = "${revision}";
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

    fn is_lockfile(&self, folder: &str, base: &str) -> bool {
        is_gradle_lock(&format!("{folder}/{base}"), base)
    }

    fn gives_versions_below(&self, folder: &str, base: &str) -> bool {
        is_named(base, "pom.xml") || self.is_lockfile(folder, base)
    }

    fn declared(&self, base: &str, text: &str) -> Result<Declared, LockfileError> {
        if is_named(base, "pom.xml") { Ok(Declared::packages(pom_dependencies(text)?.without_version)) } else { Ok(Declared::default()) }
    }

    fn how_to_give_versions(&self, base: &str) -> &'static str {
        if is_named(base, "pom.xml") { "Give each one its version there" } else { "Commit a lockfile" }
    }

    fn resolve(&self, target: &dyn Target) -> Result<Resolved, ResolveError> {
        read_each(target, self.ecosystem(), &|path, base| {
            if is_gradle_lock(path, base) {
                Some(gradle_lock_artifacts as LockfileReader)
            } else {
                is_named(base, "pom.xml").then_some(pom_artifacts as LockfileReader)
            }
        })
    }
}

/// Tell whether a file is a Gradle lockfile. Takes its path and name. Returns the answer.
fn is_gradle_lock(path: &str, base: &str) -> bool {
    GRADLE_LOCK_NAMES.iter().any(|name| is_named(base, name)) || (file_name_ends_with(base, ".lockfile") && matches_in_any_case(path, "*gradle/dependency-locks/*"))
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

/// The dependencies a `pom.xml` names.
#[derive(Default)]
struct PomDependencies {
    pinned: Vec<Pinned>,
    without_version: Vec<SurrogateText>,
}

/// Read each dependency of a `pom.xml` that names a literal version, not a property or a range.
fn pom_artifacts(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    Ok(pom_dependencies(text)?.pinned)
}

/// Read a `pom.xml`'s dependencies, those with a literal version and those without, its own modules left out.
fn pom_dependencies(text: &str) -> Result<PomDependencies, LockfileError> {
    let pattern = DEPENDENCY_BLOCK.as_ref().map_err(Clone::clone)?;
    let mut found = PomDependencies::default();
    for block in pattern.find_all(text)? {
        let block = block.group(1).unwrap_or_default();
        let (group, artifact, version) = (tag_text(&GROUP_TAG, block)?, tag_text(&ARTIFACT_TAG, block)?, tag_text(&VERSION_TAG, block)?);
        let (Some(group), Some(artifact)) = (group, artifact) else { continue };
        let name = SurrogateText::Text(format!("{group}:{artifact}"));
        match version {
            Some(version) if !version.contains("${") && !version.contains(RANGE_CHARACTERS) => found.pinned.push((name, SurrogateText::Text(version.to_string()))),
            version if group.starts_with(OWN_PROJECT) || version.is_some_and(|version| version.starts_with(OWN_PROJECT) || version == OWN_REVISION) => {}
            _ => found.without_version.push(name),
        }
    }
    Ok(found)
}

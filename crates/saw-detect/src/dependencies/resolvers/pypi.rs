//! Reads the Python packages a project's requirements files and lockfiles pin.

mod pyproject;

use std::sync::LazyLock;

use saw_utils::characters::is_space;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::jsonc::load_jsonc;
use saw_utils::patterns::{Pattern, PatternError};

use crate::lines::split_lines;
use crate::tool_names::{is_named, matches_in_any_case};
use crate::matchers::Target;

use super::lockfiles::toml_packages;
use super::reading::{LockfileError, LockfileReader, Pinned, read_each, text_of};
use crate::dependencies::text::{from_points, is_filled, lowered, stripped, trimmed};
use super::{Declared, ResolveError, Resolved, Resolver};

const TOML_LOCKS: [&str; 2] = ["poetry.lock", "uv.lock"];
const CONTINUED_ON_THE_NEXT_LINE: char = '\\';
const NAME_SEPARATORS: [char; 3] = ['-', '_', '.'];

static OPTION_AFTER_SPACE: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"\s+--"));
static SPACED_EQUALS: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"\s*==\s*"));
static EXACT_PIN: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::new(r"^(?P<name>[A-Za-z0-9._-]+)(?:\[[^\]]*\])?==(?P<version>[A-Za-z0-9._!+-]+)$"));

/// The Python reader: requirements files, `poetry.lock`, `uv.lock` and `Pipfile.lock`.
pub struct PyPiResolver;

impl Resolver for PyPiResolver {
    fn ecosystem(&self) -> &'static str {
        "pypi"
    }

    fn label(&self) -> &'static str {
        "Python"
    }

    fn manifests(&self) -> &'static [&'static str] {
        &["pyproject.toml", "setup.py", "setup.cfg", "requirements*.txt"]
    }

    fn is_lockfile(&self, _folder: &str, base: &str) -> bool {
        is_toml_lock(base) || is_named(base, "Pipfile.lock")
    }

    fn gives_versions_below(&self, folder: &str, base: &str) -> bool {
        is_requirements_file(base) || self.is_lockfile(folder, base)
    }

    fn declared(&self, base: &str, text: &str) -> Result<Declared, LockfileError> {
        let without_version = match base {
            _ if is_named(base, "pyproject.toml") => pyproject::declared_packages(text),
            _ if is_requirements_file(base) => Some(requirements(text)?.without_version),
            _ => None,
        };
        Ok(Declared { own_name: None, without_version: without_version.map(|names| names.iter().map(normalized_pypi_name).collect()) })
    }

    fn how_to_give_versions(&self, base: &str) -> &'static str {
        if is_requirements_file(base) { "Pin each one with ==" } else { "Commit a lockfile" }
    }

    fn resolve(&self, target: &dyn Target) -> Result<Resolved, ResolveError> {
        let mut found = read_each(target, self.ecosystem(), &|_, base| {
            if is_requirements_file(base) {
                Some(requirements_pins as LockfileReader)
            } else if is_toml_lock(base) {
                Some(toml_packages as LockfileReader)
            } else {
                is_named(base, "Pipfile.lock").then_some(pipfile_lock_packages as LockfileReader)
            }
        })?;
        for dependency in &mut found.dependencies {
            dependency.purl.name = normalized_pypi_name(&dependency.purl.name);
        }
        Ok(found)
    }
}

/// Normalize a Python package's name as PEP 503 does: stripped, each run of `-`, `_` and `.`
/// written as one `-`, and lowered. Takes the name. Returns it normalized.
pub fn normalized_pypi_name(name: &SurrogateText) -> SurrogateText {
    let mut joined: Vec<u32> = Vec::new();
    for point in stripped(name).code_points() {
        let separator = char::from_u32(point).is_some_and(|ch| NAME_SEPARATORS.contains(&ch));
        if !separator {
            joined.push(point);
        } else if joined.last() != Some(&u32::from('-')) {
            joined.push(u32::from('-'));
        }
    }
    lowered(&from_points(&joined))
}

fn is_requirements_file(base: &str) -> bool {
    matches_in_any_case(base, "requirements*.txt")
}

/// Tell whether a file name is a TOML lockfile of a Python project.
fn is_toml_lock(base: &str) -> bool {
    TOML_LOCKS.iter().any(|lock| is_named(base, lock))
}

/// The packages a requirements file names.
#[derive(Default)]
struct Requirements {
    pinned: Vec<Pinned>,
    without_version: Vec<SurrogateText>,
}

/// Read each exact `name==version` pin of a requirements file, markers, comments and options cut.
fn requirements_pins(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    Ok(requirements(text)?.pinned)
}

/// Read the packages of a requirements file, those pinned with `==` and those not.
fn requirements(text: &str) -> Result<Requirements, LockfileError> {
    let option = OPTION_AFTER_SPACE.as_ref().map_err(Clone::clone)?;
    let equals = SPACED_EQUALS.as_ref().map_err(Clone::clone)?;
    let exact = EXACT_PIN.as_ref().map_err(Clone::clone)?;
    let mut found = Requirements::default();
    for raw in split_lines(text) {
        let line = raw.trim_matches(is_space);
        if line.is_empty() || line.starts_with(['#', '-']) {
            continue;
        }
        let line = line.split(';').next().unwrap_or_default().split('#').next().unwrap_or_default();
        let line = option.search(line)?.map_or(line, |found| &line[..found.start()]);
        let line = line.trim_end_matches(is_space).trim_end_matches(CONTINUED_ON_THE_NEXT_LINE);
        let line = equals.replace_all(line, &mut |_| "==".to_string())?;
        let line = line.trim_matches(is_space);
        if let Some(pin) = exact.match_at(line, 0)? {
            found.pinned.push((SurrogateText::Text(pin.group(1).unwrap_or_default().to_string()), SurrogateText::Text(pin.group(2).unwrap_or_default().to_string())));
        } else {
            found.without_version.extend(required_name(line).map(SurrogateText::from));
        }
    }
    Ok(found)
}

/// Name the package a requirement such as `django[bcrypt] >= 2.0` asks for, None for a path or an address.
fn required_name(requirement: &str) -> Option<&str> {
    let requirement = requirement.trim_matches(is_space);
    let end = requirement.find(|ch: char| !ch.is_ascii_alphanumeric() && !NAME_SEPARATORS.contains(&ch)).unwrap_or(requirement.len());
    let (name, rest) = requirement.split_at(end);
    let ends_there = rest.is_empty() || rest.starts_with(['[', '<', '>', '=', '!', '~', ';', ',', '(', '@']) || rest.starts_with(is_space);
    (name.starts_with(|ch: char| ch.is_ascii_alphanumeric()) && ends_there).then_some(name)
}

/// Read the version each default and development package of a `Pipfile.lock` pins, its leading
/// `=` signs cut. Takes the lockfile's text. Returns the packages, or the error main raises.
fn pipfile_lock_packages(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    let mut pinned = Vec::new();
    let Some(data @ Value::Map(_)) = load_jsonc(text)? else { return Err(LockfileError::NotParsed) };
    for section in ["default", "develop"] {
        let Some(Value::Map(packages)) = data.get(section) else { continue };
        for (name, meta) in packages.iter() {
            let (Some(name), Value::Map(_)) = (name.to_surrogate_text(), &meta) else { continue };
            let Some(spec) = text_of(meta.get("version").as_ref()) else { continue };
            let version = stripped(&trimmed(&spec, true, false, &|point| *point == u32::from('=')));
            if is_filled(&version) {
                pinned.push((name, version));
            }
        }
    }
    Ok(pinned)
}

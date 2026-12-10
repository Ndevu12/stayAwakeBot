//! Reads the Python packages a project's requirements files and lockfiles pin.

use std::sync::LazyLock;

use saw_utils::characters::is_space;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::jsonc::load_jsonc;
use saw_utils::patterns::{Pattern, PatternError};

use crate::dependencies::purl::{Purl, ResolvedDependency};
use crate::lines::split_lines;
use crate::matchers::Target;

use super::lockfiles::toml_packages;
use super::reading::{LockfileError, LockfileReader, Pinned, read_each, text_of};
use crate::dependencies::text::{from_points, is_filled, lowered, stripped, trimmed};
use super::{ResolveError, Resolver};

const TOML_LOCKS: [&str; 2] = ["poetry.lock", "uv.lock"];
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
        &["pyproject.toml", "setup.py", "setup.cfg"]
    }

    fn resolve(&self, target: &dyn Target) -> Result<Vec<ResolvedDependency>, ResolveError> {
        let found = read_each(target, self.ecosystem(), &|_, base| {
            if base.starts_with("requirements") && base.ends_with(".txt") {
                Some(requirements_pins as LockfileReader)
            } else if TOML_LOCKS.contains(&base) {
                Some(toml_packages as LockfileReader)
            } else {
                (base == "Pipfile.lock").then_some(pipfile_lock_packages as LockfileReader)
            }
        })?;
        Ok(found
            .into_iter()
            .map(|dependency| ResolvedDependency {
                purl: Purl { name: normalized_pypi_name(&dependency.purl.name), ..dependency.purl },
                source_path: dependency.source_path,
            })
            .collect())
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

/// Read each exact `name==version` pin of a requirements file, markers, comments and options cut.
/// Takes its text. Returns the pins, or why a search stopped.
fn requirements_pins(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    let option = OPTION_AFTER_SPACE.as_ref().map_err(Clone::clone)?;
    let equals = SPACED_EQUALS.as_ref().map_err(Clone::clone)?;
    let exact = EXACT_PIN.as_ref().map_err(Clone::clone)?;
    let mut pinned = Vec::new();
    for raw in split_lines(text) {
        let line = raw.trim_matches(is_space);
        if line.is_empty() || line.starts_with(['#', '-']) {
            continue;
        }
        let line = line.split(';').next().unwrap_or_default().split('#').next().unwrap_or_default();
        let line = option.search(line)?.map_or(line, |found| &line[..found.start()]);
        let line = equals.replace_all(line, &mut |_| "==".to_string())?;
        if let Some(found) = exact.match_at(line.trim_matches(is_space), 0)? {
            pinned.push((SurrogateText::Text(found.group(1).unwrap_or_default().to_string()), SurrogateText::Text(found.group(2).unwrap_or_default().to_string())));
        }
    }
    Ok(pinned)
}

/// Read the version each default and development package of a `Pipfile.lock` pins, its leading
/// `=` signs cut. Takes the lockfile's text. Returns the packages, or the error main raises.
fn pipfile_lock_packages(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    let mut pinned = Vec::new();
    let Some(data @ Value::Map(_)) = load_jsonc(text)? else { return Ok(pinned) };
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

//! Answers requests about lockfiles: runs one lockfile reader, or every one, over the folder a
//! request describes, and names the ecosystems it declares without a lockfile.

use serde_json::{Value as Json, json};

use saw_detect::dependencies::purl::ResolvedDependency;
use saw_detect::dependencies::resolvers::{LockfileError, NpmResolver, RESOLVERS, ResolveError, Resolver, unaudited_manifests};
use saw_detect::matchers::Target;

use crate::snapshot::snapshot;
use crate::versions::text_json;

/// Write a lockfile error as main names its exception. Takes the error. Returns the JSON value.
fn error_json(error: &ResolveError) -> Json {
    let exception = match &error.error {
        LockfileError::Json(inner) => format!("{:?}", inner.exception()),
        LockfileError::Yaml(inner) => format!("{:?}", inner.exception()),
        LockfileError::Toml(saw_utils::toml::TomlError::Raised { exception, .. }) => format!("{exception:?}"),
        LockfileError::Toml(_) => "TOMLDecodeError".to_string(),
        LockfileError::NotIterable(_) => "TypeError".to_string(),
        LockfileError::NotParsed => "ValueError".to_string(),
        LockfileError::Pattern(_) => "PatternError".to_string(),
    };
    json!([exception, error.error.to_string(), error.path.shown()])
}

fn dependency_json(dependency: &ResolvedDependency) -> Json {
    let purl = &dependency.purl;
    json!([purl.ecosystem, text_json(&purl.name), text_json(&purl.version), dependency.source_path.shown()])
}

/// Answer a request about lockfiles. Takes it. Returns, for each reader in main's order, the
/// packages it reads or its error, and the packages pnpm lockfiles bundle.
pub fn resolvers_answer(request: &Json) -> Json {
    let folder = snapshot(request);
    let read: Vec<Json> = RESOLVERS
        .iter()
        .map(|resolver| match resolver.resolve(&folder) {
            Ok(found) => json!({"ecosystem": resolver.ecosystem(), "found": found.dependencies.iter().map(dependency_json).collect::<Vec<_>>()}),
            Err(error) => json!({"ecosystem": resolver.ecosystem(), "error": error_json(&error)}),
        })
        .collect();
    let bundled = match NpmResolver.bundled(&folder) {
        Ok(lockfiles) => Json::Array(
            lockfiles
                .iter()
                .flat_map(|(path, packages)| {
                    packages.iter().map(move |((name, version), names)| {
                        let mut names: Vec<Json> = names.iter().map(text_json).collect();
                        names.sort_by_key(Json::to_string);
                        json!([path.shown(), text_json(name), text_json(version), names])
                    })
                })
                .collect(),
        ),
        Err(error) => json!({"error": error_json(&error)}),
    };
    let files = folder.files();
    let unaudited: Vec<Json> = RESOLVERS
        .iter()
        .filter_map(|resolver| Some((resolver, resolver.resolve(&folder).ok()?)))
        .flat_map(|(resolver, resolved)| unaudited_manifests(&folder, &files, *resolver, &resolved).unwrap_or_default())
        .map(|manifest| json!([manifest.path, manifest.was_read]))
        .collect();
    json!({"resolvers": read, "bundled": bundled, "unaudited": unaudited})
}

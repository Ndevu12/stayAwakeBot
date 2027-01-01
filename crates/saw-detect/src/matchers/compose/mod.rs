//! Matches Compose files for the credentials their services keep: a build argument that passes one
//! to the image build, and an environment value written out in the file.

mod variables;

use saw_utils::data_value::Value;
use saw_utils::yaml;

use crate::matchers::credential_names::{CredentialNames, is_written_out};
use crate::matchers::weakness::{clipped, weakness_finding};
use crate::matchers::{FilePath, MatchedFinding, Matcher, MatcherError, Target};
use crate::signatures::Signature;

use variables::{NameLines, variables_of};

/// Tells whether a path names a Compose file: `compose.yaml`, `docker-compose.yml`, or one of those
/// names with a part such as `.override` or `.prod` before the extension.
fn is_compose_file(path: &FilePath) -> bool {
    let name = path.shown().rsplit('/').next().unwrap_or_default().to_lowercase();
    let Some(stem) = name.strip_suffix(".yml").or_else(|| name.strip_suffix(".yaml")) else { return false };
    ["compose", "docker-compose"].iter().any(|base| stem == *base || stem.strip_prefix(base).is_some_and(|rest| rest.starts_with(['.', '-'])))
}

/// The matcher of Compose files.
pub struct ComposeMatcher;

impl Matcher for ComposeMatcher {
    fn handles(&self) -> &'static str {
        "compose-yaml"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let by_kind = |kind: &str| signatures.iter().rev().find(|signature| signature.text("kind") == Some(kind));
        let (build_argument, environment) = (by_kind("credential-build-argument"), by_kind("credential-in-environment"));
        let mut findings = Vec::new();
        for path in target.files().into_iter().filter(is_compose_file) {
            let Some(text) = target.read_text(&path) else { continue };
            let document = match yaml::load(&text) {
                Ok(document) => document,
                Err(error) if error.is_yaml_error() => {
                    target.record_unread(format!("{}: {}: {error}", self.handles(), path.shown()));
                    continue;
                }
                Err(error) => return Err(MatcherError::Unreadable { path, error: error.into() }),
            };
            let services: Vec<(Value, Value)> = document.get("services").and_then(|services| services.as_map().map(|entries| entries.iter().collect())).unwrap_or_default();
            let mut lines = NameLines::of(&text);
            for (name, service) in &services {
                let service_shown = clipped(&name.as_text_replacing_surrogates().unwrap_or_default());
                let place = Place { path: &path, service: &service_shown };
                if let Some(signature) = build_argument {
                    findings.extend(build_argument_findings(signature, &place, service, &mut lines)?);
                }
                if let Some(signature) = environment {
                    findings.extend(environment_findings(signature, &place, service, &mut lines)?);
                }
            }
        }
        Ok(findings)
    }
}

/// Where a finding is: the file and the service, as shown.
struct Place<'p> {
    path: &'p FilePath,
    service: &'p str,
}

/// Finds each credential-named build argument a service passes to its image build, written out or not.
fn build_argument_findings(signature: &Signature, place: &Place<'_>, service: &Value, lines: &mut NameLines<'_>) -> Result<Vec<MatchedFinding>, MatcherError> {
    let names = CredentialNames::listed_by(signature);
    let arguments = service.get("build").and_then(|build| build.get("args")).map(|arguments| variables_of(&arguments)).unwrap_or_default();
    let mut found = Vec::new();
    for argument in arguments.iter().filter(|argument| names.names_a_credential(&argument.name)) {
        let written_out = argument.value.as_deref().map(is_written_out).transpose()?.unwrap_or(false);
        let how = match written_out {
            true => "is written in the Compose file and passed to the image build",
            false => "passes a credential to the image build",
        };
        let evidence = format!("service {}: build argument {} {how}, which the image's history keeps", place.service, clipped(&argument.name));
        found.push(weakness_finding(signature, place.path, evidence, lines.claim(&argument.name)));
    }
    Ok(found)
}

/// Finds each credential-named environment variable a service writes out in the file.
fn environment_findings(signature: &Signature, place: &Place<'_>, service: &Value, lines: &mut NameLines<'_>) -> Result<Vec<MatchedFinding>, MatcherError> {
    let names = CredentialNames::listed_by(signature);
    let variables = service.get("environment").map(|environment| variables_of(&environment)).unwrap_or_default();
    let mut found = Vec::new();
    for variable in variables.iter().filter(|variable| names.names_a_credential(&variable.name)) {
        if !variable.value.as_deref().map(is_written_out).transpose()?.unwrap_or(false) {
            continue;
        }
        let evidence = format!("service {}: environment variable {} is written out in the Compose file", place.service, clipped(&variable.name));
        found.push(weakness_finding(signature, place.path, evidence, lines.claim(&variable.name)));
    }
    Ok(found)
}

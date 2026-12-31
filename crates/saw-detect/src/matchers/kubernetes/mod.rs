//! Matches Kubernetes workload manifests for the weak settings their containers run with: root,
//! privilege, missing confinement, a tag that can change, and a credential written out in `env`.

mod confinement;
mod environment;
mod images;
mod privileges;
mod workloads;

use saw_utils::yaml;

use crate::matchers::{FilePath, MatchedFinding, Matcher, MatcherError, Target};
use crate::signatures::Signature;

use workloads::{ImageLines, containers, may_hold_a_workload};

/// Tells whether a path names a YAML file.
fn is_yaml_file(path: &FilePath) -> bool {
    let lowered = path.shown().to_lowercase();
    lowered.ends_with(".yml") || lowered.ends_with(".yaml")
}

/// The matcher of Kubernetes workload manifests.
pub struct KubernetesMatcher;

impl Matcher for KubernetesMatcher {
    fn handles(&self) -> &'static str {
        "kubernetes-yaml"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let by_kind = |kind: &str| signatures.iter().rev().find(|signature| signature.text("kind") == Some(kind));
        let root = by_kind("container-may-run-as-root");
        let privileged = by_kind("privileged-container");
        let escalation = by_kind("container-can-gain-privileges");
        let mutable_image = by_kind("image-pulled-by-a-tag-that-can-change");
        let capabilities_kept = by_kind("capabilities-not-dropped");
        let no_seccomp = by_kind("no-seccomp-profile");
        let credential_in_env = by_kind("credential-in-env");
        let mut findings = Vec::new();
        for path in target.files().into_iter().filter(is_yaml_file) {
            let Some(text) = target.read_text(&path).filter(|text| may_hold_a_workload(text)) else { continue };
            let documents = match yaml::load_all(&text) {
                Ok(documents) => documents,
                Err(error) if error.is_yaml_error() && text.contains("{{") => continue,
                Err(error) if error.is_yaml_error() => {
                    target.record_unread(format!("{}: {}: {error}", self.handles(), path.shown()));
                    continue;
                }
                Err(error) => return Err(MatcherError::Unreadable { path, error: error.into() }),
            };
            let mut image_lines = ImageLines::of(&text);
            for container in documents.iter().flat_map(containers) {
                let line = image_lines.claim(&container.image);
                findings.extend(root.and_then(|signature| privileges::root_finding(signature, &path, &container, line)));
                findings.extend(privileged.and_then(|signature| privileges::privileged_finding(signature, &path, &container, line)));
                findings.extend(mutable_image.and_then(|signature| images::mutable_image_finding(signature, &path, &container, line)));
                if let Some(signature) = credential_in_env {
                    findings.extend(environment::credential_findings(signature, &path, &container, line)?);
                }
                if container.runs_on_windows {
                    continue;
                }
                findings.extend(escalation.and_then(|signature| privileges::escalation_finding(signature, &path, &container, line)));
                findings.extend(capabilities_kept.and_then(|signature| confinement::capabilities_finding(signature, &path, &container, line)));
                findings.extend(no_seccomp.and_then(|signature| confinement::seccomp_finding(signature, &path, &container, line)));
            }
        }
        Ok(findings)
    }
}

//! Finds the containers left without the kernel's confinement: capabilities kept that dropping
//! `ALL` would remove, and no seccomp profile that limits the system calls they make.

use saw_utils::data_value::Value;

use crate::matchers::kubernetes::workloads::{Container, is_set};
use crate::matchers::weakness::{clipped, weakness_finding};
use crate::matchers::{FilePath, MatchedFinding};
use crate::signatures::Signature;

/// Gives the texts a list setting holds, trimmed.
fn listed_texts(setting: Option<Value>) -> Vec<String> {
    let items: Vec<Value> = setting.as_ref().and_then(Value::as_list).map(|items| items.iter().collect()).unwrap_or_default();
    items.iter().filter_map(Value::as_text_replacing_surrogates).map(|text| text.trim().to_string()).collect()
}

/// Gives the words of a signature's list field, as written.
fn listed_by(signature: &Signature, field: &str) -> Vec<String> {
    signature.fields().listed_names(field).unwrap_or_default().into_iter().collect()
}

/// Finds a container whose `capabilities.drop` does not hold what the signature lists, or is absent.
pub fn capabilities_finding(signature: &Signature, path: &FilePath, container: &Container, line: Option<u64>) -> Option<MatchedFinding> {
    let required = listed_by(signature, "capabilities_to_drop");
    let drop = container.own_setting("capabilities").and_then(|capabilities| capabilities.get("drop")).filter(is_set);
    let gap = match drop {
        None => "capabilities.drop is absent".to_string(),
        Some(listed) => {
            let dropped = listed_texts(Some(listed));
            let missing: Vec<&String> = required.iter().filter(|wanted| !dropped.iter().any(|name| name.eq_ignore_ascii_case(wanted))).collect();
            if missing.is_empty() {
                return None;
            }
            let shown: Vec<String> = missing.iter().map(|name| clipped(name)).collect();
            format!("capabilities.drop does not hold {}", shown.join(", "))
        }
    };
    let evidence = format!("{}: {gap}, so it keeps the capabilities its runtime grants by default", container.shown);
    Some(weakness_finding(signature, path, evidence, line))
}

/// Finds a privileged container, which Kubernetes runs unconfined, or one whose own seccomp profile,
/// or else its pod's, is missing or of a type the signature does not list.
pub fn seccomp_finding(signature: &Signature, path: &FilePath, container: &Container, line: Option<u64>) -> Option<MatchedFinding> {
    const NOT_LIMITED: &str = "so its system calls are not limited";
    let confining = listed_by(signature, "confining_seccomp_types");
    let (profile, set_in) = match container.own_setting("seccompProfile") {
        Some(own) => (Some(own), "the container"),
        None => (container.pod_setting("seccompProfile"), "its pod"),
    };
    let kind = profile.as_ref().and_then(|profile| profile.get("type")).and_then(|kind| kind.as_text_replacing_surrogates());
    let (gap, result) = match kind {
        _ if container.is_privileged() => ("privileged is true, which runs it with no seccomp profile whatever it names".to_string(), NOT_LIMITED),
        Some(kind) if confining.iter().any(|allowed| allowed == kind.trim()) => return None,
        Some(kind) => (format!("seccompProfile type is {} in {set_in}", clipped(kind.trim())), NOT_LIMITED),
        None if profile.is_some() => (format!("seccompProfile in {set_in} names no type"), NOT_LIMITED),
        None => ("neither the container nor its pod sets a seccompProfile".to_string(), "so nothing in the spec limits its system calls"),
    };
    let evidence = format!("{}: {gap}, {result}", container.shown);
    Some(weakness_finding(signature, path, evidence, line))
}

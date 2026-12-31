//! Finds the containers whose security settings permit root or more privilege: no non-root user,
//! a privileged container, privilege escalation left on, and capabilities past the baseline.

use saw_utils::data_value::Value;

use crate::matchers::kubernetes::workloads::Container;
use crate::matchers::weakness::{clipped, weakness_finding};
use crate::matchers::{FilePath, MatchedFinding};
use crate::signatures::Signature;

/// Tells whether a setting is written as true.
fn is_true(setting: Option<&Value>) -> bool {
    matches!(setting, Some(Value::Bool(true)))
}

/// Gives how a true-or-false setting reads for a person: true, false or unset.
fn setting_shown(setting: Option<&Value>) -> &'static str {
    match setting {
        Some(Value::Bool(true)) => "true",
        Some(Value::Bool(false)) => "false",
        _ => "unset",
    }
}

/// Gives the user a container runs as, when its settings or its pod's name a number.
fn run_as_user(container: &Container) -> Option<i64> {
    container.effective_setting("runAsUser").filter(|user| matches!(user, Value::Integer(_) | Value::UnboundedInteger(_))).and_then(|user| user.whole_number())
}

/// Finds a container whose settings let it run as root.
pub fn root_finding(signature: &Signature, path: &FilePath, container: &Container, line: Option<u64>) -> Option<MatchedFinding> {
    let gap = match run_as_user(container) {
        Some(0) if is_true(container.effective_setting("runAsNonRoot").as_ref()) => {
            "runAsUser is 0 with runAsNonRoot true: the kubelet refuses to start the container".to_string()
        }
        Some(0) => "runAsUser is 0: the container runs as root".to_string(),
        Some(_) => return None,
        None if is_true(container.effective_setting("runAsNonRoot").as_ref()) => return None,
        None => format!(
            "runAsNonRoot is {} and runAsUser is unset, so nothing in the spec prevents root: the container runs as its image's user ({})",
            setting_shown(container.effective_setting("runAsNonRoot").as_ref()),
            clipped(&container.image)
        ),
    };
    Some(weakness_finding(signature, path, format!("{}: {gap}", container.shown), line))
}

/// Finds a container that runs privileged.
pub fn privileged_finding(signature: &Signature, path: &FilePath, container: &Container, line: Option<u64>) -> Option<MatchedFinding> {
    if !container.is_privileged() {
        return None;
    }
    let evidence = format!("{}: privileged is true: the container has every capability and the host's devices", container.shown);
    Some(weakness_finding(signature, path, evidence, line))
}

/// Gives the capabilities a container adds past the baseline the signature lists, in upper case.
fn added_past_baseline(signature: &Signature, container: &Container) -> Vec<String> {
    let baseline = signature.fields().listed_names("baseline_capabilities").unwrap_or_default();
    let added = container.own_setting("capabilities").and_then(|capabilities| capabilities.get("add"));
    let listed: Vec<Value> = added.as_ref().and_then(Value::as_list).map(|items| items.iter().collect()).unwrap_or_default();
    listed
        .iter()
        .filter_map(|capability| capability.as_text_replacing_surrogates())
        .map(|capability| capability.trim().to_ascii_uppercase())
        .map(|capability| capability.strip_prefix("CAP_").map(String::from).unwrap_or(capability))
        .filter(|capability| !baseline.iter().any(|allowed| allowed.eq_ignore_ascii_case(capability)))
        .collect()
}

/// Finds a container, not privileged, that leaves privilege escalation on or adds capabilities past the baseline.
pub fn escalation_finding(signature: &Signature, path: &FilePath, container: &Container, line: Option<u64>) -> Option<MatchedFinding> {
    if container.is_privileged() {
        return None;
    }
    let mut gaps = Vec::new();
    let escalation = container.own_setting("allowPrivilegeEscalation");
    if !matches!(escalation, Some(Value::Bool(false))) {
        gaps.push(format!("allowPrivilegeEscalation is {}, not false: a setuid program can raise privileges", setting_shown(escalation.as_ref())));
    }
    let added = added_past_baseline(signature, container);
    if !added.is_empty() {
        let shown: Vec<String> = added.iter().map(|capability| clipped(capability)).collect();
        gaps.push(format!("capabilities added: {}", shown.join(", ")));
    }
    if gaps.is_empty() {
        return None;
    }
    Some(weakness_finding(signature, path, format!("{}: {}", container.shown, gaps.join("; ")), line))
}

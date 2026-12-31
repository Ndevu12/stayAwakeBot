//! Reads the containers of Kubernetes workload manifests: each container with its pod's security
//! settings, a name for a person, and the line of the file that names its image.

use saw_utils::data_value::Value;

use crate::matchers::weakness::clipped;

/// The workload kinds whose pods name their containers.
const WORKLOAD_KINDS: [&str; 7] = ["Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod", "ReplicaSet"];

/// One container of a workload: its settings, its pod's security settings, its name for a person and its image.
pub struct Container {
    pub body: Value,
    pub pod_security: Option<Value>,
    pub shown: String,
    pub image: String,
}

impl Container {
    /// Gives a security setting the container sets, or else the one its pod sets.
    pub fn effective_setting(&self, key: &str) -> Option<Value> {
        self.own_setting(key).or_else(|| self.pod_security.as_ref()?.get(key))
    }

    /// Gives a security setting the container sets itself.
    pub fn own_setting(&self, key: &str) -> Option<Value> {
        self.body.get("securityContext")?.get(key)
    }
}

/// Tells whether a text may hold a workload manifest, and is not a template rendered before it runs.
pub fn may_hold_a_workload(text: &str) -> bool {
    text.contains("apiVersion") && text.contains("containers") && !text.contains("{{")
}

/// Gives the pod a workload document describes, with its kind and name.
fn pod_of(document: &Value) -> Option<(String, String, Value)> {
    document.get("apiVersion")?;
    let kind = document.get("kind")?.as_text()?.to_string();
    let spec = document.get("spec")?;
    let pod = match kind.as_str() {
        "Pod" => spec,
        "CronJob" => spec.get("jobTemplate")?.get("spec")?.get("template")?.get("spec")?,
        other if WORKLOAD_KINDS.contains(&other) => spec.get("template")?.get("spec")?,
        _ => return None,
    };
    let name = document.get("metadata").and_then(|metadata| metadata.get("name")).and_then(|name| name.as_text_replacing_surrogates()).unwrap_or_default();
    Some((kind, name, pod))
}

/// Gives every container and init container of a workload document, in the order written.
pub fn containers(document: &Value) -> Vec<Container> {
    let Some((kind, name, pod)) = pod_of(document) else { return Vec::new() };
    let pod_security = pod.get("securityContext");
    let mut found = Vec::new();
    for (field, called) in [("initContainers", "init container"), ("containers", "container")] {
        let Some(listed) = pod.get(field) else { continue };
        for body in listed.as_list().map(|items| items.iter().collect::<Vec<Value>>()).unwrap_or_default().into_iter().filter(|body| body.as_map().is_some()) {
            let own_name = body.get("name").and_then(|own| own.as_text_replacing_surrogates()).unwrap_or_default();
            let image = body.get("image").and_then(|image| image.as_text_replacing_surrogates()).unwrap_or_default();
            let shown = format!("{kind} {}, {called} {}", clipped(&name), clipped(&own_name));
            found.push(Container { body, pod_security: pod_security.clone(), shown, image });
        }
    }
    found
}

/// The `image:` lines of a file, each given to the first container that names its image.
pub struct ImageLines<'t> {
    unclaimed: Vec<(u64, &'t str)>,
}

impl<'t> ImageLines<'t> {
    /// Collects the lines of a text that set an `image:` key.
    pub fn of(text: &'t str) -> ImageLines<'t> {
        let sets_an_image = |line: &str| line.trim_start().trim_start_matches("- ").trim_start().starts_with("image:");
        let unclaimed = text.lines().enumerate().filter(|(_, line)| sets_an_image(line)).filter_map(|(index, line)| Some((u64::try_from(index + 1).ok()?, line))).collect();
        ImageLines { unclaimed }
    }

    /// Gives the first unclaimed line whose value is this image, or else holds it, and claims it.
    pub fn claim(&mut self, image: &str) -> Option<u64> {
        if image.is_empty() {
            return None;
        }
        let value_of = |line: &str| line.split_once("image:").map(|(_, value)| value.split(" #").next().unwrap_or(value).trim().trim_matches(['"', '\'']).to_string());
        let exact = self.unclaimed.iter().position(|(_, line)| value_of(line).as_deref() == Some(image));
        let at = exact.or_else(|| self.unclaimed.iter().position(|(_, line)| line.contains(image)))?;
        Some(self.unclaimed.remove(at).0)
    }
}

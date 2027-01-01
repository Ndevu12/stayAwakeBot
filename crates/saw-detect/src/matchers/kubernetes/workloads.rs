//! Reads the containers of Kubernetes workload manifests: each container with its pod's security
//! settings, a name for a person, and the line of the file that names its image.

use saw_utils::data_value::Value;

use crate::matchers::weakness::clipped;

/// The workload kinds whose pods name their containers.
const WORKLOAD_KINDS: [&str; 7] = ["Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod", "ReplicaSet"];

/// The most values one walk of a manifest visits, past which a value held within itself stops it.
const MOST_VALUES_WALKED: usize = 100_000;

/// The most `List` kinds read one inside another.
const MOST_NESTED_LISTS: usize = 8;

/// One container of a workload: its settings, its pod's security settings, its name for a person,
/// its image, and whether its pod runs on Windows.
pub struct Container {
    pub body: Value,
    pub pod_security: Option<Value>,
    pub shown: String,
    pub image: String,
    pub runs_on_windows: bool,
}

impl Container {
    /// Gives a security setting the container sets, or else the one its pod sets, a null one unset.
    pub fn effective_setting(&self, key: &str) -> Option<Value> {
        self.own_setting(key).or_else(|| self.pod_setting(key))
    }

    /// Gives a security setting the container sets itself, a null one unset.
    pub fn own_setting(&self, key: &str) -> Option<Value> {
        self.body.get("securityContext")?.get(key).filter(is_set)
    }

    /// Gives a security setting the container's pod sets, a null one unset.
    pub fn pod_setting(&self, key: &str) -> Option<Value> {
        self.pod_security.as_ref()?.get(key).filter(is_set)
    }

    /// Tells whether the container sets privileged to true.
    pub fn is_privileged(&self) -> bool {
        matches!(self.own_setting("privileged"), Some(Value::Bool(true)))
    }
}

/// Tells whether a setting holds a value: Kubernetes reads a null one as unset.
pub fn is_set(setting: &Value) -> bool {
    !matches!(setting, Value::Null)
}

/// Tells whether a text may hold a workload manifest.
pub fn may_hold_a_workload(text: &str) -> bool {
    text.contains("apiVersion") && text.contains("containers")
}

/// Tells whether a value holds a template marker, a part a renderer fills before Kubernetes reads it.
fn holds_a_template(value: &Value) -> bool {
    let mut waiting = vec![value.clone()];
    let mut visited = 0;
    while let Some(next) = waiting.pop().filter(|_| visited < MOST_VALUES_WALKED) {
        visited += 1;
        match &next {
            Value::Map(entries) => waiting.extend(entries.iter().flat_map(|(key, item)| [key, item])),
            Value::List(items) => waiting.extend(items.iter()),
            other if other.as_text_replacing_surrogates().is_some_and(|text| text.contains("{{")) => return true,
            _ => {}
        }
    }
    false
}

/// Gives the workload documents a document holds: itself, or the items of a `List` kind, in order.
fn workload_documents(document: &Value) -> Vec<Value> {
    let mut found = Vec::new();
    let mut waiting = vec![(document.clone(), 0)];
    let mut visited = 0;
    while let Some((next, depth)) = waiting.pop().filter(|_| visited < MOST_VALUES_WALKED) {
        visited += 1;
        let is_a_list = next.get("kind").and_then(|kind| kind.as_text_replacing_surrogates()).is_some_and(|kind| kind.ends_with("List"));
        match next.get("items").filter(|_| is_a_list && depth < MOST_NESTED_LISTS).and_then(|items| items.as_list().map(|listed| listed.iter().collect::<Vec<Value>>())) {
            Some(items) => waiting.extend(items.into_iter().rev().map(|item| (item, depth + 1))),
            None => found.push(next),
        }
    }
    found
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

/// Gives every container and init container of a document's workloads, in the order written, those
/// whose settings or pod settings a renderer still fills left out.
pub fn containers(document: &Value) -> Vec<Container> {
    workload_documents(document).iter().flat_map(workload_containers).collect()
}

/// Gives every container and init container of one workload document, in the order written.
fn workload_containers(document: &Value) -> Vec<Container> {
    let Some((kind, name, pod)) = pod_of(document) else { return Vec::new() };
    let pod_security = pod.get("securityContext").filter(is_set);
    let runs_on_windows = pod.get("os").and_then(|os| os.get("name")).and_then(|os| os.as_text_replacing_surrogates()).is_some_and(|os| os == "windows");
    if pod_security.as_ref().is_some_and(holds_a_template) {
        return Vec::new();
    }
    let mut found = Vec::new();
    for (field, called) in [("initContainers", "init container"), ("containers", "container")] {
        let Some(listed) = pod.get(field) else { continue };
        let bodies = listed.as_list().map(|items| items.iter().collect::<Vec<Value>>()).unwrap_or_default();
        for body in bodies.into_iter().filter(|body| body.as_map().is_some() && !holds_a_template(body)) {
            let own_name = body.get("name").and_then(|own| own.as_text_replacing_surrogates()).unwrap_or_default();
            let image = body.get("image").and_then(|image| image.as_text_replacing_surrogates()).unwrap_or_default();
            let shown = format!("{kind} {}, {called} {}", clipped(&name), clipped(&own_name));
            found.push(Container { body, pod_security: pod_security.clone(), shown, image, runs_on_windows });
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

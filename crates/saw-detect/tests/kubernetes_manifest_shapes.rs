//! Kubernetes manifests in the shapes clusters accept: workloads inside a `List`, null settings,
//! Windows pods, templates, uppercase tags, privileged containers, and files that do not load.

mod support {
    pub mod memory_folder;
}

use saw_detect::matchers::kubernetes::KubernetesMatcher;
use saw_detect::matchers::{MatchedFinding, Matcher, MatcherError};
use saw_detect::signatures::{Signature, load_signatures};
use support::memory_folder::{folder, take_unread};

/// Runs the matcher over one manifest. Gives its findings, or the error it stopped on.
fn scan(manifest: &str) -> Result<Vec<MatchedFinding>, MatcherError> {
    let every: Vec<Signature> = load_signatures(None).expect("the packaged signatures load").every_signature().into_iter().cloned().collect();
    let served: Vec<Signature> = every.into_iter().filter(|signature| signature.matcher() == "kubernetes-yaml").collect();
    KubernetesMatcher.scan(&folder(&[("k8s/app.yaml", manifest)]), &served)
}

/// Gives the signature and evidence of every finding in one manifest.
fn findings(manifest: &str) -> Vec<(String, String)> {
    let found = scan(manifest).expect("the scan runs");
    found.into_iter().map(|matched| (matched.finding.signature_id, matched.finding.evidence.map(|evidence| evidence.with_surrogates_replaced()).unwrap_or_default())).collect()
}

/// Gives the evidence of each finding of one signature in one manifest.
fn found(signature_id: &str, manifest: &str) -> Vec<String> {
    findings(manifest).into_iter().filter(|(id, _)| id == signature_id).map(|(_, evidence)| evidence).collect()
}

/// Gives a Pod `app` whose spec holds these lines and runs one container `app` of this image with these lines, all indented by `indent`.
fn pod(indent: &str, spec_lines: &str, image: &str, container_lines: &str) -> String {
    let lines = format!("apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\nspec:\n{spec_lines}  containers:\n  - name: app\n    image: {image}\n{container_lines}");
    lines.lines().map(|line| format!("{indent}{line}\n")).collect()
}

#[test]
fn a_workload_inside_a_list_is_found_as_it_is_on_its_own() {
    let alone = findings(&pod("", "", "web:1.4", ""));
    let listed = findings(&format!("apiVersion: v1\nkind: List\nitems:\n{}", pod("  ", "", "web:1.4", "").replacen("  apiVersion", "- apiVersion", 1)));
    assert_eq!(alone.len(), 4);
    assert_eq!(listed, alone);
}

#[test]
fn a_list_that_holds_itself_is_walked_to_an_end() {
    let looped = format!("&listed\napiVersion: v1\nkind: List\nitems:\n- *listed\n{}", pod("", "", "web:1.4", "").replacen("apiVersion", "- apiVersion", 1).lines().map(|line| if line.starts_with("- ") { format!("{line}\n") } else { format!("  {line}\n") }).collect::<String>());
    assert!(scan(&looped).is_ok_and(|found| found.len() <= 4 * 8));
}

#[test]
fn a_null_container_setting_leaves_its_pod_s_setting_in_effect() {
    let user = pod("", "  securityContext:\n    runAsUser: 1000\n", "web:1.4", "    securityContext:\n      runAsUser:\n");
    assert!(found("kubernetes-container-may-run-as-root", &user).is_empty());
    let profile = pod("", "  securityContext:\n    seccompProfile:\n      type: RuntimeDefault\n", "web:1.4", "    securityContext:\n      seccompProfile: null\n");
    assert!(found("kubernetes-no-seccomp-profile", &profile).is_empty());
}

#[test]
fn a_windows_pod_is_checked_for_root_and_its_image_only() {
    let windows = findings(&pod("", "  os:\n    name: windows\n", "web:latest", ""));
    let ids: Vec<&str> = windows.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(ids, ["kubernetes-container-may-run-as-root", "kubernetes-mutable-image"]);
}

#[test]
fn a_template_marker_leaves_out_only_the_container_a_renderer_still_fills() {
    let commented = format!("# example: {{{{ value }}}}\n{}", pod("", "", "web:1.4", ""));
    assert_eq!(findings(&commented).len(), 4);
    let templated = pod("", "", "\"{{ .Values.image }}\"", "  - name: sidecar\n    image: proxy:2.1\n");
    let shown: Vec<String> = findings(&templated).into_iter().map(|(_, evidence)| evidence).collect();
    assert_eq!(shown.len(), 4);
    assert!(shown.iter().all(|evidence| evidence.starts_with("Pod app, container sidecar: ")), "{shown:?}");
}

#[test]
fn only_the_lower_case_latest_tag_is_pulled_on_every_start_by_default() {
    assert!(found("kubernetes-mutable-image", &pod("", "", "nginx:LATEST", "")).is_empty());
    assert_eq!(found("kubernetes-mutable-image", &pod("", "", "nginx:latest", "")).len(), 1);
    assert_eq!(found("kubernetes-mutable-image", &pod("", "", "nginx:LATEST", "    imagePullPolicy: Always\n")).len(), 1);
}

#[test]
fn a_privileged_container_has_no_seccomp_profile_whatever_it_names() {
    let privileged = pod("", "", "web:1.4", "    securityContext:\n      privileged: true\n      seccompProfile:\n        type: RuntimeDefault\n");
    let expected = "Pod app, container app: privileged is true, which runs it with no seccomp profile whatever it names, so its system calls are not limited";
    assert_eq!(found("kubernetes-no-seccomp-profile", &privileged), [expected]);
    let confined = pod("", "", "web:1.4", "    securityContext:\n      seccompProfile:\n        type: Localhost\n        localhostProfile: app.json\n");
    assert!(found("kubernetes-no-seccomp-profile", &confined).is_empty());
}

#[test]
fn a_manifest_that_does_not_load_is_noted_and_a_template_is_left_alone() {
    let unreadable_value = format!("{}---\nvalue: !!int not-an-int\n", pod("", "", "web:1.4", ""));
    assert!(matches!(scan(&unreadable_value), Err(MatcherError::Unreadable { path, .. }) if path.shown() == "k8s/app.yaml"));
    take_unread();
    let broken = format!("{}---\nvalue: [unclosed\n", pod("", "", "web:1.4", ""));
    assert!(findings(&broken).is_empty());
    let unread = take_unread();
    assert_eq!(unread.len(), 1);
    assert!(unread[0].starts_with("kubernetes-yaml: k8s/app.yaml: "), "{unread:?}");
    findings(&format!("{{{{- if .Values.enabled }}}}\n{}{{{{- end }}}}\n", pod("", "", "web:1.4", "")));
    assert!(take_unread().is_empty());
}

//! A Kubernetes workload's weak container settings are each found once per container, on the line
//! of its image, and a container that closes them is left alone.

mod support {
    pub mod memory_folder;
}

use saw_detect::matchers::Matcher;
use saw_detect::matchers::kubernetes::KubernetesMatcher;
use saw_detect::signatures::{Signature, load_signatures};
use support::memory_folder::folder;

const HARDENED: &str = "        securityContext:\n          runAsNonRoot: true\n          allowPrivilegeEscalation: false\n";

/// Gives each finding of one signature in the files, as its evidence and line.
fn found_in(signature_id: &str, files: &[(&str, &str)]) -> Vec<(String, Option<u64>)> {
    let every: Vec<Signature> = load_signatures(None).expect("the packaged signatures load").every_signature().into_iter().cloned().collect();
    let served: Vec<Signature> = every.into_iter().filter(|signature| signature.matcher() == "kubernetes-yaml").collect();
    let findings = KubernetesMatcher.scan(&folder(files), &served).expect("the scan runs");
    findings
        .into_iter()
        .filter(|matched| matched.finding.signature_id == signature_id)
        .map(|matched| (matched.finding.evidence.map(|evidence| evidence.with_surrogates_replaced()).unwrap_or_default(), matched.finding.line))
        .collect()
}

/// Gives each finding of one signature in one manifest.
fn found(signature_id: &str, manifest: &str) -> Vec<(String, Option<u64>)> {
    found_in(signature_id, &[("k8s/app.yaml", manifest)])
}

/// Gives a Deployment `web` whose pod sets these pod settings and runs one container `app` of this image with these lines.
fn deployment(pod_settings: &str, image: &str, container_lines: &str) -> String {
    format!("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n{pod_settings}      containers:\n      - name: app\n        image: {image}\n{container_lines}")
}

#[test]
fn a_container_with_no_user_settings_may_run_as_root_and_names_its_image() {
    let findings = found("kubernetes-container-may-run-as-root", &deployment("", "registry.example/web:1.4.2", "        securityContext:\n          allowPrivilegeEscalation: false\n"));
    let evidence = "Deployment web, container app: runAsNonRoot is unset and runAsUser is unset, so nothing in the spec prevents root: the container runs as its image's user (registry.example/web:1.4.2)";
    assert_eq!(findings, [(evidence.to_string(), Some(10))]);
}

#[test]
fn run_as_user_zero_in_the_pod_or_the_container_is_root() {
    let in_pod = deployment("      securityContext:\n        runAsUser: 0\n        runAsNonRoot: true\n", "web:1.4", "");
    assert_eq!(found("kubernetes-container-may-run-as-root", &in_pod)[0].0, "Deployment web, container app: runAsUser is 0 with runAsNonRoot true: the kubelet refuses to start the container");
    let in_container = deployment("      securityContext:\n        runAsUser: 1000\n", "web:1.4", "        securityContext:\n          runAsUser: 0\n");
    assert_eq!(found("kubernetes-container-may-run-as-root", &in_container)[0].0, "Deployment web, container app: runAsUser is 0: the container runs as root");
}

#[test]
fn run_as_non_root_or_a_non_zero_user_in_the_pod_or_the_container_is_left_alone() {
    let in_pod = deployment("      securityContext:\n        runAsNonRoot: true\n", "web:1.4", "");
    let user_in_container = deployment("", "web:1.4", "        securityContext:\n          runAsUser: 10001\n");
    let in_container = deployment("      securityContext:\n        runAsNonRoot: false\n", "web:1.4", HARDENED);
    for manifest in [in_pod, user_in_container, in_container] {
        assert!(found("kubernetes-container-may-run-as-root", &manifest).is_empty(), "{manifest}");
    }
}

#[test]
fn a_container_turning_off_its_pods_non_root_setting_may_run_as_root() {
    let manifest = deployment("      securityContext:\n        runAsNonRoot: true\n", "web:1.4", "        securityContext:\n          runAsNonRoot: false\n");
    assert_eq!(found("kubernetes-container-may-run-as-root", &manifest).len(), 1);
}

#[test]
fn a_privileged_container_is_its_own_finding_and_not_also_an_escalation() {
    let manifest = deployment("", "web:1.4", "        securityContext:\n          privileged: true\n");
    let findings = found("kubernetes-privileged-container", &manifest);
    assert_eq!(findings, [("Deployment web, container app: privileged is true: the container has every capability and the host's devices".to_string(), Some(10))]);
    assert!(found("kubernetes-privilege-escalation", &manifest).is_empty());
    assert!(found("kubernetes-privileged-container", &deployment("", "web:1.4", HARDENED)).is_empty());
}

#[test]
fn escalation_left_on_and_capabilities_past_the_baseline_are_one_finding() {
    let lines = "        securityContext:\n          capabilities:\n            add: [NET_BIND_SERVICE, CAP_SYS_ADMIN, all]\n";
    let findings = found("kubernetes-privilege-escalation", &deployment("", "web:1.4", lines));
    let evidence = "Deployment web, container app: allowPrivilegeEscalation is unset, not false: a setuid program can raise privileges; capabilities added: SYS_ADMIN, ALL";
    assert_eq!(findings, [(evidence.to_string(), Some(10))]);
}

#[test]
fn escalation_turned_off_with_baseline_capabilities_is_left_alone() {
    let lines = "        securityContext:\n          allowPrivilegeEscalation: false\n          capabilities:\n            drop: [ALL]\n            add: [NET_BIND_SERVICE]\n";
    assert!(found("kubernetes-privilege-escalation", &deployment("", "web:1.4", lines)).is_empty());
}

#[test]
fn an_image_by_a_tag_that_can_move_and_pulled_on_every_start_is_found() {
    let latest = found("kubernetes-mutable-image", &deployment("", "nginx:latest", HARDENED));
    assert_eq!(latest, [("Deployment web, container app: image nginx:latest has no digest and imagePullPolicy is unset, which is Always for this tag, so a restart can run a different image".to_string(), Some(10))]);
    assert_eq!(found("kubernetes-mutable-image", &deployment("", "nginx", HARDENED)).len(), 1);
    let always = found("kubernetes-mutable-image", &deployment("", "nginx:1.27", &format!("        imagePullPolicy: Always\n{HARDENED}")));
    assert_eq!(always[0].0, "Deployment web, container app: image nginx:1.27 has no digest and imagePullPolicy is Always, so a restart can run a different image");
}

#[test]
fn a_pinned_tag_a_digest_or_a_pull_once_policy_is_left_alone() {
    let digest = format!("nginx@sha256:{}", "b".repeat(64));
    for (image, lines) in [("nginx:1.27", HARDENED.to_string()), (digest.as_str(), format!("        imagePullPolicy: Always\n{HARDENED}")), ("nginx:latest", format!("        imagePullPolicy: IfNotPresent\n{HARDENED}"))] {
        assert!(found("kubernetes-mutable-image", &deployment("", image, &lines)).is_empty(), "{image}");
    }
}

#[test]
fn every_workload_kind_and_init_container_in_a_multi_document_file_is_read() {
    let cron = "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: nightly\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          initContainers:\n          - name: wait\n            image: busybox:1.36\n          containers:\n          - name: job\n            image: busybox:1.36\n";
    let pod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: one\nspec:\n  containers:\n  - name: shell\n    image: alpine:3.20\n";
    let service = "apiVersion: v1\nkind: Service\nmetadata:\n  name: web\nspec:\n  ports:\n  - port: 80\n";
    let manifest = format!("{service}---\n{cron}---\n{pod}");
    let findings = found("kubernetes-container-may-run-as-root", &manifest);
    let named: Vec<(&str, Option<u64>)> = findings.iter().map(|(evidence, line)| (evidence.split(':').next().unwrap_or_default(), *line)).collect();
    assert_eq!(named, [("CronJob nightly, init container wait", Some(20)), ("CronJob nightly, container job", Some(23)), ("Pod one, container shell", Some(32))]);
}

#[test]
fn each_container_is_placed_on_the_line_that_names_exactly_its_image() {
    let pod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: two\nspec:\n  containers:\n  - name: exporter\n    image: nginx-exporter:1.1  # sidecar\n  - name: web\n    image: \"nginx\"\n";
    let findings = found("kubernetes-container-may-run-as-root", pod);
    let lines: Vec<Option<u64>> = findings.iter().map(|(_, line)| *line).collect();
    assert_eq!(lines, [Some(8), Some(10)]);
}

#[test]
fn a_template_a_compose_file_or_another_kind_is_left_alone() {
    let template = deployment("", "\"{{ .Values.image }}\"", "");
    let compose = "services:\n  web:\n    image: nginx:latest\n    containers: 1\n";
    let config_map = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  containers: none\n";
    let files = [("chart/templates/deploy.yaml", template.as_str()), ("docker-compose.yml", compose), ("k8s/config.yaml", config_map), ("k8s/deploy.json", "{}")];
    for id in ["kubernetes-container-may-run-as-root", "kubernetes-privilege-escalation", "kubernetes-mutable-image"] {
        assert!(found_in(id, &files).is_empty(), "{id}");
    }
}

/// Gives a container's lines that set these settings in its own `securityContext`.
fn own_security(settings: &str) -> String {
    format!("        securityContext:\n{settings}")
}

#[test]
fn capabilities_not_dropping_all_or_with_no_drop_are_found() {
    let absent = found("kubernetes-capabilities-not-dropped", &deployment("", "web:1.4", HARDENED));
    assert_eq!(absent, [("Deployment web, container app: capabilities.drop is absent, so it keeps the capabilities its runtime grants by default".to_string(), Some(10))]);
    let others = found("kubernetes-capabilities-not-dropped", &deployment("", "web:1.4", &own_security("          capabilities:\n            drop: [NET_RAW]\n")));
    assert_eq!(others[0].0, "Deployment web, container app: capabilities.drop does not hold ALL, so it keeps the capabilities its runtime grants by default");
}

#[test]
fn capabilities_dropping_all_in_any_case_are_left_alone() {
    for drop in ["[ALL]", "[all, NET_RAW]"] {
        let lines = own_security(&format!("          capabilities:\n            drop: {drop}\n            add: [NET_BIND_SERVICE]\n"));
        assert!(found("kubernetes-capabilities-not-dropped", &deployment("", "web:1.4", &lines)).is_empty(), "{drop}");
    }
}

#[test]
fn no_seccomp_profile_in_the_container_or_its_pod_is_found() {
    let findings = found("kubernetes-no-seccomp-profile", &deployment("", "web:1.4", HARDENED));
    assert_eq!(findings, [("Deployment web, container app: neither the container nor its pod sets a seccompProfile, so nothing in the spec limits its system calls".to_string(), Some(10))]);
}

#[test]
fn a_confining_seccomp_profile_in_the_container_or_its_pod_is_left_alone() {
    let in_container = deployment("", "web:1.4", &own_security("          seccompProfile:\n            type: RuntimeDefault\n"));
    let in_pod = deployment("      securityContext:\n        seccompProfile:\n          type: Localhost\n          localhostProfile: web.json\n", "web:1.4", "");
    let container_over_unconfined_pod = deployment("      securityContext:\n        seccompProfile:\n          type: Unconfined\n", "web:1.4", &own_security("          seccompProfile:\n            type: RuntimeDefault\n"));
    for manifest in [in_container, in_pod, container_over_unconfined_pod] {
        assert!(found("kubernetes-no-seccomp-profile", &manifest).is_empty(), "{manifest}");
    }
}

#[test]
fn an_unconfined_profile_in_the_pod_or_overriding_it_in_the_container_is_found() {
    let in_pod = deployment("      securityContext:\n        seccompProfile:\n          type: Unconfined\n", "web:1.4", "");
    assert_eq!(found("kubernetes-no-seccomp-profile", &in_pod)[0].0, "Deployment web, container app: seccompProfile type is Unconfined in its pod, so its system calls are not limited");
    let overriding = deployment("      securityContext:\n        seccompProfile:\n          type: RuntimeDefault\n", "web:1.4", &own_security("          seccompProfile:\n            type: Unconfined\n"));
    assert_eq!(found("kubernetes-no-seccomp-profile", &overriding)[0].0, "Deployment web, container app: seccompProfile type is Unconfined in the container, so its system calls are not limited");
}

#[test]
fn every_workload_kind_and_init_container_is_checked_for_confinement() {
    let templated = |kind: &str| deployment("", "web:1.4", "").replace("kind: Deployment", &format!("kind: {kind}"));
    let pod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: one\nspec:\n  initContainers:\n  - name: wait\n    image: busybox:1.36\n  containers:\n  - name: shell\n    image: alpine:3.20\n";
    let cron = "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: nightly\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          containers:\n          - name: job\n            image: busybox:1.36\n";
    let mut documents: Vec<String> = ["Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet"].iter().map(|kind| templated(kind)).collect();
    documents.extend([pod.to_string(), cron.to_string()]);
    let manifest = documents.join("---\n");
    for id in ["kubernetes-capabilities-not-dropped", "kubernetes-no-seccomp-profile"] {
        let named: Vec<String> = found(id, &manifest).iter().map(|(evidence, _)| evidence.split(':').next().unwrap_or_default().to_string()).collect();
        let expected = ["Deployment web, container app", "StatefulSet web, container app", "DaemonSet web, container app", "Job web, container app", "ReplicaSet web, container app", "Pod one, init container wait", "Pod one, container shell", "CronJob nightly, container job"];
        assert_eq!(named, expected, "{id}");
    }
}

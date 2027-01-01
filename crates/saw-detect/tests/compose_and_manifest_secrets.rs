//! A credential a Compose service passes to its image build or writes out in its environment, and
//! one a Kubernetes container writes out in its `env`, are found by name without showing the value.

mod support {
    pub mod memory_folder;
}

use saw_detect::matchers::Matcher;
use saw_detect::matchers::compose::ComposeMatcher;
use saw_detect::matchers::kubernetes::KubernetesMatcher;
use saw_detect::signatures::{Signature, load_signatures};
use support::memory_folder::{folder, take_unread};

/// Gives a value written out for a test, built at run time.
fn written_value(case: usize) -> String {
    format!("v{}{}", "q".repeat(6), case * 7919)
}

/// Gives the evidence and line of each finding of one signature that one matcher finds in the files.
fn found_in(matcher: &dyn Matcher, signature_id: &str, files: &[(&str, &str)]) -> Vec<(String, Option<u64>)> {
    let every: Vec<Signature> = load_signatures(None).expect("the packaged signatures load").every_signature().into_iter().cloned().collect();
    let served: Vec<Signature> = every.into_iter().filter(|signature| signature.matcher() == matcher.handles()).collect();
    let findings = matcher.scan(&folder(files), &served).expect("the scan runs");
    findings
        .into_iter()
        .filter(|matched| matched.finding.signature_id == signature_id)
        .map(|matched| (matched.finding.evidence.map(|evidence| evidence.with_surrogates_replaced()).unwrap_or_default(), matched.finding.line))
        .collect()
}

/// Gives the findings of one signature in a file named `docker-compose.yml`.
fn in_compose(signature_id: &str, compose: &str) -> Vec<(String, Option<u64>)> {
    found_in(&ComposeMatcher, signature_id, &[("docker-compose.yml", compose)])
}

#[test]
fn a_credential_build_argument_is_found_whether_written_out_or_taken_from_the_environment() {
    let value = written_value(1);
    let mapping = format!("services:\n  app:\n    build:\n      context: .\n      args:\n        NPM_TOKEN: {value}\n        GITHUB_TOKEN: ${{GITHUB_TOKEN}}\n        NODE_ENV: production\n");
    let listed = format!("services:\n  app:\n    build:\n      args:\n        - NPM_TOKEN={value}\n        - GITHUB_TOKEN\n");
    for (n, compose) in [mapping, listed].iter().enumerate() {
        let findings = in_compose("compose-credential-build-argument", compose);
        let expected_written = ("service app: build argument NPM_TOKEN is written in the Compose file and passed to the image build, which the image's history keeps".to_string(), Some(if n == 0 { 6 } else { 5 }));
        let expected_passed = "service app: build argument GITHUB_TOKEN passes a credential to the image build, which the image's history keeps".to_string();
        assert_eq!(findings.len(), 2, "case {n}");
        assert_eq!(findings[0], expected_written, "case {n}");
        assert_eq!(findings[1].0, expected_passed, "case {n}");
        assert!(findings.iter().all(|(evidence, _)| !evidence.contains(&value)), "case {n}");
    }
}

#[test]
fn a_credential_written_out_in_a_service_environment_is_found_and_a_reference_or_example_is_not() {
    let value = written_value(2);
    let mapping = format!("services:\n  db:\n    image: postgres:16\n    environment:\n      DB_PASSWORD: \"{value}\"\n      DB_PASSWORD_FILE: /run/secrets/db\n      POSTGRES_USER: app\n");
    let listed = format!("services:\n  db:\n    environment:\n      - DB_PASSWORD={value}\n");
    for (n, compose) in [mapping, listed].iter().enumerate() {
        let findings = in_compose("compose-credential-in-environment", compose);
        assert_eq!(findings.len(), 1, "case {n}");
        assert_eq!(findings[0].0, "service db: environment variable DB_PASSWORD is written out in the Compose file", "case {n}");
        assert!(!findings[0].0.contains(&value), "case {n}");
    }
    for (n, kept) in ["${DB_PASSWORD}", "$DB_PASSWORD", "changeme", "example", "dummy", "\"\""].iter().enumerate() {
        let compose = format!("services:\n  db:\n    environment:\n      DB_PASSWORD: {kept}\n");
        assert!(in_compose("compose-credential-in-environment", &compose).is_empty(), "case {n}");
    }
}

#[test]
fn every_compose_file_name_is_read_and_other_files_are_not() {
    let compose = format!("services:\n  app:\n    environment:\n      API_TOKEN: {}\n", written_value(3));
    let names = ["compose.yaml", "deploy/docker-compose.yml", "docker-compose.prod.yaml", "compose.override.yml", "composer.yml", "app.yml", "docker-compose.yml.bak"];
    let files: Vec<(&str, &str)> = names.iter().map(|name| (*name, compose.as_str())).collect();
    assert_eq!(found_in(&ComposeMatcher, "compose-credential-in-environment", &files).len(), 4);
}

#[test]
fn a_compose_file_that_does_not_load_is_noted() {
    take_unread();
    assert!(in_compose("compose-credential-in-environment", "services:\n  app: [unclosed\n").is_empty());
    let unread = take_unread();
    assert_eq!(unread.len(), 1);
    assert!(unread[0].starts_with("compose-yaml: docker-compose.yml: "), "{unread:?}");
}

#[test]
fn a_credential_a_container_env_writes_out_is_found_and_a_secret_reference_is_not() {
    let value = written_value(4);
    let pod = format!(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\nspec:\n  containers:\n    - name: app\n      image: example/app:1.0\n      env:\n        - name: DB_PASSWORD\n          value: \"{value}\"\n        - name: API_TOKEN\n          valueFrom:\n            secretKeyRef:\n              name: app\n              key: token\n        - name: SIGNING_SECRET\n          value: $(OTHER_SECRET)\n        - name: SESSION_SECRET\n          value: changeme\n        - name: LOG_LEVEL\n          value: debug\n"
    );
    let findings = found_in(&KubernetesMatcher, "kubernetes-credential-in-env", &[("k8s/pod.yaml", &pod)]);
    assert_eq!(findings, [("Pod app, container app: env DB_PASSWORD is written out in the manifest instead of coming from a Secret".to_string(), Some(8))]);
    assert!(!findings[0].0.contains(&value));
}

//! A Dockerfile's weak settings are each found once where they are: a credential in a build
//! variable, a final image run as root, and a base image named by a tag that can change.

mod support {
    pub mod memory_folder;
}

use saw_detect::matchers::Matcher;
use saw_detect::matchers::dockerfile::DockerfileMatcher;
use saw_detect::signatures::{Signature, load_signatures};
use support::memory_folder::folder;

const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Gives each finding of one signature in the files, as its evidence and line.
fn found_in(signature_id: &str, files: &[(&str, &str)]) -> Vec<(String, Option<u64>)> {
    let every: Vec<Signature> = load_signatures(None).expect("the packaged signatures load").every_signature().into_iter().cloned().collect();
    let served: Vec<Signature> = every.into_iter().filter(|signature| signature.matcher() == "dockerfile").collect();
    let findings = DockerfileMatcher.scan(&folder(files), &served).expect("the scan runs");
    findings
        .into_iter()
        .filter(|matched| matched.finding.signature_id == signature_id)
        .map(|matched| (matched.finding.evidence.map(|evidence| evidence.with_surrogates_replaced()).unwrap_or_default(), matched.finding.line))
        .collect()
}

/// Gives each finding of one signature in a file named `Dockerfile`.
fn found(signature_id: &str, dockerfile: &str) -> Vec<(String, Option<u64>)> {
    found_in(signature_id, &[("Dockerfile", dockerfile)])
}

#[test]
fn a_credential_named_build_argument_and_environment_value_are_found_by_name() {
    let dockerfile = "FROM node:20\nARG NPM_TOKEN\nARG DB_PASSWORD\nENV DB_PASSWORD=${DB_PASSWORD}\nENV JWT_SECRET=s3cr3t-value\nUSER node\nCMD [\"node\"]\n";
    let findings = found("dockerfile-credential-build-variable", dockerfile);
    assert_eq!(
        findings,
        [
            ("ARG NPM_TOKEN passes a credential as a build argument, which the image's history keeps".to_string(), Some(2)),
            ("DB_PASSWORD is passed as a build argument and kept in the image's environment".to_string(), Some(3)),
            ("ENV JWT_SECRET keeps a credential in the image's environment".to_string(), Some(5)),
        ]
    );
    assert!(findings.iter().all(|(evidence, _)| !evidence.contains("s3cr3t")));
}

#[test]
fn an_api_key_or_private_key_pair_of_words_is_a_credential() {
    let findings = found("dockerfile-credential-build-variable", "FROM alpine:3.20\nARG STRIPE_API_KEY\nARG SSH_PRIVATE_KEY\nARG apiKey\n");
    assert_eq!(findings.len(), 3);
}

#[test]
fn a_name_that_points_at_a_credential_or_only_contains_the_word_is_left_alone() {
    let dockerfile = "FROM alpine:3.20\nARG VERSION\nARG GIT_COMMIT\nARG SECRET_FILE\nARG TOKEN_URL\nARG DB_PASSWORD_PATH\nARG SECRET_NAME\nARG TOKEN_USER\nARG NEXT_PUBLIC_TOKEN\nARG TOKENIZERS_PARALLELISM\nARG PUBLIC_KEY\nENV API_TOKEN=\"\"\nENV DB_PASSWORD=\n";
    assert!(found("dockerfile-credential-build-variable", dockerfile).is_empty());
}

#[test]
fn a_final_image_with_no_user_names_its_base_image_on_the_from_line() {
    let dockerfile = "FROM golang:1.22 AS build\nRUN go build -o /app\nFROM debian:12\nCOPY --from=build /app /app\nCMD [\"/app\"]\n";
    let findings = found("dockerfile-runs-as-root", dockerfile);
    assert_eq!(findings, [("the final image sets no USER, so it runs as its base image's user (debian:12), which is root unless that image names another".to_string(), Some(3))]);
}

#[test]
fn a_final_user_root_or_zero_is_found_on_its_line() {
    let root = found("dockerfile-runs-as-root", "FROM node:20\nUSER node\nRUN npm ci\nUSER root\nENTRYPOINT [\"node\"]\n");
    assert_eq!(root, [("the final image runs as root: USER root".to_string(), Some(4))]);
    assert_eq!(found("dockerfile-runs-as-root", "FROM node:20\nUSER 0:0\nCMD node\n").len(), 1);
    assert_eq!(found("dockerfile-runs-as-root", "FROM node:20\nARG RUNNER=root\nUSER ${RUNNER}\nCMD node\n").len(), 1);
}

#[test]
fn an_unprivileged_user_in_effect_is_left_alone() {
    assert!(found("dockerfile-runs-as-root", "FROM node:20\nUSER node\nCMD node\n").is_empty());
    assert!(found("dockerfile-runs-as-root", "FROM node:20\nARG RUNNER=app\nUSER ${RUNNER}\nCMD node\n").is_empty());
    assert!(found("dockerfile-runs-as-root", "FROM node:20\nUSER 1000:0\nCMD node\n").is_empty());
    assert!(found("dockerfile-runs-as-root", "FROM node:20 AS base\nUSER app\nFROM base\nCMD node\n").is_empty());
}

#[test]
fn a_user_named_by_an_unset_variable_is_left_alone() {
    assert!(found("dockerfile-runs-as-root", "FROM node:20\nUSER ${RUNNER}\nCMD node\n").is_empty());
}

#[test]
fn only_the_final_stage_is_judged() {
    let dockerfile = "FROM node:20 AS build\nRUN npm ci\nCMD node\nFROM node:20-slim\nUSER node\nCMD node\n";
    assert!(found("dockerfile-runs-as-root", dockerfile).is_empty());
}

#[test]
fn an_image_with_no_command_or_a_scratch_image_of_copied_files_is_left_alone() {
    assert!(found("dockerfile-runs-as-root", "FROM postgres:16\nCOPY init.sql /docker-entrypoint-initdb.d/\n").is_empty());
    assert!(found("dockerfile-runs-as-root", "FROM alpine:3.20 AS build\nRUN make\nFROM scratch\nCOPY --from=build /out /\n").is_empty());
}

#[test]
fn a_scratch_image_that_runs_a_command_as_root_is_found() {
    assert_eq!(found("dockerfile-runs-as-root", "FROM scratch\nCOPY app /app\nENTRYPOINT [\"/app\"]\n").len(), 1);
}

#[test]
fn a_base_image_named_for_a_user_other_than_root_is_left_alone() {
    assert!(found("dockerfile-runs-as-root", "FROM gcr.io/distroless/static:nonroot\nCOPY app /app\nENTRYPOINT [\"/app\"]\n").is_empty());
    assert!(found("dockerfile-runs-as-root", "FROM nginxinc/nginx-unprivileged:1.27\nCOPY site /usr/share/nginx/html\nCMD nginx\n").is_empty());
}

#[test]
fn a_base_image_with_no_tag_or_the_latest_tag_is_found_on_its_from_line() {
    let findings = found("dockerfile-mutable-base-image", "FROM node AS build\nRUN npm ci\nFROM nginx:latest\nCOPY --from=build /dist /html\n");
    assert_eq!(
        findings,
        [
            ("FROM node names no tag and no digest, so each build can pull a different image".to_string(), Some(1)),
            ("FROM nginx:latest uses the latest tag and no digest, so each build can pull a different image".to_string(), Some(3)),
        ]
    );
    assert_eq!(found("dockerfile-mutable-base-image", "ARG BASE=alpine\nFROM $BASE\n").len(), 1);
}

#[test]
fn a_pinned_tag_a_digest_an_earlier_stage_scratch_or_an_unread_image_is_left_alone() {
    let dockerfile = format!("ARG BASE\nFROM node:20 AS build\nFROM build\nFROM node@{DIGEST}\nFROM node:latest@{DIGEST}\nFROM scratch\nFROM ${{BASE}}\nFROM localhost:5000/app:1.2\n");
    assert!(found("dockerfile-mutable-base-image", &dockerfile).is_empty());
}

#[test]
fn every_dockerfile_name_is_read_and_other_files_are_not() {
    let dockerfile = "FROM node\n";
    let files = [("Containerfile", dockerfile), ("deploy/app.Dockerfile", dockerfile), ("Dockerfile.prod", dockerfile), ("notes.txt", dockerfile), ("Dockerfile.sh.txt.bak/readme", dockerfile)];
    let findings = found_in("dockerfile-mutable-base-image", &files);
    assert_eq!(findings.len(), 3);
}

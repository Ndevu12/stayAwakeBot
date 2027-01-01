//! A Dockerfile's weak settings read in BuildKit's build order: inherited `ONBUILD` triggers, fallbacks,
//! a user with its group, an `ENV` key named by a variable, and a heredoc never closed.

mod support {
    pub mod memory_folder;
}

use saw_detect::matchers::Matcher;
use saw_detect::matchers::dockerfile::DockerfileMatcher;
use saw_detect::signatures::{Signature, load_signatures};
use support::memory_folder::{folder, take_unread};

/// Gives the evidence of each finding of one signature in a file named `Dockerfile`.
fn found(signature_id: &str, dockerfile: &str) -> Vec<String> {
    let every: Vec<Signature> = load_signatures(None).expect("the packaged signatures load").every_signature().into_iter().cloned().collect();
    let served: Vec<Signature> = every.into_iter().filter(|signature| signature.matcher() == "dockerfile").collect();
    let findings = DockerfileMatcher.scan(&folder(&[("Dockerfile", dockerfile)]), &served).expect("the scan runs");
    findings
        .into_iter()
        .filter(|matched| matched.finding.signature_id == signature_id)
        .map(|matched| matched.finding.evidence.map(|evidence| evidence.with_surrogates_replaced()).unwrap_or_default())
        .collect()
}

#[test]
fn a_command_an_earlier_stage_defers_with_onbuild_makes_the_final_stage_run_one() {
    assert_eq!(found("dockerfile-runs-as-root", "FROM alpine:3.20 AS base\nONBUILD CMD id\nFROM base\nUSER root\n"), ["the final image runs as root: USER root"]);
    assert!(found("dockerfile-runs-as-root", "FROM alpine:3.20\nONBUILD CMD id\nUSER root\n").is_empty());
}

#[test]
fn a_root_user_set_by_an_inherited_onbuild_user_or_env_is_found() {
    assert_eq!(found("dockerfile-runs-as-root", "FROM alpine AS base\nUSER app\nONBUILD USER root\nFROM base\nCMD app\n"), ["the final image runs as root: USER root"]);
    assert_eq!(found("dockerfile-runs-as-root", "FROM scratch AS base\nONBUILD ENV RUN_AS=0\nFROM base\nUSER $RUN_AS\nCMD true\n"), ["the final image runs as root: USER 0"]);
    assert!(found("dockerfile-runs-as-root", "FROM alpine AS base\nONBUILD USER root\nFROM base\nUSER app\nCMD app\n").is_empty());
}

#[test]
fn a_user_read_from_a_variable_is_compared_without_its_group() {
    assert_eq!(found("dockerfile-runs-as-root", "FROM alpine:3.20\nARG ACCOUNT=root:root\nUSER $ACCOUNT\nCMD id\n"), ["the final image runs as root: USER root"]);
    assert!(found("dockerfile-runs-as-root", "FROM alpine:3.20\nARG ACCOUNT=1000:0\nUSER $ACCOUNT\nCMD id\n").is_empty());
}

#[test]
fn a_fallback_that_stands_in_for_an_unset_variable_is_read_as_the_value() {
    assert_eq!(found("dockerfile-runs-as-root", "FROM alpine:3.20\nUSER ${RUNNER:-root}\nCMD id\n"), ["the final image runs as root: USER root"]);
    assert!(found("dockerfile-runs-as-root", "FROM alpine:3.20\nUSER $RUNNER\nCMD id\n").is_empty());
    assert_eq!(found("dockerfile-mutable-base-image", "FROM ${BASE:-alpine}\n").len(), 1);
    assert!(found("dockerfile-mutable-base-image", "ARG BASE\nFROM $BASE\n").is_empty());
}

#[test]
fn an_env_key_named_by_a_variable_is_read_before_it_is_checked() {
    let findings = found("dockerfile-credential-build-variable", "FROM node:20\nENV SELECTED=NPM_TOKEN\nENV ${SELECTED}=demo\nENV ${SELECTED}=again\n");
    assert_eq!(findings, ["ENV NPM_TOKEN keeps a credential in the image's environment"]);
}

#[test]
fn a_heredoc_never_closed_is_noted_as_a_reading_left_incomplete() {
    take_unread();
    found("dockerfile-runs-as-root", "FROM scratch\nRUN <<EOF\nARG DB_PASSWORD=demo\nCMD id\n");
    let unread = take_unread();
    assert_eq!(unread.len(), 1);
    assert!(unread[0].starts_with("dockerfile: Dockerfile: line 2: "), "{unread:?}");
    found("dockerfile-runs-as-root", "FROM scratch\nRUN <<EOF\nbody\nEOF\nFROBNICATE\n");
    assert!(take_unread().is_empty());
}

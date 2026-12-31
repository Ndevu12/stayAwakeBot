//! A workflow's weak settings are each found once where they are, and a workflow that closes them
//! is left alone.

mod support {
    pub mod memory_folder;
}

use saw_detect::matchers::Matcher;
use saw_detect::matchers::workflow::WorkflowMatcher;
use saw_detect::signatures::{Signature, load_signatures};
use support::memory_folder::folder;

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

/// Gives each finding of one signature in a workflow file, as its evidence and line.
fn found(signature_id: &str, workflow: &str) -> Vec<(String, Option<u64>)> {
    let every: Vec<Signature> = load_signatures(None).expect("the packaged signatures load").every_signature().into_iter().cloned().collect();
    let workflow_signatures: Vec<Signature> = every.into_iter().filter(|signature| signature.matcher() == "workflow-yaml").collect();
    let files = folder(&[(".github/workflows/ci.yml", workflow)]);
    let findings = WorkflowMatcher.scan(&files, &workflow_signatures).expect("the scan runs");
    findings
        .into_iter()
        .filter(|matched| matched.finding.signature_id == signature_id)
        .map(|matched| (matched.finding.evidence.map(|evidence| evidence.with_surrogates_replaced()).unwrap_or_default(), matched.finding.line))
        .collect()
}

/// Gives a workflow on `trigger` whose one job runs these steps.
fn job(trigger: &str, steps: &str) -> String {
    format!("on: {trigger}\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n{steps}")
}

#[test]
fn other_owners_actions_at_a_tag_are_one_finding_listing_five_and_how_many_more() {
    let steps: String = (1..=7).map(|n| format!("      - uses: owner{n}/tool@v{n}\n")).collect();
    let workflow = job("push", &format!("{steps}      - uses: owner1/tool@v1\n      - uses: docker://alpine:3.19\n"));
    let findings = found("workflow-unpinned-action", &workflow);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].0, "not pinned to a full commit: owner1/tool@v1, owner2/tool@v2, owner3/tool@v3, owner4/tool@v4, owner5/tool@v5 and 3 more");
    assert_eq!(findings[0].1, Some(8));
}

#[test]
fn a_reusable_workflow_at_a_branch_is_unpinned() {
    let workflow = "on: push\npermissions: {}\njobs:\n  call:\n    uses: owner/repo/.github/workflows/build.yml@main\n";
    assert_eq!(found("workflow-unpinned-action", workflow), [("not pinned to a full commit: owner/repo/.github/workflows/build.yml@main".to_string(), Some(5))]);
}

#[test]
fn a_full_commit_a_local_action_and_an_image_digest_are_pinned() {
    let digest = "a".repeat(64);
    let steps = format!("      - uses: owner/tool@{COMMIT}\n      - uses: ./.github/actions/local\n      - uses: docker://alpine@sha256:{digest}\n      - uses: actions/checkout@{COMMIT}\n");
    let workflow = job("push", &steps);
    assert!(found("workflow-unpinned-action", &workflow).is_empty());
    assert!(found("workflow-unpinned-github-action", &workflow).is_empty());
}

#[test]
fn githubs_own_actions_at_a_tag_are_their_own_finding() {
    let workflow = job("push", "      - uses: actions/checkout@v4\n      - uses: github/codeql-action/init@v3\n      - uses: owner/tool@v1\n");
    assert_eq!(found("workflow-unpinned-github-action", &workflow), [("not pinned to a full commit: actions/checkout@v4, github/codeql-action/init@v3".to_string(), Some(8))]);
    assert_eq!(found("workflow-unpinned-action", &workflow).len(), 1);
}

#[test]
fn a_login_to_githubs_registry_with_a_personal_token_is_found_by_its_secret_name() {
    let login = "      - name: Log in\n        uses: docker/login-action@v3\n        with:\n          registry: ghcr.io\n          username: me\n          password: ${{ secrets.GHCR_PAT }}\n";
    let findings = found("workflow-registry-personal-token", &job("push", login));
    assert_eq!(findings, [("job 'build', step 'Log in': logs in to ghcr.io with secrets.GHCR_PAT".to_string(), Some(13))]);
}

#[test]
fn a_registry_named_through_env_is_read_from_env() {
    let workflow = format!("env:\n  REGISTRY: ghcr.io\n{}", job("push", "      - uses: docker/login-action@v3\n        with:\n          registry: ${{ env.REGISTRY }}\n          password: ${{ secrets.PAT }}\n"));
    assert_eq!(found("workflow-registry-personal-token", &workflow).len(), 1);
}

#[test]
fn a_login_with_the_built_in_token_or_to_another_registry_is_left_alone() {
    let builtin = "      - uses: docker/login-action@v3\n        with:\n          registry: ghcr.io\n          password: ${{ secrets.GITHUB_TOKEN }}\n";
    let elsewhere = "      - uses: docker/login-action@v3\n        with:\n          registry: docker.io\n          password: ${{ secrets.DOCKERHUB_TOKEN }}\n";
    assert!(found("workflow-registry-personal-token", &job("push", builtin)).is_empty());
    assert!(found("workflow-registry-personal-token", &job("push", elsewhere)).is_empty());
}

#[test]
fn setup_java_given_a_secrets_value_is_found_and_never_shows_the_value() {
    let setup = "      - uses: actions/setup-java@v4\n        with:\n          server-id: central\n          server-password: ${{ secrets.MAVEN_PASSWORD }}\n";
    let findings = found("workflow-setup-java-secret-value", &job("push", setup));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].1, Some(11));
    assert!(findings[0].0.contains("server-password is given the value of secrets.MAVEN_PASSWORD"));
    assert!(!findings[0].0.contains("${{"));
}

#[test]
fn setup_java_given_an_environment_variables_name_is_left_alone() {
    let setup = "      - uses: actions/setup-java@v4\n        with:\n          server-password: MAVEN_PASSWORD\n          gpg-passphrase: GPG_PASSPHRASE\n";
    assert!(found("workflow-setup-java-secret-value", &job("push", setup)).is_empty());
}

#[test]
fn a_checkout_keeping_its_token_in_a_workflow_outsiders_start_is_found() {
    for trigger in ["pull_request_target", "workflow_run", "issue_comment"] {
        let findings = found("workflow-checkout-keeps-token", &job(trigger, "      - uses: actions/checkout@v4\n"));
        assert_eq!(findings, [(format!("job 'build', step 'actions/checkout@v4': keeps its token on {trigger} (no persist-credentials: false)"), Some(8))]);
    }
}

#[test]
fn a_checkout_that_drops_its_token_or_runs_on_another_trigger_is_left_alone() {
    let dropped = "      - uses: actions/checkout@v4\n        with:\n          persist-credentials: false\n";
    assert!(found("workflow-checkout-keeps-token", &job("pull_request_target", dropped)).is_empty());
    assert!(found("workflow-checkout-keeps-token", &job("pull_request", "      - uses: actions/checkout@v4\n")).is_empty());
}

#[test]
fn a_workflow_without_permissions_is_one_finding_naming_its_jobs() {
    let workflow = "on: push\njobs:\n  build:\n    runs-on: x\n  test:\n    runs-on: x\n  lint:\n    runs-on: x\n    permissions:\n      contents: read\n";
    assert_eq!(found("workflow-no-permissions", workflow), [("no top-level permissions, and jobs without their own: build, test".to_string(), Some(3))]);
}

#[test]
fn a_top_level_permissions_block_or_one_on_every_job_is_left_alone() {
    assert!(found("workflow-no-permissions", "on: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: x\n").is_empty());
    assert!(found("workflow-no-permissions", "on: push\njobs:\n  build:\n    runs-on: x\n    permissions: {}\n").is_empty());
}

#[test]
fn pushing_an_image_from_a_pull_request_is_found() {
    let action = "      - name: Build\n        uses: docker/build-push-action@v6\n        with:\n          push: true\n";
    assert_eq!(found("workflow-publishes-from-pull-request", &job("pull_request", action)), [("job 'build', step 'Build': builds and pushes an image on pull_request".to_string(), Some(9))]);
    let command = "      - run: |\n          docker build -t img .\n          docker push img\n";
    assert_eq!(found("workflow-publishes-from-pull-request", &job("[push, pull_request_target]", command)).len(), 1);
}

#[test]
fn a_push_kept_off_pull_requests_by_a_condition_an_expression_or_its_trigger_is_left_alone() {
    let step_guard = "      - if: github.event_name == 'push'\n        run: docker push img\n";
    let job_guard = "on: pull_request\npermissions: {}\njobs:\n  build:\n    if: startsWith(github.ref, 'refs/tags/')\n    runs-on: x\n    steps:\n      - run: docker push img\n";
    let expression = "      - uses: docker/build-push-action@v6\n        with:\n          push: ${{ github.event_name != 'pull_request' }}\n";
    assert!(found("workflow-publishes-from-pull-request", &job("pull_request", step_guard)).is_empty());
    assert!(found("workflow-publishes-from-pull-request", job_guard).is_empty());
    assert!(found("workflow-publishes-from-pull-request", &job("pull_request", expression)).is_empty());
    assert!(found("workflow-publishes-from-pull-request", &job("push", "      - run: docker push img\n")).is_empty());
}

#[test]
fn a_push_to_a_registry_on_the_runner_itself_is_left_alone() {
    let command = "      - run: docker push localhost:5000/img:test\n";
    let action = "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: localhost:5000/img:test\n";
    assert!(found("workflow-publishes-from-pull-request", &job("pull_request", command)).is_empty());
    assert!(found("workflow-publishes-from-pull-request", &job("pull_request", action)).is_empty());
    let both = "      - run: |\n          docker push localhost:5000/img\n          docker push ghcr.io/me/img\n";
    assert_eq!(found("workflow-publishes-from-pull-request", &job("pull_request", both))[0].1, Some(10));
}

#[test]
fn a_secret_passed_as_a_build_argument_is_found_by_its_argument_and_secret_names() {
    let action = "      - uses: docker/build-push-action@v6\n        with:\n          build-args: |\n            VERSION=1\n            NPM_TOKEN=${{ secrets.NPM_TOKEN }}\n";
    let findings = found("workflow-secret-build-argument", &job("push", action));
    assert_eq!(findings, [("job 'build', step 'docker/build-push-action@v6': build argument NPM_TOKEN is given secrets.NPM_TOKEN".to_string(), Some(12))]);
    let command = "      - run: docker buildx build --build-arg \"KEY=${{ secrets.API_KEY }}\" --build-arg MODE=prod .\n";
    let findings = found("workflow-secret-build-argument", &job("push", command));
    assert_eq!(findings.len(), 1);
    assert!(findings[0].0.ends_with("build argument KEY is given secrets.API_KEY"));
}

#[test]
fn a_build_secret_or_a_build_argument_without_a_secret_is_left_alone() {
    let action = "      - uses: docker/build-push-action@v6\n        with:\n          build-args: VERSION=1\n          secrets: |\n            NPM_TOKEN=${{ secrets.NPM_TOKEN }}\n";
    let command = "      - run: docker build --secret id=key,env=KEY --build-arg MODE=prod .\n        env:\n          KEY: ${{ secrets.API_KEY }}\n";
    assert!(found("workflow-secret-build-argument", &job("push", action)).is_empty());
    assert!(found("workflow-secret-build-argument", &job("push", command)).is_empty());
}

//! What saw says when a push or a pull request was refused, by the refusal's reason code.

/// The step that lets a push through GitHub's email privacy, as one literal.
macro_rules! noreply_next_step {
    () => {
        "commit with your GitHub noreply address: `git config --global user.email <id>+<login>@users.noreply.github.com`, then run this again"
    };
}
pub(crate) use noreply_next_step;

/// The step that lets a push through GitHub's email privacy.
pub const NOREPLY_NEXT_STEP: &str = noreply_next_step!();

/// Say why a pushed branch has no pull request.
pub fn pr_refusal_message(reason: Option<&str>, fallback: &str) -> String {
    if reason == Some("actions-may-not-open-pull-requests") {
        return "branch pushed, but this repository does not let GitHub Actions open pull requests — turn on “Allow GitHub Actions to create and approve pull requests” in its Actions settings".into();
    }
    fallback.into()
}

/// Say what to do about a refused push.
pub fn push_failure_message(reason: &str) -> String {
    match reason {
        "workflow_scope" => "rejected: your sign-in cannot change workflow files — run `gh auth refresh -h github.com -s repo,workflow` or `saw auth app register`".into(),
        "signed_commits" => "rejected: branch requires signed commits — re-sign the branch, then retry".into(),
        "private_email" => format!("rejected: GitHub keeps your email address private — {NOREPLY_NEXT_STEP}"),
        "occupied" => "rejected by repository policy: the branch is taken or the update is not a fast-forward — this is not an access problem".into(),
        "forbidden" => "rejected: no Contents write access to this repository".into(),
        "network" => "rejected: network/TLS failure talking to GitHub".into(),
        "auth" => "rejected: GitHub did not accept your sign-in — sign in again".into(),
        _ => "rejected: push failed (see git stderr)".into(),
    }
}

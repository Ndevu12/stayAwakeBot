//! Writes the finding for a github.com token cached in the platform's credential store: whether git
//! reads it, what else can sign in, and the steps that remove it.

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

use super::helpers::{credential_helper_origins, gh_configured, https_token_status, system_default_helper_origin};
use super::{with_reference, CredentialHost, KeychainStore};
use crate::host::models::HygieneIssue;

/// The most characters of a settings file's path the command names.
const SHOWN_ORIGIN_CHARACTERS: usize = 200;

/// Tell whether a private SSH key exists in `~/.ssh`: an `id_*` file that is not a `.pub`. Takes
/// what the check looks at. Returns the answer.
pub fn ssh_key_present(host: &CredentialHost) -> bool {
    let Ok(entries) = std::fs::read_dir(host.env.home().join(".ssh")) else { return false };
    entries.flatten().any(|entry| {
        let name = entry.file_name().to_string_lossy().into_owned();
        entry.path().is_file() && name.starts_with("id_") && !name.ends_with(".pub")
    })
}

fn served_sentence(served: Option<bool>, ssh: bool, gh: bool) -> String {
    let alternates: Vec<&str> = [("an SSH key", ssh), ("the gh CLI", gh)].iter().filter(|(_, present)| *present).map(|(name, _)| *name).collect();
    match served {
        Some(true) => "Git is configured to read it: HTTPS auth is IN USE — deleting it logs you out.".to_string(),
        Some(false) if alternates.is_empty() => {
            "Git does not read it, so it looks unused. Confirm you do not rely on HTTPS auth before removing it.".to_string()
        }
        Some(false) => format!(
            "Git does not read it, so it looks unused. This machine also has {}, but confirm you do not use HTTPS \
             auth before removing it.",
            alternates.join(" and ")
        ),
        None => "Could not tell whether HTTPS auth is in use — verify before changing anything.".to_string(),
    }
}

fn removal_command(store: &KeychainStore, system_origin: Option<&str>) -> String {
    let reset = system_origin
        .map(|origin| {
            format!(
                "git config --global --add credential.helper \"\"   # reset the read-only system default ({})\n",
                plain(&SurrogateText::from(origin), SHOWN_ORIGIN_CHARACTERS)
            )
        })
        .unwrap_or_default();
    format!(
        "ssh -T git@github.com   # STEP 1: confirm an ALTERNATE path authenticates — STOP if it doesn't\n\
         git config --show-origin --get-all credential.helper   # find the REAL source\n\
         {reset}{}\n\
         printf 'protocol=https\\nhost=github.com\\n\\n' | GIT_TERMINAL_PROMPT=0 GIT_ASKPASS= GCM_INTERACTIVE=never git credential fill   \
         # if this prints 'could not read Username', no credential is cached any more",
        store.delete_command
    )
}

/// Build the info-level finding for a github.com token cached in a store. Takes what the check
/// looks at and the store. Returns the finding, with a removal command for a token git is not known
/// to read.
pub fn keychain_finding(host: &CredentialHost, store: &KeychainStore) -> HygieneIssue {
    let origins = credential_helper_origins(host);
    let served = https_token_status(host, store);
    let ssh = ssh_key_present(host);
    let gh = gh_configured(&origins);
    let system_origin = system_default_helper_origin(&origins);
    let detail = [
        format!(
            "A github.com token is cached in {} — normal, not a misconfiguration. What matters is its lifetime and scope.",
            store.name
        ),
        served_sentence(served, ssh, gh),
        format!("The git-HTTPS entry in {} only — your gh CLI token and SSH keys are separate.", store.name),
    ]
    .join(" ");
    let (remediation, command) = if served == Some(true) {
        (
            "Do not delete it — that logs you out. Harden in place: short-lived and least-scope. To retire HTTPS, \
             set up SSH first, verify it works, then remove."
                .to_string(),
            None,
        )
    } else {
        (
            "Only if you don't rely on HTTPS auth: remove the cached token the VERIFIED way. First confirm an \
             alternate path (SSH / gh) actually authenticates, then resolve the real config source (an inherited \
             system default needs `--add credential.helper \"\"`, not a no-op `--unset`), delete, and re-probe to \
             confirm caching stopped. Full walkthrough in the details link."
                .to_string(),
            Some(removal_command(store, system_origin.as_deref())),
        )
    };
    let mut issue = with_reference(HygieneIssue::new(
        "cached-github-keychain",
        "info",
        &format!("GitHub token cached in {} — review its lifetime/scope", store.name),
        &detail,
        &remediation,
    ));
    issue.command = command.map(SurrogateText::from);
    issue
}

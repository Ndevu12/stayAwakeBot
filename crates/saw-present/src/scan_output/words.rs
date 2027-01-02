//! What a finding is, in the words saw shows a person.

use saw_model::signature_words::SignatureWords;

/// Name what a finding is. Takes the signatures' words, the finding's signature and category.
/// Returns the signature's words, or the category's when the signature has none.
pub fn what_it_is<'w>(words: &'w SignatureWords, signature_id: &str, category: &str) -> &'w str {
    match words.shown_as.get(signature_id).filter(|shown| !shown.is_empty()) {
        Some(shown) => shown,
        None => of_category(category),
    }
}

/// Say what a finding is, for a report. Takes the signatures' words, the finding's signature,
/// category and description. Returns the description saw wrote for this finding, or the finding's
/// words when it carries only its signature's own description.
pub fn described<'w>(words: &'w SignatureWords, signature_id: &str, category: &str, description: &'w str) -> &'w str {
    if !description.is_empty() && words.descriptions.get(signature_id).map(String::as_str) != Some(description) {
        return description;
    }
    what_it_is(words, signature_id, category)
}

fn of_category(category: &str) -> &'static str {
    match category {
        "agent-autorun" => "an AI-assistant hook that runs a command",
        "camouflage" => "content disguised to hide an infection",
        "committed-secret" => "a credential committed to the repository",
        "code-loader" => "hidden code that loads and runs a payload",
        "container-hardening" => "a container setting that gives it more power than it needs",
        "destructive" => "code that deletes your files",
        "evil-merge" => "a merge commit that adds code of its own",
        "exfil" => "a trace of a known worm",
        "fake-font" => "a payload disguised as a font or image",
        "git-exec" => "a command git runs for this repository",
        "git-marker" => "entries a worm adds to .gitignore",
        "git-objects" => "a forged object in the repository's store",
        "image-secret" => "a credential kept in a container image",
        "logged-secret" => "code that writes a credential to a log",
        "push-tooling" => "a file a worm uses to push itself",
        "npm-lifecycle" => "an install script that runs code",
        "remediation-residue" => "files an earlier cleanup left behind",
        "runner-persistence" => "a self-hosted CI runner registration",
        "supply-chain-dep" => "a known-malicious package",
        "supply-chain-vuln" => "a dependency with a known vulnerability",
        "symlink-escape" => "a link that points outside the repository",
        "symlink-write-redirect" => "a link that points at a sensitive file",
        "test-marker" => "saw's harmless test marker",
        "vscode-autorun" => "an editor task that runs when the folder opens",
        "workflow-autorun" => "a CI workflow that can run untrusted code",
        _ => "a sign of infection",
    }
}

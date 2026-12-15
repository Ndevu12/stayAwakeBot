//! Where a planted symlink redirects a write: the files and folders a write into runs code or
//! exposes a credential, and the parts of a repository git runs code from.

use std::path::{MAIN_SEPARATOR, Path};
use std::sync::LazyLock;

use saw_platform::files::path_text;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::{Pattern, PatternError};

/// The words a finding uses for the parts of a repository git runs code from.
pub const CONTROL_EXEC_LABEL: &str = "git's own hooks and settings";

const CONTROL_SUFFIX: &str = ".git";
const NESTED_CONTROL: [&str; 2] = ["modules", "worktrees"];
const EXEC_TREE: &str = "hooks";
const EXEC_FILES: [&str; 2] = ["config", "config.worktree"];

const WRITE_SINKS: [(&str, &str); 15] = [
    (r"(?:^|/)\.ssh(?:/|$)", "SSH keys/config (~/.ssh)"),
    (
        r"(?:^|/)\.(?:bashrc|bash_profile|bash_login|bash_aliases|zshrc|zprofile|zshenv|zlogin|profile|kshrc|cshrc|tcshrc)$",
        "shell startup file",
    ),
    (r"(?:^|/)\.config/fish/(?:config\.fish$|conf\.d(?:/|$))", "fish startup file"),
    (r"(?:^|/)\.gitconfig$|(?:^|/)\.config/git/config$", "git config (exec-on-git-op)"),
    (r"(?:^|/)\.aws(?:/|$)|(?:^|/)\.config/gcloud(?:/|$)|(?:^|/)\.kube/config$|(?:^|/)\.azure(?:/|$)", "cloud credential"),
    (r"(?:^|/)\.(?:netrc|pypirc|terraformrc)$|(?:^|/)\.gem/credentials$", "service credential"),
    (r"(?:^|/)\.gnupg(?:/|$)", "GPG keyring"),
    (
        concat!(
            r"(?:^|/)Library/Launch(?:Agents|Daemons)(?:/|$)|(?:^|/)\.config/(?:systemd|autostart)(?:/|$)",
            r"|(?:^|/)\.local/share/systemd/user(?:/|$)|/etc/systemd/system",
            r"(?:/|$)|/etc/profile\.d(?:/|$)",
            r"|/etc/cron\.(?:d|daily|hourly|weekly|monthly)(?:/|$)|/var/spool/cron(?:/|$)|(?:^|/)\.crontab$",
        ),
        "startup/persistence",
    ),
    (r"(?:^|/)\.local/bin(?:/|$)|(?:^|/)\.cargo/bin(?:/|$)|(?:^|/)\.deno/bin(?:/|$)|(?:^|/)\.bun/bin(?:/|$)", "PATH executable dir"),
    (r"^(?:(?:/Users|/home)/[^/]{1,64}|/root)/\.[^/]{1,64}/(?:bin|sbin|shims)(?:/|$)", "PATH executable dir"),
    (
        r"^(?:(?:/Users|/home)/[^/]{1,64}|/root)/\.[^/]{1,64}/(?:versions|installs|candidates)/(?:[^/]{1,64}/){1,3}(?:bin|shims)(?:/|$)",
        "PATH executable dir",
    ),
    (r"(?:^|/)(?:site|dist)-packages/[^/]{1,255}\.pth$|(?:^|/)(?:site|user)customize\.py$", "Python startup hook (exec-on-start)"),
    (
        concat!(
            r"(?:^|/)\.(?:vimrc|gvimrc|ideavimrc)$|(?:^|/)\.vim(?:/|$)|(?:^|/)\.config/nvim(?:/|$)",
            r"|(?:^|/)\.emacs$|(?:^|/)\.emacs\.d(?:/|$)|(?:^|/)\.config/emacs(?:/|$)|(?:^|/)\.config/Code/User(?:/|$)",
        ),
        "editor startup (exec-on-launch)",
    ),
    (r"(?:^|/)\.ipython(?:/|$)|(?:^|/)\.jupyter(?:/|$)", "REPL/notebook startup"),
    (r"(?:^|/)\.(?:gdbinit|lldbinit)$|(?:^|/)\.tmux\.conf$|(?:^|/)\.Rprofile$", "tool startup (exec-on-launch)"),
];

static COMPILED_SINKS: LazyLock<Result<Vec<(Pattern, &'static str)>, PatternError>> =
    LazyLock::new(|| WRITE_SINKS.iter().map(|(pattern, label)| Ok((Pattern::ignoring_case(pattern)?, *label))).collect());

/// Name the sensitive place a link's target writes into. Takes the target the link names and the
/// path it resolves to. Returns the label of the first place either names, None for neither, or why
/// a search stopped.
pub fn sink_label(raw_target: &str, resolved: &str) -> Result<Option<&'static str>, PatternError> {
    for (pattern, label) in COMPILED_SINKS.as_ref().map_err(Clone::clone)? {
        if pattern.is_match(raw_target)? || pattern.is_match(resolved)? {
            return Ok(Some(label));
        }
    }
    Ok(None)
}

/// Name the sensitive place a link's target or resolved path writes into, one character per byte
/// that is not UTF-8.
pub fn link_sink_label(raw_target: &Path, resolved: &Path) -> Result<Option<&'static str>, PatternError> {
    sink_label(&path_text(raw_target).with_surrogates_replaced(), &path_text(resolved).with_surrogates_replaced())
}

/// Tell whether the path components after a control folder reach what git runs code from. Takes
/// the components. Returns true for the folder itself, its hooks, its settings, or the same inside
/// a nested one.
fn reaches_exec(rest: &[&str]) -> bool {
    let Some(first) = rest.first() else { return true };
    let head = first.to_lowercase();
    if head == EXEC_TREE || (rest.len() == 1 && EXEC_FILES.contains(&head.as_str())) {
        return true;
    }
    NESTED_CONTROL.contains(&head.as_str()) && (1..=rest.len()).any(|from| reaches_exec(&rest[from..]))
}

/// Tell whether a link lands where git runs code from. Takes where it lands and the paths the
/// repository itself names for its hooks and settings, each as main holds it, a lone surrogate
/// matching only itself. Returns the answer.
pub fn control_exec_sink(landing: &SurrogateText, known: &[SurrogateText]) -> bool {
    let folded = landing.view().lowercase();
    for named in known {
        let lowered = named.view().lowercase();
        let inside: Vec<u32> = lowered.view().points().chain([u32::from(MAIN_SEPARATOR)]).collect();
        if folded.view().points().eq(lowered.view().points()) || folded.view().starts_with(SurrogateText::from_code_points(inside).view()) {
            return true;
        }
    }
    let slashed = landing.with_surrogates_replaced().replace(MAIN_SEPARATOR, "/");
    let parts: Vec<&str> = slashed.split('/').collect();
    parts.iter().enumerate().any(|(at, part)| part.to_lowercase().ends_with(CONTROL_SUFFIX) && reaches_exec(&parts[at + 1..]))
}

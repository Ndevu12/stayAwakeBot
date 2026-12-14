//! The lines a hook script is put together from, the current ones and those an earlier saw wrote.

pub(super) const INPUT_GUARD: &str = "[ -e /dev/fd/0 ] || [ ! -d /dev/fd ] || exec </dev/null\n";

pub(super) const SET_PATH_TO_ITS_ABSOLUTE_FOLDERS: &str = concat!(
    "_saw_given_path=\"$PATH\"; _saw_path=; _saw_ifs=\"$IFS\"\n",
    "set -f; IFS=:\n",
    "for _saw_dir in $PATH; do case \"$_saw_dir\" in /*) _saw_path=\"${_saw_path:+$_saw_path:}$_saw_dir\";; esac; done\n",
    "IFS=\"$_saw_ifs\"; set +f\n",
    "PATH=\"${_saw_path:-/usr/bin:/bin}\"; export PATH\n",
);

pub(super) const RUN_OWN_HOOK_WITH_THE_GIVEN_PATH: &str = "PATH=\"$_saw_given_path\" \"$_local\" \"$@\"";
pub(super) const RUN_OWN_HOOK_AS_EARLIER: &str = "\"$_local\" \"$@\"";

pub(super) const LFS_MISSING: &str =
    "This repository uses Git LFS, but git-lfs was not found on your path. Install Git LFS, then push again.";
pub(super) const LFS_MISSING_WITHOUT_INSTALL_ADVICE: &str =
    "This repository uses Git LFS, but git-lfs was not found on your path.";

pub(super) const FEED_PAIRS: &str = "_feed() { [ -z \"$_pairs\" ] || printf '%s\\n' \"$_pairs\"; }\n";

/// Write the lines that hand the pushed refs to the person's own hook, or else to Git LFS. Takes what
/// to say when Git LFS is missing and how the person's own hook is run. Returns the lines.
pub(super) fn chain(lfs_missing: &str, run_own_hook: &str) -> String {
    [
        "_feed() { [ -z \"$_refs\" ] || printf '%s\\n' \"$_refs\"; }\n".to_string(),
        "_chain() {\n".to_string(),
        format!("if [ -x \"$_local\" ]; then {run_own_hook}; return $?; fi\n"),
        "git config --local --get lfs.repositoryformatversion >/dev/null 2>&1 || { cat >/dev/null; return 0; }\n"
            .to_string(),
        format!("command -v git-lfs >/dev/null 2>&1 || {{ echo \"{lfs_missing}\" >&2; return 2; }}\n"),
        "git lfs pre-push \"$@\"\n".to_string(),
        "}\n".to_string(),
    ]
    .concat()
}

/// Write the lines that read a hook's input into a shell variable. Takes the variable's name and
/// whether the lines first make sure the script never waits when git gave it no input. Returns them.
pub(super) fn read_input(name: &str, guarded: bool) -> String {
    let guard = if guarded { INPUT_GUARD } else { "" };
    format!("{guard}{name}=\"$(cat)\"\n")
}

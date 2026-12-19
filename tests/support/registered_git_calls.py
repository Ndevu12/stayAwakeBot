"""The git calls the rebuild makes, each with sample values, and how it refuses any other."""

REGISTERED = {
    "UNTRUSTED": [
        ["cat-file", "blob", "0123456789abcdef0123456789abcdef01234567"],
        ["cat-file", "--batch"],
        ["cat-file", "--batch-check"],
        ["cat-file", "--batch-check=%(objectname)"],
        ["cat-file", "--batch-all-objects", "--batch"],
        ["cat-file", "--batch-all-objects", "--batch-check=%(objectsize:disk)"],
        ["rev-parse", "--is-inside-work-tree", "--is-inside-git-dir", "--is-bare-repository"],
        ["rev-parse", "--is-bare-repository"],
        ["rev-parse", "--is-bare-repository", "--show-toplevel"],
        ["rev-parse", "--git-path", "hooks"],
        ["rev-parse", "--path-format=absolute", "--git-common-dir"],
        ["rev-parse", "--is-inside-work-tree"],
        ["rev-parse", "--show-toplevel"],
        ["rev-parse", "--show-object-format"],
        ["rev-parse", "--verify", "HEAD"],
        ["show", "-s", "--format=%an%x09%ae%x09%cI%x09%s", "0123456789abcdef0123456789abcdef01234567", "--"],
        ["hash-object", "--no-filters", "--stdin"],
        ["config", "--type=bool", "--get", "core.fileMode"],
        ["config", "--get", "--type=bool", "core.ignorecase"],
        ["config", "--list", "--show-origin", "--show-scope", "-z"],
        ["config", "--list", "--show-scope", "-z"],
        ["config", "--list", "--show-scope", "--name-only", "-z"],
        ["config", "--type=path", "--show-scope", "-z", "--get-all", "core.hookspath"],
        ["config", "--type=path", "--get-all", "core.hookspath"],
        ["config", "--get-regexp", "--", "^credential"],
        ["config", "--get", "core.hooksPath"],
        ["rev-parse", "--path-format=absolute", "--absolute-git-dir"],
        ["config", "--type=bool", "--get", "commit.gpgsign"],
        ["config", "--type=bool", "--get", "submodule.recurse"],
        ["config", "--global", "--includes", "--type=bool", "--get", "commit.gpgsign"],
        ["config", "--list", "-z"],
        ["config", "--get", "init.templateDir"],
        ["config", "--type=bool", "--get", "maintenance.prefetch.enabled"],
        ["rev-parse", "--is-inside-git-dir"],
        ["remote", "get-url", "origin"],
        ["ls-files", "-z"],
        ["ls-files", "--stage", "-z"],
        ["config", "--get", "--", "alias.needle"],
        ["rev-parse", "--path-format=absolute", "--absolute-git-dir", "--git-common-dir", "--is-inside-work-tree",
         "--show-object-format", "--git-path", "index", "--git-path", "objects"],
        ["rev-parse", "--path-format=absolute", "--absolute-git-dir", "--git-common-dir", "--is-inside-work-tree",
         "--show-object-format", "--git-path", "index", "--git-path", "objects", "--show-toplevel", "--show-prefix"],
        ["rev-parse", "--show-toplevel", "--show-prefix"],
        ["symbolic-ref", "--short", "-q", "HEAD"],
        ["for-each-ref", "--format=%(push:remotename)", "--", "refs/heads/needle"],
        ["for-each-ref", "--format=%(upstream:remotename)", "--", "refs/heads/needle"],
        ["remote", "get-url", "--push", "--all", "--", "needle"],
        ["ls-remote", "--get-url", "--", "needle"],
        ["ls-tree", "-z", "--full-tree", "HEAD", "--"],
        ["ls-tree", "-z", "--full-tree", "-d", "HEAD", "--"],
        ["ls-tree", "-z", "--full-tree", "-r", "HEAD", "--"],
        ["ls-tree", "-z", "--full-tree", "-r", "-t", "HEAD", "--"],
        ["ls-tree", "-r", "-z", "--name-only", "--full-tree", "HEAD", "--"],
        ["ls-tree", "-r", "-z", "--full-tree", "HEAD", "--"],
        ["log", "HEAD", "--root", "-m", "--no-renames", "--format=", "--raw", "-z", "--no-abbrev", "--"],
        ["log", "--merges", "--branches", "--tags", "--remotes", "--diff-merges=first-parent", "--name-only", "--format=%x01%H"],
        ["rev-list", "--parents", "-n", "1", "0123456789abcdef0123456789abcdef01234567", "--"],
        ["rev-list", "--max-count=1", "--all"],
        ["rev-list", "-g", "refs/stash", "--"],
        ["rev-list", "--count", "HEAD", "--"],
        ["rev-list", "--all", "--format=%T"],
        ["rev-list", "--stdin", "--format=%T"],
        ["diff", "--name-only", "-z", "--diff-filter=AM", "0123456789abcdef0123456789abcdef01234567", "0123456789abcdef0123456789abcdef01234567", "--"],
        ["diff", "--unified=0", "--no-color", "0123456789abcdef0123456789abcdef01234567", "0123456789abcdef0123456789abcdef01234567", "--"],
        ["merge-file", "--diff3", "-p", "--object-id", "--", "0123456789abcdef0123456789abcdef01234567", "0123456789abcdef0123456789abcdef01234567", "0123456789abcdef0123456789abcdef01234567"],
        ["log", "--no-merges", "--branches", "--tags", "--remotes", "--root", "--no-renames", "--format=%x01%H", "--raw", "-z", "--no-abbrev"],
        ["merge-base", "--octopus", "0123456789abcdef0123456789abcdef01234567"],
        ["for-each-ref", "--format=%(refname)"],
        ["for-each-ref", "--format=%(refname)", "--", "refs/heads/"],
        ["for-each-ref", "--format=%(refname)%00%(objectname)%00%(symref)", "--", "refs/heads/"],
        ["for-each-ref", "--contains=HEAD", "--format=%(refname)%00%(objectname)%00%(symref)", "--", "refs/heads/"],
        ["worktree", "list", "--porcelain"],
        ["-c", "core.commitGraph=false", "rev-parse", "--is-shallow-repository", "--is-bare-repository"],
        ["-c", "core.commitGraph=false", "show", "-s", "--format=%H %cs", "0123456789abcdef0123456789abcdef01234567", "--"],
        ["-c", "core.commitGraph=false", "log", "--diff-merges=first-parent", "-s", "-n5", "-Sneedle", "--format=%H %cs", "HEAD", "--"],
        ["-c", "core.commitGraph=false", "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"],
        ["-c", "core.commitGraph=false", "log", "-1", "-s", "--format=%H %cs", "-L3,3:a.js", "HEAD", "--"],
        ["-c", "core.commitGraph=false", "log", "-1", "--format=%H %cs", "HEAD", "--"],
        ["-c", "core.commitGraph=false", "cat-file", "--batch"],
        ["rev-parse", "--show-toplevel", "--show-prefix", "--path-format=absolute", "--absolute-git-dir", "--git-common-dir",
         "--is-inside-work-tree", "--show-object-format"],
        ["rev-parse", "--path-format=absolute", "--absolute-git-dir", "--git-common-dir", "--is-inside-work-tree", "--show-object-format"],
        ["rev-parse", "--path-format=absolute", "--git-path", "index", "--git-path", "objects"],
        ["rev-parse", "--show-toplevel", "--path-format=absolute", "--absolute-git-dir"],
        ["rev-parse", "--git-common-dir"],
        ["for-each-ref", "--format=%(objectname) %(refname) %(symref)"],
        ["config", "--type=bool", "--get", "core.sparseCheckout"],
        ["ls-files", "-s", "-z"],
        ["config", "--local", "--null", "--get-regexp", r"^(remote|branch|pull|user)\."],
        ["config", "--null", "--get-regexp", '^branch\\..+\\.mergeoptions$|^pull\\.(twohead|octopus)$|^(merge\\.ff|merge\\.autostash|merge\\.conflictstyle|merge\\.log|merge\\.renames|merge\\.directoryrenames|rebase\\.autostash|rebase\\.updaterefs|rebase\\.rebasemerges|rebase\\.forkpoint|rebase\\.backend)$'],
        ["config", "--get", "core.excludesFile"],
        ["config", "--global", "--includes", "--list", "-z"],
        ["config", "--get", "--type=bool", "core.bare"],
        ["config", "--get", "core.worktree"],
        ["ls-files", "-z", "--others", "--exclude-standard"],
        ["ls-files", "-s", "-z", "--full-name", "--"],
        ["config", "--null", "--get-regexp", '^(pull|branch|rebase|merge)\\.|^submodule\\.recurse$'],
        ["config", "--get", "core.autocrlf"],
        ["config", "--get", "core.eol"],
        ["config", "--get", "core.safecrlf"],
        ["config", "--get", "core.checkroundtripencoding"],
        ["config", "--get", "core.attributesfile"],
        ["check-attr", "-z", "--stdin", "filter", "text", "eol", "crlf", "ident", "working-tree-encoding"],
    ],
    "SAW_OWNED": [
        ["init", "-q"],
        ["init", "--bare", "--quiet", "--object-format=sha1", "--template=", "--", "/saw/repo.git"],
        ["index-pack", "objects/pack/copy.pack"],
        ["-c", "merge.conflictStyle=merge", "merge-tree", "--write-tree", "-z", "0123456789abcdef0123456789abcdef01234567", "0123456789abcdef0123456789abcdef01234567"],
        ["rev-list", "--objects", "--no-object-names", "--stdin"],
        ["pack-objects", "--revs", "--local", "-q", "--", "/saw/repo.git"],
        ["symbolic-ref", "--", "HEAD", "needle"],
        ["symbolic-ref", "--", "refs/heads/", "needle"],
        ["update-ref", "--no-deref", "--", "HEAD", "0123456789abcdef0123456789abcdef01234567"],
        ["update-ref", "--stdin"],
        ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
        ["config", "core.bare", "false"],
        ["config", "--", "core.worktree", "/saw/repo.git"],
        ["config", "--", "core.hooksPath", "/saw/repo.git"],
        ["config", "core.precomposeUnicode", "false"],
        ["remote"],
        ["update-index", "-z", "--index-info"],
        ["checkout-index", "-a", "-f", "-u"],
        ["update-index", "-q", "--refresh"],
        ["add", "-A", "-f"],
        ["write-tree"],
        ["ls-files", "-s", "-z"],
        ["diff-tree", "-r", "-z", "--no-renames", "0123456789abcdef0123456789abcdef01234567", "0123456789abcdef0123456789abcdef01234567", "--"],
        ["for-each-ref", "--format=%(objectname) %(refname) %(symref)"],
        ["commit-tree", "-m", "files", "--", "0123456789abcdef0123456789abcdef01234567"],
        ["check-attr", "-z", "--stdin", "filter", "text", "eol", "crlf", "ident", "working-tree-encoding"],
        ["hash-object", "--path=needle", "--stdin"],
        ["read-tree", "--", "0123456789abcdef0123456789abcdef01234567"],
        ["checkout-index", "-f", "-z", "--temp", "--stdin"],
        ["ls-tree", "-r", "-z", "HEAD", "--"],
    ],
    "OPERATOR_PUSH": [
        ["clone", "--depth", "50", "--no-tags", "--config", "core.hooksPath=/dev/null", "--", "https://github.com/your-org/your-repo.git",
         "/saw/saw-run-abcdefgh/a-remote-scan/tmpabcdefgh/repo"],
    ],
    "OPERATOR_CONFIG": [
        ["config", "--global", "--list", "-z"],
        ["config", "--show-origin", "--show-scope", "-z", "--get-regexp", "--", "^credential"],
        ["var", "GIT_CONFIG_GLOBAL"],
        ["version"],
        ["config", "-z", "--includes", "--show-scope", "--get-all", "core.hooksPath"],
        ["config", "--includes", "--get", "--", "init.templateDir"],
        ["config", "--includes", "--get-all", "--", "core.hooksPath"],
        ["config", "--includes", "--type=bool", "--get", "--", "hook.post-checkout.enabled"],
        ["config", "-z", "--includes", "--show-scope", "--type=bool", "--get-all", "--", "hook.post-checkout.enabled"],
        ["config", "--global", "--get", "--", "init.templateDir"],
        ["config", "--global", "--", "init.templateDir", "/home/u/.config/saw/git-template"],
        ["config", "--global", "--replace-all", "--", "hook.post-checkout.command", "saw hook run post-checkout"],
        ["config", "--global", "--unset", "init.templateDir"],
        ["config", "--global", "--remove-section", "--", "hook.post-checkout"],
        ["config", "--null", "--get-regexp", '^branch\\..+\\.mergeoptions$|^pull\\.(twohead|octopus)$|^(merge\\.ff|merge\\.autostash|merge\\.conflictstyle|merge\\.log|merge\\.renames|merge\\.directoryrenames|rebase\\.autostash|rebase\\.updaterefs|rebase\\.rebasemerges|rebase\\.forkpoint|rebase\\.backend)$'],
        ["config", "--null", "--get-regexp", '^(pull|branch|rebase|merge)\\.|^submodule\\.recurse$'],
    ],
}
REBUILD_ONLY = {
    "UNTRUSTED": [
        ["cat-file", "--batch-all-objects", "--batch"],
        ["cat-file", "--batch-all-objects", "--batch-check=%(objectsize:disk)"],
        ["merge-file", "--diff3", "-p", "--object-id", "--", "0123456789abcdef0123456789abcdef01234567", "0123456789abcdef0123456789abcdef01234567", "0123456789abcdef0123456789abcdef01234567"],
        ["log", "--no-merges", "--branches", "--tags", "--remotes", "--root", "--no-renames", "--format=%x01%H", "--raw", "-z", "--no-abbrev"],
    ],
    "SAW_OWNED": [
        ["index-pack", "objects/pack/copy.pack"],
        ["-c", "merge.conflictStyle=merge", "merge-tree", "--write-tree", "-z", "0123456789abcdef0123456789abcdef01234567", "0123456789abcdef0123456789abcdef01234567"],
    ],
    "OPERATOR_CONFIG": [
        ["config", "--show-origin", "--show-scope", "-z", "--get-regexp", "--", "^credential"],
        ["var", "GIT_CONFIG_GLOBAL"],
    ],
}
NOT_REGISTERED = "not one of the git calls saw makes"
HARDENED_CONTEXTS = ("UNTRUSTED", "SAW_OWNED")
LAST_SHARED_SETTING = "fetch.recurseSubmodules=false"
MORE_SETTINGS = ("diff.submodule=short", "diff.ignoreSubmodules=dirty", "status.submoduleSummary=false",
                 "core.alternateRefsCommand=", "core.alternateRefsPrefixes=")
LAST_SHARED_DIFF_OPTION = "--no-ext-diff"
MORE_DIFF_OPTIONS = ("--submodule=short",)


def made_by_main() -> dict[str, list[list[str]]]:
    """Return the registered calls main also makes, by context."""
    return {context: [args for args in calls if args not in REBUILD_ONLY.get(context, [])] for context, calls in REGISTERED.items()}


def hardened_in_the_rebuild(context: str, argv: list[str]) -> list[str]:
    """Return main's arguments with the settings and diff options the rebuild adds for a call that reads a repository."""
    if context not in HARDENED_CONTEXTS:
        return list(argv)
    written = []
    for arg in argv:
        written.append(arg)
        if arg == LAST_SHARED_SETTING:
            written += [word for setting in MORE_SETTINGS for word in ("-c", setting)]
        elif arg == LAST_SHARED_DIFF_OPTION:
            written += MORE_DIFF_OPTIONS
    return written


def refused_in_the_rebuild(context: str, args: list[str]) -> str | None:
    """Return the rebuild's refusal of a git command that is not one of its calls, or None."""
    if list(args) in REGISTERED.get(context, []):
        return None
    return f"saw refused to run git {' '.join(args[:3])} as {context}: {NOT_REGISTERED}"

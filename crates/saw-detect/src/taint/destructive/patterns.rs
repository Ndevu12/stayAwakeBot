//! The patterns of a home-folder wipe: a reference to home, the recursive deletes and walks rooted
//! there, a `find` that removes only files of one name, deletes, overwrites and the amplifiers.

use std::sync::LazyLock;

use saw_utils::patterns::Pattern;

use crate::taint::text_places::Compiled;

/// A reference to the home folder.
pub(super) const HOME: &str = concat!(
    r"(?:\bos\.homedir\s*\(\)|(?<![\w.])homedir\s*\(\)",
    r#"|\bexpanduser\s*\(\s*['\"]~|\bPath\.home\s*\(\)"#,
    r"|\bprocess\.env\.(?:HOME|USERPROFILE|HOMEPATH)\b",
    r#"|\bprocess\.env\[\s*['\"](?:HOME|USERPROFILE|HOMEPATH)['\"]\s*\]"#,
    r"|\$env:(?:USERPROFILE|HOMEPATH|HOME)\b",
    r"|\$\{?HOME\}?|%USERPROFILE%|%HOMEPATH%",
    r#"|(?<![\w.~/])~(?=[/\s'\"]|$))"#
);
/// Up to eighty characters of the same statement, as few as needed.
// Main writes a recursive `rm` flag run as `-[a-z]*(?:rf|fr)[a-z]*\s+`, which tries every place
// `rf` can split the run under every space it gives back: cost that grows with the square of the
// text. The run before the spaces can only be the whole run, so checking that it holds `rf` or
// `fr` once, ahead, matches what main's matches and tries each space once.
pub(super) const WITHIN_STATEMENT: &str = r"[^;\n]{0,80}?";

pub(super) static HOME_ROOT: Compiled = LazyLock::new(|| Pattern::ignoring_case(HOME));
pub(super) static NAMED_INSIDE_HOME: Compiled = LazyLock::new(|| {
    Pattern::new(concat!(
        r#"(?:[\"'}]?[/\\]|[ \t]{0,4}/[ \t]{0,4}[\"'`]|[ \t]{0,4}\+[ \t]{0,4}[\"'`][/\\]"#,
        r#"|[ \t]{0,4},[ \t]{0,4}[\"'`])(\.?[A-Za-z0-9_@-][^\s'\"`,;()]{0,200})"#
    ))
});
pub(super) static TRAVERSAL: Compiled = LazyLock::new(|| Pattern::new(r"(?:^|[/\\])\.\.(?:[/\\]|$)"));
pub(super) static COMMENT_LINE: Compiled = LazyLock::new(|| Pattern::new(r"(?m)^[ \t]*#(?:[ \t#][^\n]{0,4000}|$)"));

pub(super) static ROOT_WIPE: Compiled = LazyLock::new(|| {
    Pattern::ignoring_case(concat!(
        r#"\brm\s+-(?=[a-z]*(?:rf|fr))[a-z]*\s+/(?:\s|$|['\"])"#,
        r#"|\brimraf\s*\(\s*['\"]/['\"]"#,
        r#"|\brmSync\s*\(\s*['\"]/['\"]"#
    ))
});
pub(super) static RECURSIVE_DELETE_HOME: Compiled = LazyLock::new(|| {
    Pattern::ignoring_case(
        &[
            r"(?:\brimraf\s*\(|\brm\s+-(?=[a-z]*(?:rf|fr))[a-z]*\s+",
            r"|(?:\brmdir|\brd|\bdel)\s+[^;\n]{0,24}?/s\b)",
            WITHIN_STATEMENT,
            HOME,
            r"|\bRemove-Item\b[^;\n]{0,120}?-Recurse[^;\n]{0,120}?",
            HOME,
            r"|\bRemove-Item\b[^;\n]{0,120}?",
            HOME,
            r"[^;\n]{0,120}?-Recurse",
        ]
        .concat(),
    )
});
pub(super) static RMSYNC_RECURSIVE_HOME: Compiled = LazyLock::new(|| {
    let call = r"(?:\brmSync|\bfs\.rm|\brmdirSync)\s*\(";
    let recursive = r"recursive\s*:\s*true";
    Pattern::ignoring_case(&[call, WITHIN_STATEMENT, HOME, WITHIN_STATEMENT, recursive, "|", call, WITHIN_STATEMENT, recursive, WITHIN_STATEMENT, HOME].concat())
});
pub(super) static WALK_HOME: Compiled = LazyLock::new(|| {
    Pattern::ignoring_case(
        &[
            r"(?:\breaddir(?:Sync)?\s*\(|\bwalk(?:Sync)?\s*\(|\bglob(?:Sync)?\s*\(|\bklaw\s*\(",
            r"|\blistdir\s*\(|\bscandir\s*\(|\biterdir\s*\(\s*\)|\bfind\s+)",
            WITHIN_STATEMENT,
            HOME,
        ]
        .concat(),
    )
});

pub(super) static CLEANUP_ROOT_CLOSE: Compiled = LazyLock::new(|| Pattern::new(r#"/?[\"']?"#));
/// One step of a `find` command, its kind told by the group that took part: a name, files only, a
/// narrowing, a delete, a removal by `-exec rm`, a hand-off to `xargs rm` or quieted output.
pub(super) static CLEANUP_STEP: Compiled = LazyLock::new(|| {
    Pattern::new(concat!(
        r#"[ \t]{1,20}(?:(?P<name>-i?name[ \t]{1,20}(?:'[A-Za-z0-9._@+-]{1,200}'|\"[A-Za-z0-9._@+-]{1,200}\""#,
        r"|[A-Za-z0-9._@+-]{1,200}))",
        r"|(?P<files>-type[ \t]{1,20}f)",
        r"|(?P<narrows>-(?:max|min)depth[ \t]{1,20}[0-9]{1,4}|-xdev|-mount|-depth|-print0?)",
        r"|(?P<deletes>-delete)",
        r"|(?P<removes>-exec[ \t]{1,20}rm(?:[ \t]{1,20}-[fiv]{1,3}){0,3}[ \t]{1,20}\{\}[ \t]{1,20}",
        r#"(?:\\{1,2};|';'|\";\"|\+))"#,
        r"|(?P<hands_to_rm>\|[ \t]{0,20}xargs(?:[ \t]{1,20}(?:-0|-r|--null|--no-run-if-empty)){0,3}",
        r"[ \t]{1,20}rm(?:[ \t]{1,20}-[fiv]{1,3}){0,3})",
        r"|(?P<quiet>[0-9]?>[ \t]{0,20}(?:/dev/null|&[0-9])))"
    ))
});
pub(super) static CLEANUP_END: Compiled = LazyLock::new(|| Pattern::new(r##"[ \t]{0,20}(?:$|[\r\n;|&)`'\"#])"##));

pub(super) static DELETE: Compiled = LazyLock::new(|| {
    Pattern::ignoring_case(concat!(
        r"\bunlink(?:Sync)?\s*\(|\brmSync\s*\(|\brmdir(?:Sync)?\s*\(|\brimraf\b",
        r"|\bshutil\s*\.\s*rmtree\s*\(|\bremovedirs\s*\(|\bos\s*\.\s*remove\s*\(",
        r"|\bfs\.rm\s*\(|\brm\s+-|-delete\b|-exec\s+\S*\brm\b"
    ))
});
pub(super) static OVERWRITE: Compiled = LazyLock::new(|| {
    Pattern::ignoring_case(concat!(
        r"\bwriteFile(?:Sync)?\s*\(|\brandomBytes\s*\(|\brandomFillSync\s*\(|\bcreateWriteStream\s*\(",
        r"|\bshred\b|\bdd\s+if=/dev/(?:urandom|zero)"
    ))
});
pub(super) static DEADMAN: Compiled = LazyLock::new(|| {
    Pattern::ignoring_case(r"\bGITHUB_TOKEN\b|\bNPM_TOKEN\b|\brevoke|\bunauthorized\b|\bauthenticat|\bgetUser\b|\bcreateRepo")
});
pub(super) static NAMED_IOC: Compiled = LazyLock::new(|| Pattern::ignoring_case(r"\b(?:setup_bun|bun_environment)\b"));
/// A word that names a self-destruct or wipe flag.
pub(super) static DESTRUCT_FLAG: Compiled =
    LazyLock::new(|| Pattern::ignoring_case(r"(?:destroy|destruct|self_?destruct|wipe|nuke|purge|detonat|sandworm|dead_?man|kill_?switch)"));
/// A flag's value that turns it off, right after the flag's word.
pub(super) static DISABLED_VALUE: Compiled =
    LazyLock::new(|| Pattern::ignoring_case(r#"\s*[:=]\s*(?:false|0|['\"]?(?:off|no|disabled?)['\"]?)\b"#));

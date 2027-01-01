//! Every git call saw makes, by its exact shape.

use super::Slot::{
    AbsolutePath, Count, DiffFilter, GitPathName, GithubRepository, LineRange, ObjectFormat, ObjectId, Pattern, RefPattern, Revision,
    RunFolderPath, ScopeFileVariable, SettingName, StoredPath, Text,
};
use super::Word::{AsTyped, Each, EachAfter, Fixed, Joined, Value};
use super::{Feed, Shape, Word};
use crate::contexts::Context;

const AS_STORED: &[&str] = &["-c", "core.commitGraph=false"];
/// Keeps git from writing the index it refreshed for an answer.
const INDEX_LEFT_ALONE: &[&str] = &["--no-optional-locks"];
const SHOW_ROOT: &[&str] = &["-c", "log.showRoot=true"];
/// Where a replay repository's copy writes its pack, from the repository's own folder.
pub const COPY_PACK: &str = "objects/pack/copy.pack";
const MERGE_STYLE_CONFLICTS: &[&str] = &["-c", "merge.conflictStyle=merge"];
const COMMIT_AND_DATE: Word = Fixed("--format=%H %cs");
const REF_TIPS: Word = Fixed("--format=%(refname)%00%(objectname)%00%(symref)");

/// The subcommands that write an index, which run on the operator's repository only on a private one.
const WRITES_AN_INDEX: [&str; 3] = ["read-tree", "write-tree", "update-index"];
/// The subcommands that only read an index, whose objects git writes to a folder of saw's own.
const READS_AN_INDEX: [&str; 3] = ["ls-files", "status", "check-attr"];

const fn untrusted(subcommand: &'static str, words: &'static [Word]) -> Shape {
    let shape = Shape::new(Context::Untrusted, subcommand, words);
    if names_one_of(subcommand, &WRITES_AN_INDEX) {
        shape.on_a_private_index().given_saw_settings()
    } else if names_one_of(subcommand, &READS_AN_INDEX) {
        shape.reading_the_index()
    } else {
        shape
    }
}

/// Tell whether a subcommand is one of the names given.
const fn names_one_of(subcommand: &str, names: &[&str]) -> bool {
    let mut at = 0;
    while at < names.len() {
        if same_text(subcommand.as_bytes(), names[at].as_bytes()) {
            return true;
        }
        at += 1;
    }
    false
}

const fn same_text(one: &[u8], other: &[u8]) -> bool {
    if one.len() != other.len() {
        return false;
    }
    let mut at = 0;
    while at < one.len() {
        if one[at] != other[at] {
            return false;
        }
        at += 1;
    }
    true
}

const fn saw_owned(subcommand: &'static str, words: &'static [Word]) -> Shape {
    Shape::new(Context::SawOwned, subcommand, words)
}

const fn operator_push(subcommand: &'static str, words: &'static [Word]) -> Shape {
    Shape::new(Context::OperatorPush, subcommand, words)
}

const fn operator_config(subcommand: &'static str, words: &'static [Word]) -> Shape {
    Shape::new(Context::OperatorConfig, subcommand, words)
}

const fn replayed(subcommand: &'static str) -> Shape {
    Shape::new(Context::SawOwned, subcommand, &[AsTyped]).replaying_a_typed_command()
}

/// The settings a replay reads from the repository and the operator to carry into its copy.
pub const SETTINGS_A_REPLAY_READS: &str = concat!(
    r"^branch\..+\.mergeoptions$|^pull\.(twohead|octopus)$|",
    r"^(merge\.ff|merge\.autostash|merge\.conflictstyle|merge\.log|merge\.renames|merge\.directoryrenames|",
    r"rebase\.autostash|rebase\.updaterefs|rebase\.rebasemerges|rebase\.forkpoint|rebase\.backend)$",
);
/// The settings a pull reads from the repository and the operator.
pub const SETTINGS_A_PULL_READS: &str = r"^(pull|branch|rebase|merge)\.|^submodule\.recurse$";
const CONVERSION_ATTRIBUTES: [Word; 6] = [Fixed("filter"), Fixed("text"), Fixed("eol"), Fixed("crlf"), Fixed("ident"), Fixed("working-tree-encoding")];
const CHECK_ATTR_CONVERSION_WORDS: [Word; 8] = [
    Fixed("-z"), Fixed("--stdin"), CONVERSION_ATTRIBUTES[0], CONVERSION_ATTRIBUTES[1], CONVERSION_ATTRIBUTES[2], CONVERSION_ATTRIBUTES[3], CONVERSION_ATTRIBUTES[4],
    CONVERSION_ATTRIBUTES[5],
];
const ID_NAME_AND_TARGET: Word = Fixed("--format=%(objectname) %(refname) %(symref)");

macro_rules! registered {
    ($($(#[$doc:meta])* $name:ident = $shape:expr;)+) => {
        $($(#[$doc])* pub static $name: Shape = $shape;)+
        /// Every git call saw makes.
        pub static ALL: &[&Shape] = &[$(&$name),+];
    };
}

registered! {
    /// Read one blob.
    CAT_FILE_BLOB = untrusted("cat-file", &[Fixed("blob"), Value(ObjectId)]);
    /// Read the objects named on the input.
    CAT_FILE_BATCH = untrusted("cat-file", &[Fixed("--batch")]).fed(Feed::ObjectNames);
    /// Read the id, type and size of the objects named on the input.
    CAT_FILE_BATCH_CHECK = untrusted("cat-file", &[Fixed("--batch-check")]).in_a_git_dir().fed(Feed::ObjectNames);
    /// Read the id of each object named on the input.
    CAT_FILE_OBJECT_IDS = untrusted("cat-file", &[Fixed("--batch-check=%(objectname)")]).fed(Feed::ObjectIds);
    /// Print every object the repository stores, its alternates' included, one after another.
    CAT_FILE_EVERY_OBJECT = untrusted("cat-file", &[Fixed("--batch-all-objects"), Fixed("--batch")]);
    /// Print the size on disk of every object the repository stores, its alternates' included.
    CAT_FILE_DISK_SIZES = untrusted("cat-file", &[Fixed("--batch-all-objects"), Fixed("--batch-check=%(objectsize:disk)")]);
    /// Ask whether a place is in a work tree, in a git folder or a bare repository.
    REV_PARSE_PLACEMENT = untrusted("rev-parse", &[Fixed("--is-inside-work-tree"), Fixed("--is-inside-git-dir"), Fixed("--is-bare-repository")]);
    /// Ask whether a repository is bare.
    REV_PARSE_IS_BARE = untrusted("rev-parse", &[Fixed("--is-bare-repository")]);
    /// Ask whether a repository is bare, and its working tree.
    REV_PARSE_IS_BARE_AND_TOP_LEVEL = untrusted("rev-parse", &[Fixed("--is-bare-repository"), Fixed("--show-toplevel")]);
    /// Ask where git keeps the hooks folder or the settings file.
    REV_PARSE_GIT_PATH = untrusted("rev-parse", &[Fixed("--git-path"), Value(GitPathName)]).reading_settings();
    /// Ask the whole path of the common git folder.
    REV_PARSE_COMMON_DIR = untrusted("rev-parse", &[Fixed("--path-format=absolute"), Fixed("--git-common-dir")]);
    /// Ask the whole path of the folder a repository keeps its objects in.
    REV_PARSE_OBJECTS_FOLDER = untrusted("rev-parse", &[Fixed("--path-format=absolute"), Fixed("--git-path"), Fixed("objects")])
        .in_a_git_dir()
        .naming_the_commands_repository();
    /// Ask whether a place is in a work tree.
    REV_PARSE_IN_WORK_TREE = untrusted("rev-parse", &[Fixed("--is-inside-work-tree")]);
    /// Ask the working tree's top folder.
    REV_PARSE_TOP_LEVEL = untrusted("rev-parse", &[Fixed("--show-toplevel")]);
    /// Ask the top folder of the repository this one is a submodule of.
    REV_PARSE_SUPERPROJECT = untrusted("rev-parse", &[Fixed("--show-superproject-working-tree")]);
    /// Ask the repository's object format.
    REV_PARSE_OBJECT_FORMAT = untrusted("rev-parse", &[Fixed("--show-object-format")]);
    /// Ask git which tracked files differ from HEAD, with the index left alone and the operator's settings read.
    STATUS_OF_TRACKED_FILES = untrusted("status", &[
        Fixed("--porcelain=v2"), Fixed("-z"), Fixed("--branch"), Fixed("--no-ahead-behind"), Fixed("--untracked-files=no"),
        Fixed("--ignore-submodules=dirty"), Fixed("--no-renames"),
    ]).after(INDEX_LEFT_ALONE).with_operator_settings().given_saw_settings();
    /// Read why HEAD last moved, newest first.
    LOG_HEAD_MOVES = untrusted("log", &[Fixed("-g"), Fixed("-z"), Joined("--max-count=", Count), Fixed("--format=%gs"), Fixed("HEAD"), Fixed("--")]);
    /// Name the object a revision names.
    REV_PARSE_REVISION = untrusted("rev-parse", &[Fixed("--verify"), Value(Revision)]).in_a_git_dir();
    /// Read a commit's author, email, date and subject.
    SHOW_AUTHOR = untrusted("show", &[Fixed("-s"), Fixed("--format=%an%x09%ae%x09%cI%x09%s"), Value(ObjectId), Fixed("--")]);
    /// Name the blob for the input's bytes, writing none.
    HASH_OBJECT = untrusted("hash-object", &[Fixed("--no-filters"), Fixed("--stdin")]).fed(Feed::Content);
    /// Read whether the filesystem keeps an executable bit.
    CONFIG_FILE_MODE = untrusted("config", &[Fixed("--type=bool"), Fixed("--get"), Fixed("core.fileMode")]).reading_settings();
    /// Read whether names that differ in case are one.
    CONFIG_IGNORE_CASE = untrusted("config", &[Fixed("--get"), Fixed("--type=bool"), Fixed("core.ignorecase")]).reading_settings();
    /// List the settings with their scopes and files.
    CONFIG_LIST_WITH_SCOPES = untrusted("config", &[Fixed("--list"), Fixed("--show-origin"), Fixed("--show-scope"), Fixed("-z")]).reading_settings();
    /// List every setting with its scope and file in the repository the operator's command acts on.
    CONFIG_LIST_WITH_SCOPES_OF_A_COMMAND = untrusted("config", &[Fixed("--list"), Fixed("--show-scope"), Fixed("--show-origin"), Fixed("-z")])
        .reading_settings().naming_the_commands_repository();
    /// List the name of every setting with its scope and file.
    CONFIG_LIST_NAMES_WITH_SCOPES = untrusted("config", &[Fixed("--list"), Fixed("--show-origin"), Fixed("--show-scope"), Fixed("--name-only"), Fixed("-z")])
        .reading_settings();
    /// Read the hooks folders the settings name, with their scopes.
    CONFIG_HOOKS_PATHS_WITH_SCOPES =
        untrusted("config", &[Fixed("--type=path"), Fixed("--show-scope"), Fixed("-z"), Fixed("--get-all"), Fixed("core.hookspath")]).reading_settings();
    /// Read the hooks folders the settings name.
    CONFIG_HOOKS_PATHS = untrusted("config", &[Fixed("--type=path"), Fixed("--get-all"), Fixed("core.hookspath")]).reading_settings();
    /// List the settings whose names match a pattern.
    CONFIG_MATCHING = untrusted("config", &[Fixed("--get-regexp"), Fixed("--"), Value(Pattern)]).reading_settings();
    /// List one settings file's own settings.
    CONFIG_FILE_LIST = untrusted("config", &[Fixed("--no-includes"), Fixed("--list"), Fixed("-z")]).reading_a_settings_file().reading_settings();
    /// Read the address of the remote named `origin`.
    REMOTE_ORIGIN_URL = untrusted("remote", &[Fixed("get-url"), Fixed("origin")]);
    /// Read the address the operator's own git settings give the remote named `origin`.
    REMOTE_ORIGIN_URL_OF_THE_OPERATOR = untrusted("remote", &[Fixed("get-url"), Fixed("--"), Fixed("origin")]).reading_settings();
    /// Read the address the operator's own git settings give pushes to the remote named `origin`.
    REMOTE_ORIGIN_PUSH_URL_OF_THE_OPERATOR = untrusted("remote", &[Fixed("get-url"), Fixed("--push"), Fixed("--"), Fixed("origin")]).reading_settings();
    /// List the paths the index names.
    LS_FILES = untrusted("ls-files", &[Fixed("-z")]).in_a_git_dir();
    /// Fail unless the index tracks the paths given.
    LS_FILES_TRACKS = untrusted("ls-files", &[Fixed("--error-unmatch"), Fixed("--")]).taking_paths();
    /// List the index's entries with their modes.
    LS_FILES_STAGE = untrusted("ls-files", &[Fixed("--stage"), Fixed("-z")]).in_a_git_dir();
    /// List the index's entries with the file details git recorded for each.
    LS_FILES_STAGE_DEBUG = untrusted("ls-files", &[Fixed("--stage"), Fixed("--debug"), Fixed("-z")]);
    /// List a tree's entries at paths.
    LS_TREE_AT = untrusted("ls-tree", &[Fixed("-z"), Fixed("--full-tree"), Value(Revision), Fixed("--")]).taking_paths();
    /// List a tree's folders at paths.
    LS_TREE_FOLDERS_AT = untrusted("ls-tree", &[Fixed("-z"), Fixed("--full-tree"), Fixed("-d"), Value(Revision), Fixed("--")]).taking_paths();
    /// List every file a tree holds.
    LS_TREE_ALL = untrusted("ls-tree", &[Fixed("-z"), Fixed("--full-tree"), Fixed("-r"), Value(Revision), Fixed("--")]);
    /// List a tree's entries and the folders above them at paths.
    LS_TREE_ENTRIES_AT = untrusted("ls-tree", &[Fixed("-z"), Fixed("--full-tree"), Fixed("-r"), Fixed("-t"), Value(Revision), Fixed("--")]).taking_paths();
    /// List the paths a revision stores.
    LS_TREE_NAMES_AT = untrusted("ls-tree", &[Fixed("-r"), Fixed("-z"), Fixed("--name-only"), Fixed("--full-tree"), Value(Revision), Fixed("--")]);
    /// List what a revision stores at paths.
    LS_TREE_FILES_AT = untrusted("ls-tree", &[Fixed("-r"), Fixed("-z"), Fixed("--full-tree"), Value(Revision), Fixed("--")]).taking_paths();
    /// List every version a revision's history stored at paths.
    LOG_VERSIONS = untrusted("log", &[
        Value(Revision), Fixed("--root"), Fixed("-m"), Fixed("--no-renames"), Fixed("--format="), Fixed("--raw"), Fixed("-z"), Fixed("--no-abbrev"),
        Fixed("--"),
    ]).taking_paths();
    /// List the merges on every branch, tag and fetched branch with the paths each changed.
    LOG_MERGES = untrusted("log", &[
        Fixed("--merges"), Fixed("--branches"), Fixed("--tags"), Fixed("--remotes"), Fixed("--diff-merges=first-parent"), Fixed("--name-only"),
        Fixed("--format=%x01%H"),
    ]);
    /// List the merges on every branch, tag, fetched branch and a revision with the paths each changed.
    LOG_MERGES_AND_A_REVISION = untrusted("log", &[
        Fixed("--merges"), Fixed("--branches"), Fixed("--tags"), Fixed("--remotes"), Fixed("--diff-merges=first-parent"), Fixed("--name-only"),
        Fixed("--format=%x01%H"), Value(Revision), Fixed("--"),
    ]);
    /// List a commit and its parents.
    REV_LIST_PARENTS = untrusted("rev-list", &[Fixed("--parents"), Fixed("-n"), Fixed("1"), Value(ObjectId), Fixed("--")]);
    /// List one commit any ref reaches.
    REV_LIST_ANY_COMMIT = untrusted("rev-list", &[Fixed("--max-count=1"), Fixed("--all")]);
    /// List the stash entries.
    REV_LIST_STASH = untrusted("rev-list", &[Fixed("-g"), Fixed("refs/stash"), Fixed("--")]);
    /// Count the commits any ref reaches.
    REV_LIST_COUNT_ALL = untrusted("rev-list", &[Fixed("--count"), Fixed("--all")]);
    /// List the merges a commit reaches that an earlier commit does not.
    REV_LIST_MERGES_SINCE = untrusted("rev-list", &[Fixed("--merges"), Value(ObjectId), Joined("^", ObjectId), Fixed("--")]);
    /// Count the commits a revision reaches.
    REV_LIST_COUNT_AT = untrusted("rev-list", &[Fixed("--count"), Value(Revision), Fixed("--")]);
    /// List each commit the input's commits reach past those excluded, with its parents and makers.
    REV_LIST_MAKERS_BETWEEN = untrusted("rev-list", &[Fixed("--ignore-missing"), Fixed("--encoding=UTF-8"), Fixed("--format=%x00%P%x00%ae%x00%ce%x00%cn"), Fixed("--stdin")]).fed(Feed::ObjectIdsOrExcluded);
    /// List each commit any ref reaches with its tree.
    REV_LIST_ALL_TREES = untrusted("rev-list", &[Fixed("--all"), Fixed("--format=%T")]);
    /// List each commit the input's revisions reach with its tree.
    REV_LIST_TREES_OF = untrusted("rev-list", &[Fixed("--stdin"), Fixed("--format=%T")]).fed(Feed::ObjectIds);
    /// List the paths that differ between two revisions.
    DIFF_NAMES = untrusted("diff", &[Fixed("--name-only"), Fixed("-z"), Joined("--diff-filter=", DiffFilter), Value(ObjectId), Value(ObjectId), Fixed("--")]);
    /// Show the lines a diff between two revisions changes at paths.
    DIFF_LINES_AT = untrusted("diff", &[Fixed("--unified=0"), Fixed("--no-color"), Value(ObjectId), Value(ObjectId), Fixed("--")]).taking_paths();
    /// Merge three stored blobs, ours, base and theirs, printing each conflict with its base lines.
    MERGE_FILE_WITH_BASE = untrusted("merge-file", &[Fixed("--diff3"), Fixed("-p"), Fixed("--object-id"), Fixed("--"), Value(ObjectId), Value(ObjectId), Value(ObjectId)]);
    /// List the files each commit that is not a merge writes, on every branch, tag and fetched branch, against its parent.
    LOG_WRITTEN_VERSIONS = untrusted("log", &[
        Fixed("--no-merges"), Fixed("--branches"), Fixed("--tags"), Fixed("--remotes"), Fixed("--root"), Fixed("--no-renames"), Fixed("--format=%x01%H"),
        Fixed("--raw"), Fixed("-z"), Fixed("--no-abbrev"),
    ]);
    /// List every version written at paths by every ref's history and the commits fed, each merge against each parent.
    LOG_PATH_VERSIONS = untrusted("log", &[
        Fixed("--root"), Joined("-n", Count), Fixed("--format=%H"), Fixed("--diff-merges=separate"), Fixed("--raw"), Fixed("-z"), Fixed("--no-abbrev"),
        Fixed("--no-renames"), Fixed("--all"), Fixed("--full-history"), Fixed("--stdin"), Fixed("--"),
    ]).fed(Feed::ObjectIdsOrExcluded).taking_paths();
    /// Name one commit any ref reaches that holds paths.
    REV_LIST_ANY_COMMIT_AT = untrusted("rev-list", &[Fixed("--all"), Fixed("-n"), Fixed("1"), Fixed("--")]).taking_paths();
    /// List the files each commit that is not a merge writes, on every branch, tag, fetched branch and a revision, against its parent.
    LOG_WRITTEN_VERSIONS_AND_A_REVISION = untrusted("log", &[
        Fixed("--no-merges"), Fixed("--branches"), Fixed("--tags"), Fixed("--remotes"), Fixed("--root"), Fixed("--no-renames"), Fixed("--format=%x01%H"),
        Fixed("--raw"), Fixed("-z"), Fixed("--no-abbrev"), Value(Revision), Fixed("--"),
    ]);
    /// Name the merge base of revisions.
    MERGE_BASE = untrusted("merge-base", &[Fixed("--octopus"), Each(ObjectId)]);
    /// List every ref's name.
    FOR_EACH_REF_NAMES = untrusted("for-each-ref", &[Fixed("--format=%(refname)")]);
    /// List the names of the refs a pattern matches.
    FOR_EACH_REF_NAMES_UNDER = untrusted("for-each-ref", &[Fixed("--format=%(refname)"), Fixed("--"), Value(RefPattern)]);
    /// List the refs patterns match with their tips.
    FOR_EACH_REF_TIPS = untrusted("for-each-ref", &[REF_TIPS, Fixed("--"), Each(RefPattern)]).in_a_git_dir();
    /// List the refs patterns match whose history holds a commit, with their tips.
    FOR_EACH_REF_TIPS_CONTAINING = untrusted("for-each-ref", &[Joined("--contains=", Revision), REF_TIPS, Fixed("--"), Each(RefPattern)]).in_a_git_dir();
    /// List the checkouts.
    WORKTREE_LIST = untrusted("worktree", &[Fixed("list"), Fixed("--porcelain")]);
    /// Ask whether the history is cut short and whether the repository is bare, from the objects stored.
    STORED_REPOSITORY_KIND = untrusted("rev-parse", &[Fixed("--is-shallow-repository"), Fixed("--is-bare-repository")]).after(AS_STORED);
    /// Read a commit's id and date, from the objects stored.
    STORED_COMMIT_DATE = untrusted("show", &[Fixed("-s"), COMMIT_AND_DATE, Value(ObjectId), Fixed("--")]).after(AS_STORED);
    /// List the first-parent commits that changed how often a text occurs at paths, from the objects stored.
    STORED_COMMITS_CHANGING = untrusted("log", &[
        Fixed("--diff-merges=first-parent"), Fixed("-s"), Joined("-n", Count), Joined("-S", Text), COMMIT_AND_DATE, Value(Revision), Fixed("--"),
    ])
    .after(AS_STORED)
    .taking_paths();
    /// Read the id, type and size of the objects named on the input, from the objects stored.
    STORED_OBJECT_SIZES = untrusted("cat-file", &[Fixed("--batch-check=%(objectname) %(objecttype) %(objectsize)")]).after(AS_STORED).fed(Feed::ObjectNames);
    /// Read the last commit that wrote one line of a file, from the objects stored.
    STORED_LINE_WRITTEN = untrusted("log", &[Fixed("-1"), Fixed("-s"), COMMIT_AND_DATE, Joined("-L", LineRange), Value(Revision), Fixed("--")]).after(AS_STORED);
    /// Read the last commit that changed paths, from the objects stored.
    STORED_LAST_CHANGE = untrusted("log", &[Fixed("-1"), COMMIT_AND_DATE, Value(Revision), Fixed("--")]).after(AS_STORED).taking_paths();
    /// List the first-parent commits that changed a path, newest first, from the objects stored.
    STORED_FIRST_PARENT_COMMITS_OF = untrusted("log", &[Joined("-n", Count), Fixed("--format=%H"), Fixed("--first-parent"), Fixed("--")]).after(AS_STORED).taking_paths();
    /// List the first-parent commits from a commit that changed a path.
    STORED_FIRST_PARENT_COMMITS_FROM = untrusted("log", &[Joined("-n", Count), Fixed("--format=%H"), Fixed("--first-parent"), Value(ObjectId), Fixed("--")]).after(AS_STORED).taking_paths();
    /// Read the objects named on the input, from the objects stored.
    STORED_OBJECTS = untrusted("cat-file", &[Fixed("--batch")]).after(AS_STORED).fed(Feed::ObjectIds);
    /// Make a repository in a folder this run owns.
    INIT = saw_owned("init", &[Fixed("-q")]);
    /// Make a bare repository with no template at a whole path.
    INIT_BARE = saw_owned("init", &[Fixed("--bare"), Fixed("--quiet"), Joined("--object-format=", ObjectFormat), Fixed("--template="), Fixed("--"), Value(AbsolutePath)]);
    /// Index the pack a replay repository's copy wrote, checking every object in it against its id.
    INDEX_PACK_COPY = saw_owned("index-pack", &[Fixed(COPY_PACK)]);
    /// Merge two commits into a tree, naming each conflicted path's versions, its conflicts marked as `merge` style marks them.
    MERGE_TREE = saw_owned("merge-tree", &[Fixed("--write-tree"), Fixed("-z"), Value(ObjectId), Value(ObjectId)]).after(MERGE_STYLE_CONFLICTS);
    /// List the objects the input's revisions reach.
    REV_LIST_OBJECTS = saw_owned("rev-list", &[Fixed("--objects"), Fixed("--no-object-names"), Fixed("--stdin")]).fed(Feed::ObjectIdsOrExcluded);
    /// Pack the objects the input's revisions reach under a whole path.
    PACK_OBJECTS = saw_owned("pack-objects", &[Fixed("--revs"), Fixed("--local"), Fixed("-q"), Fixed("--"), Value(AbsolutePath)]).fed(Feed::ObjectIdsOrExcluded);
    /// Clone a GitHub repository with its last commits, no tags and no hooks, into a folder of a saw run.
    CLONE_GITHUB = operator_push("clone", &[
        Fixed("--depth"), Value(Count), Fixed("--no-tags"), Fixed("--config"), Fixed("core.hooksPath=/dev/null"), Fixed("--"), Value(GithubRepository),
        Value(RunFolderPath),
    ])
    .given_saw_settings();
    /// Clone a GitHub repository with its whole history, every branch and its tags, no hooks, into a folder of a saw run.
    CLONE_GITHUB_WHOLE = operator_push("clone", &[Fixed("--quiet"), Fixed("--config"), Fixed("core.hooksPath=/dev/null"), Fixed("--"), Value(GithubRepository), Value(RunFolderPath)])
        .given_saw_settings();
    /// Fetch every pull request's head from a GitHub repository into refs of their own beside the branches, in a clone saw made.
    FETCH_GITHUB_PULL_HEADS = operator_push("fetch", &[
        Fixed("--quiet"), Fixed("--no-tags"), Fixed("--"), Value(GithubRepository), Fixed("+refs/pull/*/head:refs/remotes/saw-pull/*"),
    ])
    .given_saw_settings();
    /// Clone a GitHub repository to a bare mirror of every ref, pull-request refs included, no hooks, into a folder of a saw run.
    CLONE_GITHUB_MIRROR = operator_push("clone", &[
        Fixed("--quiet"), Fixed("--mirror"), Fixed("--config"), Fixed("core.hooksPath=/dev/null"), Fixed("--"), Value(GithubRepository), Value(RunFolderPath),
    ])
    .given_saw_settings();
    /// Fetch the named commits from a GitHub repository into a mirror saw made, no tags and no ref written.
    FETCH_GITHUB_COMMITS = operator_push("fetch", &[Fixed("--quiet"), Fixed("--no-tags"), Fixed("--"), Value(GithubRepository), Each(ObjectId)]).given_saw_settings();
    /// Push one commit to a branch of a GitHub repository, never overwriting the branch.
    PUSH_GITHUB = operator_push("push", &[Fixed("--"), Value(GithubRepository), Value(Text)]).given_saw_settings();
    /// Delete a branch of a GitHub repository while it names the commit given, from an empty repository saw owns.
    PUSH_DELETE_GITHUB = operator_push("push", &[Joined("--force-with-lease=refs/heads/", Text), Fixed("--"), Value(GithubRepository), Joined(":refs/heads/", Text)]).given_saw_settings();
    /// Delete a branch on a remote's address while it names the commit given, with the operator's own login to it.
    PUSH_DELETE = operator_push("push", &[Joined("--force-with-lease=refs/heads/", Text), Fixed("--"), Value(Text), Joined(":refs/heads/", Text)]).given_saw_settings();
    /// List a GitHub repository's branches whose names match a pattern.
    LS_REMOTE_GITHUB_HEADS = operator_push("ls-remote", &[Fixed("--heads"), Fixed("--"), Value(GithubRepository), Value(Text)]).given_saw_settings();
    /// List a remote's branches whose names match a pattern and what each alias names, with the operator's own login to it.
    LS_REMOTE_HEADS = operator_push("ls-remote", &[Fixed("--symref"), Fixed("--heads"), Fixed("--"), Value(Text), Value(Text)]).given_saw_settings();
    /// Fetch one branch of an address into its remote-tracking ref, in a copy saw owns.
    FETCH_ONE_BRANCH = operator_push("fetch", &[Fixed("--quiet"), Fixed("--"), Value(Text), Joined("+refs/heads/", Text)]).given_saw_settings();
    /// Write one commit to a patch `git am` takes.
    FORMAT_PATCH_ONE = saw_owned("format-patch", &[Fixed("--stdout"), Fixed("-1"), Value(ObjectId), Fixed("--")]);
    /// Push one commit over a branch of a GitHub repository only while the branch is still at the commit named after its name.
    PUSH_GITHUB_WITH_LEASE = operator_push("push", &[Joined("--force-with-lease=refs/heads/", Text), Fixed("--"), Value(GithubRepository), Value(Text)]).given_saw_settings();
    /// Fetch every branch of an address into the origin's remote-tracking refs, dropping the ones it no longer has, in a copy saw owns.
    FETCH_EVERY_BRANCH = operator_push("fetch", &[
        Fixed("--quiet"), Fixed("--prune"), Fixed("--no-tags"), Fixed("--"), Value(Text), Fixed("+refs/heads/*:refs/remotes/origin/*"),
    ])
    .given_saw_settings();
    /// List every tag a GitHub repository holds, each annotated one also by the commit it names.
    LS_REMOTE_GITHUB_TAGS = operator_push("ls-remote", &[Fixed("--tags"), Fixed("--"), Value(GithubRepository)]).given_saw_settings();
    /// List the operator's global settings.
    CONFIG_GLOBAL_LIST = operator_config("config", &[Fixed("--global"), Fixed("--list"), Fixed("-z")]);
    /// Read the folder the operator's global settings name for new repositories' templates.
    CONFIG_GLOBAL_TEMPLATE_DIR = operator_config("config", &[Fixed("--global"), Fixed("--includes"), Fixed("--get"), Fixed("init.templateDir")]);
    /// List the operator's settings a pattern matches, with their scopes and files.
    OPERATOR_SETTINGS = operator_config("config", &[Fixed("--show-origin"), Fixed("--show-scope"), Fixed("-z"), Fixed("--get-regexp"), Fixed("--"), Value(Pattern)])
        .under_operator_environment();
    /// List the settings of one file a pattern matches, with their files.
    FILE_SETTINGS_WITH_ORIGIN = operator_config("config", &[Fixed("-z"), Fixed("--show-origin"), Fixed("--get-regexp"), Fixed("--"), Value(Pattern)]).reading_a_settings_file();
    /// Read one boolean setting of one file.
    FILE_BOOLEAN = operator_config("config", &[Fixed("--type=bool"), Fixed("--get"), Fixed("--"), Value(SettingName)]).reading_a_settings_file();
    /// Take one value of a setting out of one settings file.
    SETTINGS_FILE_UNSET_VALUE = operator_config("config", &[Fixed("--fixed-value"), Fixed("--unset-all"), Fixed("--"), Value(SettingName), Value(Text)]).reading_a_settings_file();
    /// Take every value of a setting out of one settings file.
    SETTINGS_FILE_UNSET_KEY = operator_config("config", &[Fixed("--unset-all"), Fixed("--"), Value(SettingName)]).reading_a_settings_file();
    /// List the files the operator's own settings are read from.
    OPERATOR_SETTINGS_FILES = operator_config("config", &[Fixed("--list"), Fixed("--show-origin"), Fixed("--null"), Fixed("--name-only")]);
    /// Name the files git reads a scope's settings from.
    VAR_SCOPE_FILE = operator_config("var", &[Value(ScopeFileVariable)]);
    /// Read the version of the operator's git.
    VERSION = operator_config("version", &[]);
    /// List every folder the operator's settings name for every repository's hooks, with their scopes.
    CONFIG_HOOKS_PATH_EVERYWHERE = operator_config("config", &[Fixed("-z"), Fixed("--includes"), Fixed("--show-scope"), Fixed("--get-all"), Fixed("core.hooksPath")]);
    /// Read the last value of one of the operator's settings, with the files it includes.
    CONFIG_INCLUDED_VALUE = operator_config("config", &[Fixed("--includes"), Fixed("--get"), Fixed("--"), Value(SettingName)]);
    /// Read every value of one of the operator's settings, with the files it includes.
    CONFIG_INCLUDED_VALUES = operator_config("config", &[Fixed("--includes"), Fixed("--get-all"), Fixed("--"), Value(SettingName)]);
    /// Read one of the operator's boolean settings, with the files it includes.
    CONFIG_INCLUDED_BOOLEAN = operator_config("config", &[Fixed("--includes"), Fixed("--type=bool"), Fixed("--get"), Fixed("--"), Value(SettingName)]);
    /// List every value of one of the operator's boolean settings, with their scopes.
    CONFIG_INCLUDED_BOOLEANS_WITH_SCOPE = operator_config("config", &[
        Fixed("-z"), Fixed("--includes"), Fixed("--show-scope"), Fixed("--type=bool"), Fixed("--get-all"), Fixed("--"), Value(SettingName),
    ]);
    /// Ask whether a place is in a git folder.
    REV_PARSE_IN_GIT_DIR = untrusted("rev-parse", &[Fixed("--is-inside-git-dir")]);
    /// Read the folder a repository's settings name for its hooks.
    CONFIG_REPOSITORY_HOOKS_PATH = untrusted("config", &[Fixed("--get"), Fixed("core.hooksPath")]).reading_settings();
    /// Read one boolean setting from a repository's settings.
    CONFIG_REPOSITORY_BOOLEAN = untrusted("config", &[Fixed("--type=bool"), Fixed("--get"), Fixed("--"), Value(SettingName)]).reading_settings();
    /// Read the origin remote's address written in the repository's settings, unrewritten.
    CONFIG_ORIGIN_URL = untrusted("config", &[Fixed("--get"), Fixed("remote.origin.url")]).reading_settings();
    /// Read one of the operator's settings from the global settings file alone.
    CONFIG_GLOBAL_VALUE = operator_config("config", &[Fixed("--global"), Fixed("--get"), Fixed("--"), Value(SettingName)]);
    /// Set one of the operator's global settings.
    CONFIG_GLOBAL_SET = operator_config("config", &[Fixed("--global"), Fixed("--"), Value(SettingName), Value(Text)]);
    /// Set one of the operator's global settings to one value, in place of every value it had.
    CONFIG_GLOBAL_REPLACE_ALL = operator_config("config", &[Fixed("--global"), Fixed("--replace-all"), Fixed("--"), Value(SettingName), Value(Text)]);
    /// Stop naming a template folder for new repositories in the operator's global settings.
    CONFIG_GLOBAL_UNSET_TEMPLATE_DIR = operator_config("config", &[Fixed("--global"), Fixed("--unset"), Fixed("init.templateDir")]);
    /// Remove one section of the operator's global settings.
    CONFIG_GLOBAL_REMOVE_SECTION = operator_config("config", &[Fixed("--global"), Fixed("--remove-section"), Fixed("--"), Value(SettingName)]);
    /// Read what one alias stands for in a folder's settings.
    CONFIG_ALIAS = untrusted("config", &[Fixed("--get"), Fixed("--"), Joined("alias.", Text)]).reading_settings();
    /// Find the repository the operator's command acts on, outside a working tree.
    REV_PARSE_REPOSITORY_OF_A_COMMAND = untrusted("rev-parse", &[
        Fixed("--path-format=absolute"), Fixed("--absolute-git-dir"), Fixed("--git-common-dir"), Fixed("--is-inside-work-tree"),
        Fixed("--show-object-format"), Fixed("--git-path"), Fixed("index"), Fixed("--git-path"), Fixed("objects"),
    ]).reading_settings().naming_the_commands_repository();
    /// Find the repository the operator's command acts on and the top of its working tree.
    REV_PARSE_REPOSITORY_AND_TREE_OF_A_COMMAND = untrusted("rev-parse", &[
        Fixed("--path-format=absolute"), Fixed("--absolute-git-dir"), Fixed("--git-common-dir"), Fixed("--is-inside-work-tree"),
        Fixed("--show-object-format"), Fixed("--git-path"), Fixed("index"), Fixed("--git-path"), Fixed("objects"),
        Fixed("--show-toplevel"), Fixed("--show-prefix"),
    ]).reading_settings().naming_the_commands_repository();
    /// Find the whole path of the hooks folder git runs hooks from for the operator's command.
    REV_PARSE_HOOKS_FOLDER_OF_A_COMMAND = untrusted("rev-parse", &[Fixed("--path-format=absolute"), Fixed("--git-path"), Fixed("hooks")])
        .reading_settings().naming_the_commands_repository();
    /// Find the top of the working tree the operator's command acts on.
    REV_PARSE_TREE_OF_A_COMMAND = untrusted("rev-parse", &[Fixed("--show-toplevel"), Fixed("--show-prefix")]).naming_the_commands_repository();
    /// Name the branch checked out, without failing on a detached HEAD.
    SYMBOLIC_REF_BRANCH = untrusted("symbolic-ref", &[Fixed("--short"), Fixed("-q"), Fixed("HEAD")]);
    /// Name the full ref HEAD points at, without failing on a detached HEAD.
    SYMBOLIC_REF_HEAD = untrusted("symbolic-ref", &[Fixed("-q"), Fixed("HEAD")]);
    /// Name the origin's default branch, without failing where the origin names none.
    SYMBOLIC_REF_ORIGIN_HEAD = untrusted("symbolic-ref", &[Fixed("-q"), Fixed("refs/remotes/origin/HEAD")]);
    /// Name the remote a branch pushes to.
    FOR_EACH_REF_PUSH_REMOTE = untrusted("for-each-ref", &[Fixed("--format=%(push:remotename)"), Fixed("--"), Joined("refs/heads/", Text)]).with_operator_settings();
    /// Name the remote a branch fetches from.
    FOR_EACH_REF_UPSTREAM_REMOTE = untrusted("for-each-ref", &[Fixed("--format=%(upstream:remotename)"), Fixed("--"), Joined("refs/heads/", Text)]).with_operator_settings();
    /// List every address a remote pushes to.
    REMOTE_PUSH_ADDRESSES = untrusted("remote", &[Fixed("get-url"), Fixed("--push"), Fixed("--all"), Fixed("--"), Value(Text)]).with_operator_settings();
    /// Name the address git reaches for a repository, without reaching it.
    LS_REMOTE_ADDRESS = untrusted("ls-remote", &[Fixed("--get-url"), Fixed("--"), Value(Text)]).with_operator_settings();
    /// Find the top of the working tree the operator's command acts on, then its repository.
    REV_PARSE_TOP_THEN_REPOSITORY_OF_A_COMMAND = untrusted("rev-parse", &[
        Fixed("--show-toplevel"), Fixed("--show-prefix"), Fixed("--path-format=absolute"), Fixed("--absolute-git-dir"), Fixed("--git-common-dir"),
        Fixed("--is-inside-work-tree"), Fixed("--show-object-format"),
    ]).naming_the_commands_repository();
    /// Find the repository the operator's command acts on, its working tree left out.
    REV_PARSE_REPOSITORY_ALONE_OF_A_COMMAND = untrusted("rev-parse", &[
        Fixed("--path-format=absolute"), Fixed("--absolute-git-dir"), Fixed("--git-common-dir"), Fixed("--is-inside-work-tree"), Fixed("--show-object-format"),
    ]).naming_the_commands_repository();
    /// Find the index file and object folder of the repository the operator's command acts on.
    REV_PARSE_INDEX_AND_OBJECTS_OF_A_COMMAND = untrusted("rev-parse", &[
        Fixed("--path-format=absolute"), Fixed("--git-path"), Fixed("index"), Fixed("--git-path"), Fixed("objects"),
    ]).reading_settings().naming_the_commands_repository();
    /// Find the top of a working tree and the git folder git finds there by itself.
    REV_PARSE_TOP_AND_GIT_DIR = untrusted("rev-parse", &[Fixed("--show-toplevel"), Fixed("--path-format=absolute"), Fixed("--absolute-git-dir")]);
    /// Find the common git folder in git's own form.
    REV_PARSE_COMMON_DIR_AS_WRITTEN = untrusted("rev-parse", &[Fixed("--git-common-dir")]);
    /// List every ref with its object and the ref it names when symbolic.
    FOR_EACH_REF_IDS_NAMES_AND_TARGETS = untrusted("for-each-ref", &[ID_NAME_AND_TARGET]).naming_the_commands_repository();
    /// Read whether a repository checks out only part of its files.
    CONFIG_SPARSE_CHECKOUT = untrusted("config", &[Fixed("--type=bool"), Fixed("--get"), Fixed("core.sparseCheckout")])
        .reading_settings().naming_the_commands_repository();
    /// Name the paths fed to it that a sparse checkout wants in the folder.
    SPARSE_CHECKOUT_WANTED = untrusted("sparse-checkout", &[Fixed("check-rules"), Fixed("-z")]).fed(Feed::Paths);
    /// List the index's entries with their modes and stages.
    LS_FILES_ENTRIES = untrusted("ls-files", &[Fixed("-s"), Fixed("-z")]).naming_the_commands_repository();
    /// List a repository's own remote, branch, pull and identity settings.
    CONFIG_TRACKING_SETTINGS = untrusted("config", &[Fixed("--local"), Fixed("--null"), Fixed("--get-regexp"), Fixed(r"^(remote|branch|pull|user)\.")])
        .reading_settings().naming_the_commands_repository();
    /// List the merge and rebase settings a replay reads.
    CONFIG_REPLAY_SETTINGS = untrusted("config", &[Fixed("--null"), Fixed("--get-regexp"), Fixed(SETTINGS_A_REPLAY_READS)])
        .reading_settings().naming_the_commands_repository();
    /// Read the ignore file a repository's settings name.
    CONFIG_EXCLUDES_FILE = untrusted("config", &[Fixed("--get"), Fixed("core.excludesFile")]).reading_settings();
    /// List the operator's global settings with the files they include, as seen from a repository.
    CONFIG_GLOBAL_INCLUDED_LIST = untrusted("config", &[Fixed("--global"), Fixed("--includes"), Fixed("--list"), Fixed("-z")]).reading_settings();
    /// Read whether a repository is bare, from its settings.
    CONFIG_BARE = untrusted("config", &[Fixed("--get"), Fixed("--type=bool"), Fixed("core.bare")]).reading_settings();
    /// Read the working tree a repository's settings name.
    CONFIG_WORKTREE = untrusted("config", &[Fixed("--get"), Fixed("core.worktree")]).reading_settings();
    /// List the untracked entries git ignores, an ignored folder named once with a trailing `/`.
    LS_FILES_IGNORED = untrusted("ls-files", &[Fixed("-z"), Fixed("--others"), Fixed("--ignored"), Fixed("--exclude-standard"), Fixed("--directory")]);
    /// List the untracked files git does not ignore.
    LS_FILES_UNTRACKED = untrusted("ls-files", &[Fixed("-z"), Fixed("--others"), Fixed("--exclude-standard")]).given_saw_settings();
    /// Point a copy's HEAD at a branch.
    SYMBOLIC_REF_HEAD_IN_A_COPY = saw_owned("symbolic-ref", &[Fixed("--"), Fixed("HEAD"), Value(Text)]);
    /// Point a copy's symbolic ref at a ref.
    SYMBOLIC_REF_IN_A_COPY = saw_owned("symbolic-ref", &[Fixed("--"), Value(RefPattern), Value(Text)]);
    /// Detach a copy's HEAD at a commit.
    UPDATE_REF_DETACHED_HEAD_IN_A_COPY = saw_owned("update-ref", &[Fixed("--no-deref"), Fixed("--"), Fixed("HEAD"), Value(ObjectId)]);
    /// Apply the ref updates on the input to a copy in one transaction.
    UPDATE_REFS_IN_A_COPY = saw_owned("update-ref", &[Fixed("--stdin")]).fed(Feed::RefUpdates);
    /// Name the commit a copy's HEAD names, none when it names none.
    REV_PARSE_HEAD_COMMIT_IN_A_COPY = saw_owned("rev-parse", &[Fixed("--verify"), Fixed("--quiet"), Fixed("HEAD^{commit}")]);
    /// Give a copy a working tree.
    CONFIG_NOT_BARE_IN_A_COPY = saw_owned("config", &[Fixed("core.bare"), Fixed("false")]);
    /// Name a copy's working tree.
    CONFIG_WORKTREE_IN_A_COPY = saw_owned("config", &[Fixed("--"), Fixed("core.worktree"), Value(AbsolutePath)]);
    /// Name a copy's hooks folder.
    CONFIG_HOOKS_PATH_IN_A_COPY = saw_owned("config", &[Fixed("--"), Fixed("core.hooksPath"), Value(AbsolutePath)]);
    /// Keep a copy's file names as written.
    CONFIG_NO_PRECOMPOSE_IN_A_COPY = saw_owned("config", &[Fixed("core.precomposeUnicode"), Fixed("false")]);
    /// List a copy's remotes.
    REMOTE_NAMES_IN_A_COPY = saw_owned("remote", &[]);
    /// Set the index entries on the input in a copy's index.
    UPDATE_INDEX_ENTRIES_IN_A_COPY = saw_owned("update-index", &[Fixed("-z"), Fixed("--index-info")]).fed(Feed::IndexEntries);
    /// Write every index entry's file into a copy's working tree.
    CHECKOUT_INDEX_ALL_IN_A_COPY = saw_owned("checkout-index", &[Fixed("-a"), Fixed("-f"), Fixed("-u")]);
    /// Refresh a copy's index from its working tree.
    UPDATE_INDEX_REFRESH_IN_A_COPY = saw_owned("update-index", &[Fixed("-q"), Fixed("--refresh")]);
    /// Record every file of a copy's working tree in its index.
    ADD_EVERY_FILE_IN_A_COPY = saw_owned("add", &[Fixed("-A"), Fixed("-f")]);
    /// Write the tree of a copy's index.
    WRITE_TREE_IN_A_COPY = saw_owned("write-tree", &[]);
    /// List a copy's index entries with their modes and stages.
    LS_FILES_ENTRIES_IN_A_COPY = saw_owned("ls-files", &[Fixed("-s"), Fixed("-z")]);
    /// List the files that differ between two trees of a copy.
    DIFF_TREE_FILES_IN_A_COPY = saw_owned("diff-tree", &[Fixed("-r"), Fixed("-z"), Fixed("--no-renames"), Value(ObjectId), Value(ObjectId), Fixed("--")]);
    /// List every ref of a copy with its object and the ref it names when symbolic.
    FOR_EACH_REF_IDS_NAMES_AND_TARGETS_IN_A_COPY = saw_owned("for-each-ref", &[ID_NAME_AND_TARGET]);
    /// List the operator's merge and rebase settings a replay reads.
    OPERATOR_REPLAY_SETTINGS = operator_config("config", &[Fixed("--null"), Fixed("--get-regexp"), Fixed(SETTINGS_A_REPLAY_READS)]);
    /// Replay the operator's checkout in a copy.
    REPLAYED_CHECKOUT = replayed("checkout");
    /// Replay the operator's switch in a copy.
    REPLAYED_SWITCH = replayed("switch");
    /// Replay the operator's restore in a copy.
    REPLAYED_RESTORE = replayed("restore");
    /// Replay the operator's reset in a copy.
    REPLAYED_RESET = replayed("reset");
    /// Replay the operator's merge in a copy.
    REPLAYED_MERGE = replayed("merge");
    /// Replay the operator's rebase in a copy.
    REPLAYED_REBASE = replayed("rebase");
    /// Replay the operator's cherry-pick in a copy.
    REPLAYED_CHERRY_PICK = replayed("cherry-pick");
    /// Replay the operator's revert in a copy.
    REPLAYED_REVERT = replayed("revert");
    /// Replay the operator's stash in a copy.
    REPLAYED_STASH = replayed("stash");
    /// Replay the operator's update-index in a copy.
    REPLAYED_UPDATE_INDEX = replayed("update-index");
    /// Replay the operator's update-ref in a copy.
    REPLAYED_UPDATE_REF = replayed("update-ref");
    /// Replay the operator's symbolic-ref in a copy.
    REPLAYED_SYMBOLIC_REF = replayed("symbolic-ref");
    /// Replay the operator's add in a copy.
    REPLAYED_ADD = replayed("add");
    /// Replay the operator's stage in a copy.
    REPLAYED_STAGE = replayed("stage");
    /// Replay the operator's read-tree in a copy.
    REPLAYED_READ_TREE = replayed("read-tree");
    /// Replay the operator's checkout-index in a copy.
    REPLAYED_CHECKOUT_INDEX = replayed("checkout-index");
    /// Replay the operator's apply in a copy.
    REPLAYED_APPLY = replayed("apply");
    /// Replay the operator's fetch in a copy, through the operator's own transports.
    REPLAYED_FETCH = operator_push("fetch", &[AsTyped]).replaying_a_typed_command();
    /// List the index's entries with their modes and stages, each path named from the top, below the paths given.
    LS_FILES_ENTRIES_FROM_THE_TOP = untrusted("ls-files", &[Fixed("-s"), Fixed("-z"), Fixed("--full-name"), Fixed("--")]).taking_paths().naming_the_commands_repository();
    /// List the settings a pull reads in the command's repository.
    CONFIG_PULL_SETTINGS = untrusted("config", &[Fixed("--null"), Fixed("--get-regexp"), Fixed(SETTINGS_A_PULL_READS)])
        .reading_settings().naming_the_commands_repository();
    /// List the operator's settings a pull reads.
    OPERATOR_PULL_SETTINGS = operator_config("config", &[Fixed("--null"), Fixed("--get-regexp"), Fixed(SETTINGS_A_PULL_READS)]);
    /// Read how a repository's settings convert line endings.
    CONFIG_AUTOCRLF = untrusted("config", &[Fixed("--get"), Fixed("core.autocrlf")]).reading_settings();
    /// Read the line ending a repository's settings name.
    CONFIG_EOL = untrusted("config", &[Fixed("--get"), Fixed("core.eol")]).reading_settings();
    /// Read how a repository's settings check a line-ending conversion.
    CONFIG_SAFECRLF = untrusted("config", &[Fixed("--get"), Fixed("core.safecrlf")]).reading_settings();
    /// Read whether a repository's settings check an encoding round trip.
    CONFIG_CHECK_ROUND_TRIP_ENCODING = untrusted("config", &[Fixed("--get"), Fixed("core.checkroundtripencoding")]).reading_settings();
    /// Read the attributes file a repository's settings name.
    CONFIG_ATTRIBUTES_FILE = untrusted("config", &[Fixed("--get"), Fixed("core.attributesfile")]).reading_settings();
    /// Read the conversion attributes of the paths on the input.
    CHECK_ATTR_CONVERSION = untrusted("check-attr", &CHECK_ATTR_CONVERSION_WORDS).fed(Feed::Paths).given_saw_settings();
    /// Read the conversion attributes of the paths on the input in a repository saw made.
    CHECK_ATTR_CONVERSION_IN_A_COPY = saw_owned("check-attr", &CHECK_ATTR_CONVERSION_WORDS).fed(Feed::Paths).given_saw_settings();
    /// Hash a file's bytes converted by git's rules for a path, in a repository saw made.
    HASH_OBJECT_CONVERTED_IN_A_COPY = saw_owned("hash-object", &[Joined("--path=", StoredPath), Fixed("--stdin")]).fed(Feed::Content).given_saw_settings();
    /// Name the branch a copy's HEAD names, for a replayed pull.
    PULL_CURRENT_BRANCH = saw_owned("symbolic-ref", &[Fixed("-q"), Fixed("HEAD")]).replaying_a_typed_command();
    /// Name the commit a copy's HEAD names, for a replayed pull.
    PULL_HEAD_COMMIT = saw_owned("rev-parse", &[Fixed("-q"), Fixed("--verify"), Fixed("HEAD")]).replaying_a_typed_command();
    /// List a copy's index paths, for a replayed pull.
    PULL_INDEX_PATHS = saw_owned("ls-files", &[Fixed("-z")]).replaying_a_typed_command();
    /// List a copy's conflicted index entries, for a replayed pull.
    PULL_UNMERGED_ENTRIES = saw_owned("ls-files", &[Fixed("-u"), Fixed("-z")]).replaying_a_typed_command();
    /// Tell whether one commit is an ancestor of another in a copy, for a replayed pull.
    PULL_IS_ANCESTOR = saw_owned("merge-base", &[Fixed("--is-ancestor"), Value(ObjectId), Value(ObjectId)]).replaying_a_typed_command();
    /// Refresh a copy's index, for a replayed pull.
    PULL_REFRESH_INDEX = saw_owned("update-index", &[Fixed("-q"), Fixed("--ignore-submodules"), Fixed("--refresh")]).replaying_a_typed_command();
    /// Tell whether a copy's files differ from its index, for a replayed pull.
    PULL_UNSTAGED_CHANGES = saw_owned("diff-files", &[Fixed("--quiet"), Fixed("--ignore-submodules")]).replaying_a_typed_command();
    /// Tell whether a copy's index differs from a commit, for a replayed pull.
    PULL_UNCOMMITTED_CHANGES = saw_owned("diff-index", &[Fixed("--cached"), Fixed("--quiet"), Fixed("--ignore-submodules"), Value(ObjectId), Fixed("--")])
        .replaying_a_typed_command();
    /// Find where a branch forked from the ref it pulls, in a copy, for a replayed pull.
    PULL_FORK_POINT = saw_owned("merge-base", &[Fixed("--fork-point"), Fixed("--"), Value(Text), Value(Text)]).replaying_a_typed_command();
    /// Name the upstream a copy's branch tracks, for a replayed pull.
    PULL_UPSTREAM = saw_owned("for-each-ref", &[Fixed("--format=%(upstream)"), Joined("refs/heads/", Text)]).replaying_a_typed_command();
    /// List a copy's remotes, for a replayed pull.
    PULL_REMOTE_NAMES = saw_owned("remote", &[]).replaying_a_typed_command();
    /// Find the best common ancestor of three commits in a copy, for a replayed pull.
    PULL_OCTOPUS_BASE = saw_owned("merge-base", &[Fixed("--octopus"), Value(ObjectId), Value(ObjectId), Value(ObjectId)]).replaying_a_typed_command();
    /// Move a copy's index and files from one commit to another, for a replayed pull.
    PULL_READ_TREE = saw_owned("read-tree", &[Fixed("-m"), Fixed("-u"), Fixed("--"), Value(ObjectId), Value(ObjectId)]).replaying_a_typed_command();
    /// Start a copy's unborn branch at a commit, for a replayed pull.
    PULL_START_THE_BRANCH = saw_owned("update-ref", &[Fixed("-m"), Fixed("initial pull"), Fixed("--"), Fixed("HEAD"), Value(ObjectId), Value(ObjectId)])
        .replaying_a_typed_command();
    /// Name a repository's git folder, whole.
    REV_PARSE_ABSOLUTE_GIT_DIR = untrusted("rev-parse", &[Fixed("--path-format=absolute"), Fixed("--absolute-git-dir")]);
    /// List a named settings file's settings, its includes followed.
    CONFIG_FILE_LIST_WITH_INCLUDES = untrusted("config", &[Fixed("--includes"), Fixed("--list"), Fixed("-z")]).reading_a_settings_file().reading_settings();
    /// Read whether a repository signs the commits made in it.
    CONFIG_COMMIT_SIGNING = untrusted("config", &[Fixed("--type=bool"), Fixed("--get"), Fixed("commit.gpgsign")]).reading_settings();
    /// Read whether the operator's global settings sign commits, as seen from a repository.
    CONFIG_GLOBAL_COMMIT_SIGNING = untrusted("config", &[Fixed("--global"), Fixed("--includes"), Fixed("--type=bool"), Fixed("--get"), Fixed("commit.gpgsign")]).reading_settings();
    /// List every setting a repository sees.
    CONFIG_LIST_IN_A_REPOSITORY = untrusted("config", &[Fixed("--list"), Fixed("-z")]).reading_settings();
    /// Read the template folder a `git init` in a folder copies from.
    CONFIG_TEMPLATE_DIR = untrusted("config", &[Fixed("--get"), Fixed("init.templateDir")]).reading_settings();
    /// Read whether a repository's maintenance runs prefetch.
    CONFIG_MAINTENANCE_PREFETCH = untrusted("config", &[Fixed("--type=bool"), Fixed("--get"), Fixed("maintenance.prefetch.enabled")]).reading_settings();
    /// Read whether a repository's commands also update its submodules.
    CONFIG_SUBMODULE_RECURSE = untrusted("config", &[Fixed("--type=bool"), Fixed("--get"), Fixed("submodule.recurse")]).reading_settings();
    /// List the name of each filter setting the repository's settings hold.
    CONFIG_FILTER_SETTING_NAMES = untrusted("config", &[Fixed("--name-only"), Fixed("-z"), Fixed("--get-regexp"), Fixed("^filter\\.")]).reading_settings();
    /// Read whether a filter driver is required.
    CONFIG_FILTER_REQUIRED = untrusted("config", &[Fixed("--type=bool"), Fixed("--get"), Joined("filter.", SettingName)]).reading_settings();
    /// Load a commit's tree into the index a copy is named.
    READ_TREE_IN_A_COPY = saw_owned("read-tree", &[Fixed("--"), Value(ObjectId)]);
    /// Write the files on the input from a copy's index into its working tree, converted as checked out.
    CHECKOUT_INDEX_IN_A_COPY = saw_owned("checkout-index", &[Fixed("-f"), Fixed("-z"), Fixed("--stdin")]).fed(Feed::Paths).given_saw_settings();
    /// Set the index entries on the input in the index a repository is named.
    UPDATE_INDEX_ENTRIES = untrusted("update-index", &[Fixed("-z"), Fixed("--index-info")]).fed(Feed::IndexEntries);
    /// Mark the paths on the input as left out of the folder in the index a repository is named.
    UPDATE_INDEX_LEFT_OUT = untrusted("update-index", &[Fixed("--skip-worktree"), Fixed("-z"), Fixed("--stdin")]).fed(Feed::Paths);
    /// Mark index entries as taken for unchanged.
    UPDATE_INDEX_ASSUMED_UNCHANGED = untrusted("update-index", &[Fixed("--assume-unchanged"), Fixed("-z"), Fixed("--stdin")]).fed(Feed::Paths);
    /// List the commits that changed the paths, newest first, from HEAD.
    LOG_PATH_COMMITS = untrusted("log", &[Fixed("-n100000"), Fixed("--format=%H"), Fixed("--")]).taking_paths();
    /// List the commits that changed the paths, newest first, from a commit.
    LOG_PATH_COMMITS_FROM = untrusted("log", &[Fixed("-n100000"), Fixed("--format=%H"), Value(ObjectId), Fixed("--")]).taking_paths();
    /// List the commits that changed the paths on every local and fetched origin branch, full history.
    LOG_PATH_COMMITS_ON_EVERY_BRANCH = untrusted("log", &[
        Fixed("-n100000"), Fixed("--format=%H"), Fixed("--exclude=refs/remotes/origin/HEAD"), Fixed("--exclude=refs/remotes/origin/notes"),
        Fixed("--exclude=refs/remotes/origin/notes/*"), Fixed("--exclude=refs/remotes/origin/replace/*"), Fixed("--glob=refs/remotes/origin/*"),
        Fixed("--branches"), Fixed("--full-history"), Fixed("--"),
    ]).taking_paths();
    /// List the commits on every local and fetched origin branch that write or remove a blob, with their raw changes.
    LOG_BLOB_CHANGES_ON_EVERY_BRANCH = untrusted("log", &[
        Fixed("-n100000"), Fixed("--format=%H"), Fixed("--diff-merges=separate"), Fixed("--raw"), Fixed("-z"), Fixed("--no-abbrev"),
        Joined("--find-object=", ObjectId), Fixed("--exclude=refs/remotes/origin/HEAD"), Fixed("--exclude=refs/remotes/origin/notes"),
        Fixed("--exclude=refs/remotes/origin/notes/*"), Fixed("--exclude=refs/remotes/origin/replace/*"), Fixed("--glob=refs/remotes/origin/*"),
        Fixed("--branches"), Fixed("--full-history"), Fixed("--"),
    ]).after(SHOW_ROOT);
    /// List the commits the commits on the input reach that write or remove a blob, with their raw changes.
    LOG_BLOB_CHANGES_REACHED = untrusted("log", &[
        Fixed("-n100000"), Fixed("--format=%H"), Fixed("--diff-merges=separate"), Fixed("--raw"), Fixed("-z"), Fixed("--no-abbrev"),
        Joined("--find-object=", ObjectId), Fixed("--full-history"), Fixed("--stdin"),
    ]).fed(Feed::ObjectIds).after(SHOW_ROOT);
    /// Name the latest commit the commits on the input reach that writes or removes a blob.
    LOG_LATEST_BLOB_CHANGE = untrusted("log", &[Fixed("-n1"), Fixed("--format=%H"), Fixed("--diff-merges=separate"), Joined("--find-object=", ObjectId), Fixed("--stdin")])
        .fed(Feed::ObjectIds)
        .after(SHOW_ROOT);
    /// List every object the commits on the input reach that the excluded ones do not.
    REV_LIST_OBJECTS_REACHED = untrusted("rev-list", &[Fixed("--objects"), Fixed("--no-object-names"), Fixed("--stdin")]).fed(Feed::ObjectIdsOrExcluded);
    /// Ask whether one commit is an ancestor of another.
    MERGE_BASE_IS_ANCESTOR = untrusted("merge-base", &[Fixed("--is-ancestor"), Value(ObjectId), Value(ObjectId)]);
    /// List the paths of the filter's kinds that differ between two commits, with renames split into a deletion and an addition.
    DIFF_NAMES_OF_KINDS_NO_RENAMES = untrusted("diff", &[Fixed("--name-only"), Fixed("-z"), Fixed("--no-renames"), Joined("--diff-filter=", DiffFilter), Value(ObjectId), Value(ObjectId), Fixed("--")]);
    /// Load a commit's tree into a private index.
    READ_TREE_OF_A_COMMIT = untrusted("read-tree", &[Fixed("--"), Value(ObjectId)]);
    /// Store the input's bytes in a blob and name it.
    HASH_OBJECT_STORED = untrusted("hash-object", &[Fixed("-w"), Fixed("--no-filters"), Fixed("--stdin")]).fed(Feed::Content);
    /// Store a commit's bytes and name the commit.
    HASH_OBJECT_COMMIT = untrusted("hash-object", &[Fixed("-t"), Fixed("commit"), Fixed("-w"), Fixed("--stdin")]).fed(Feed::Content);
    /// List the paths a private index holds among the paths given.
    LS_FILES_AT = untrusted("ls-files", &[Fixed("-z"), Fixed("--")]).taking_paths().given_saw_settings();
    /// Write a private index into a tree.
    WRITE_TREE = untrusted("write-tree", &[]);
    /// List every path that differs between two trees.
    DIFF_TREE_NAMES = untrusted("diff-tree", &[Fixed("--name-only"), Fixed("-r"), Fixed("-z"), Value(ObjectId), Value(ObjectId), Fixed("--")]);
    /// Make a commit of a tree on one parent.
    COMMIT_TREE_ON_A_PARENT = untrusted("commit-tree", &[Fixed("-p"), Value(ObjectId), Fixed("-m"), Value(Text), Fixed("--"), Value(ObjectId)]);
    /// Ask whether a ref exists.
    SHOW_REF_EXISTS = untrusted("show-ref", &[Fixed("--verify"), Fixed("--quiet"), Fixed("--"), Value(RefPattern)]);
    /// Point a new ref at a commit.
    UPDATE_REF_TO = untrusted("update-ref", &[Fixed("--"), Value(RefPattern), Value(ObjectId)]);
    /// Delete a ref, never the one it points at, while it still names the commit given.
    UPDATE_REF_DELETE = untrusted("update-ref", &[Fixed("--no-deref"), Fixed("-d"), Fixed("--"), Value(RefPattern), Value(ObjectId)]);
    /// Set one of a branch's settings in a repository's own settings file.
    CONFIG_BRANCH_SETTING = untrusted("config", &[Fixed("--local"), Fixed("--"), Value(SettingName), Value(Text)]);
    /// Take one of a branch's settings out of a repository's own settings file.
    CONFIG_BRANCH_SETTING_UNSET = untrusted("config", &[Fixed("--local"), Fixed("--unset-all"), Fixed("--"), Value(SettingName)]);
    /// List the remote and branch settings of every settings file git reads, included ones too.
    CONFIG_REMOTE_AND_BRANCH_SETTINGS_EVERYWHERE = untrusted("config", &[Fixed("--includes"), Fixed("--null"), Fixed("--get-regexp"), Fixed(r"^(remote|branch)\.")]).reading_settings();
    /// Apply the ref updates on the input to a repository in one transaction.
    UPDATE_REFS = untrusted("update-ref", &[Fixed("--stdin")]).fed(Feed::RefUpdates);
    /// List every path that differs between two commits, deletions included.
    DIFF_NAMES_BETWEEN = untrusted("diff", &[Fixed("--no-renames"), Fixed("--name-only"), Fixed("-z"), Value(ObjectId), Value(ObjectId), Fixed("--")]).in_a_git_dir();
    /// Write the files on the input from a copy's index to temporary files, converted as checked out.
    CHECKOUT_INDEX_TEMPORARY_IN_A_COPY = saw_owned("checkout-index", &[Fixed("-f"), Fixed("-z"), Fixed("--temp"), Fixed("--stdin")]).fed(Feed::Paths).given_saw_settings();
    /// List the files of a tree in a copy, below the paths given.
    LS_TREE_IN_A_COPY = saw_owned("ls-tree", &[Fixed("-r"), Fixed("-z"), Value(Revision), Fixed("--")]).taking_paths();
    /// Fetch for a replayed pull in a copy, through the operator's own transports.
    PULL_FETCH = operator_push("fetch", &[Fixed("--update-head-ok"), AsTyped]).replaying_a_typed_command();
    /// List the conflicted entries of a copy's index.
    LS_FILES_UNMERGED_IN_A_COPY = saw_owned("ls-files", &[Fixed("-s"), Fixed("-u"), Fixed("-z")]);
    /// Name the object a revision names in a copy, saying nothing when it names none.
    REV_PARSE_QUIETLY_IN_A_COPY = saw_owned("rev-parse", &[Fixed("--verify"), Fixed("--quiet"), Value(Revision)]);
    /// Store the bytes of files in a copy's working tree as blobs, unconverted.
    HASH_OBJECT_STORED_IN_A_COPY = saw_owned("hash-object", &[Fixed("-w"), Fixed("--no-filters"), Fixed("--")]).taking_paths();
    /// Name the best common ancestor of two commits in a copy.
    MERGE_BASE_OF_TWO_IN_A_COPY = saw_owned("merge-base", &[Fixed("--octopus"), Value(ObjectId), Value(ObjectId)]);
    /// List the paths that differ between two commits in a copy.
    DIFF_NAMES_IN_A_COPY = saw_owned("diff", &[Fixed("--name-only"), Fixed("-z"), Value(ObjectId), Value(ObjectId), Fixed("--")]);
    /// List every path a commit records in a copy.
    LS_TREE_NAMES_IN_A_COPY = saw_owned("ls-tree", &[Fixed("-r"), Fixed("-z"), Fixed("--name-only"), Value(ObjectId), Fixed("--")]);
    /// List each path that differs between two commits in a copy, with both modes.
    DIFF_RAW_IN_A_COPY = saw_owned("diff", &[Fixed("--raw"), Fixed("-z"), Fixed("--no-renames"), Value(ObjectId), Value(ObjectId), Fixed("--")]);
    /// Name the object a revision names, saying nothing when it names none.
    REV_PARSE_QUIETLY = untrusted("rev-parse", &[Fixed("--verify"), Fixed("--quiet"), Value(Revision)]);
    /// List the paths that differ between two commits.
    DIFF_NAMES_OF_A_COMMIT = untrusted("diff", &[Fixed("--name-only"), Fixed("-z"), Value(ObjectId), Value(ObjectId), Fixed("--")]);
    /// List every path a commit records.
    LS_TREE_NAMES_OF_A_COMMIT = untrusted("ls-tree", &[Fixed("-r"), Fixed("-z"), Fixed("--name-only"), Value(ObjectId), Fixed("--")]);
    /// Read the committer's name every scope of the repository's settings gives.
    CONFIG_USER_NAME = untrusted("config", &[Fixed("--get"), Fixed("user.name")]).reading_settings();
    /// Read the committer's email every scope of the repository's settings gives.
    CONFIG_USER_EMAIL = untrusted("config", &[Fixed("--get"), Fixed("user.email")]).reading_settings();
    /// Read a commit's raw headers and message.
    CAT_FILE_COMMIT = untrusted("cat-file", &[Fixed("commit"), Value(ObjectId)]);
    /// Write a signed commit of a tree on its parents, its message read from a file.
    COMMIT_TREE_SIGNED = untrusted("commit-tree", &[Fixed("-S"), Fixed("-F"), Value(AbsolutePath), EachAfter("-p", ObjectId), Fixed("--"), Value(ObjectId)]).signing_its_commit();
    /// Write an unsigned commit of a tree on its parents, its message read from a file.
    COMMIT_TREE_UNSIGNED = untrusted("commit-tree", &[Fixed("-F"), Value(AbsolutePath), EachAfter("-p", ObjectId), Fixed("--"), Value(ObjectId)]).signing_its_commit();
    /// Make the repository a signing probe commits in.
    INIT_SIGNING_PROBE = saw_owned("init", &[Fixed("-q"), Fixed("-b"), Fixed("main"), Fixed("--template="), Fixed("--"), Value(AbsolutePath)]);
    /// Make an empty signed commit in a signing probe.
    COMMIT_SIGNING_PROBE = saw_owned("commit", &[Fixed("--allow-empty"), Fixed("-q"), Fixed("-m"), Fixed("saw signing probe"), Fixed("-S")]).signing_its_commit();
    /// Read a commit saw made in a repository it owns.
    CAT_FILE_COMMIT_IN_A_COPY = saw_owned("cat-file", &[Fixed("commit"), Value(ObjectId)]);
    /// Ask whether the history is cut short.
    REV_PARSE_IS_SHALLOW = untrusted("rev-parse", &[Fixed("--is-shallow-repository")]);
    /// List the local tags that point at a commit, by short name.
    FOR_EACH_REF_TAGS_AT = untrusted("for-each-ref", &[Joined("--points-at=", ObjectId), Fixed("--format=%(refname:short)"), Fixed("--"), Fixed("refs/tags")]);
    /// Name the type of each object on the input.
    CAT_FILE_OBJECT_TYPES = untrusted("cat-file", &[Fixed("--batch-check=%(objectname) %(objecttype)")]).fed(Feed::ObjectIds);
    /// Name where a repository keeps the state of each operation git can leave in progress.
    REV_PARSE_OPERATION_PATHS = untrusted("rev-parse", &[
        Fixed("--git-path"), Fixed("MERGE_HEAD"), Fixed("--git-path"), Fixed("CHERRY_PICK_HEAD"), Fixed("--git-path"), Fixed("REVERT_HEAD"),
        Fixed("--git-path"), Fixed("rebase-merge"), Fixed("--git-path"), Fixed("rebase-apply"),
    ]).reading_settings();
    /// List what each commit on the input adds against the parent named beside it.
    DIFF_TREE_INTRODUCED = untrusted("diff-tree", &[Fixed("--stdin"), Fixed("-r"), Fixed("-z"), Fixed("--raw"), Fixed("--no-renames"), Fixed("--root")])
        .fed(Feed::CommitsAndParents);
    /// List what differs between two tree-ishes, every entry with its mode and id.
    DIFF_TREE_BETWEEN = untrusted("diff-tree", &[Fixed("-r"), Fixed("-z"), Fixed("--raw"), Fixed("--no-renames"), Value(ObjectId), Value(ObjectId), Fixed("--")]);
    /// List the commits, each with its parents, that the input's commits reach and its excluded ones do not.
    REV_LIST_PARENTS_BETWEEN = untrusted("rev-list", &[Fixed("--parents"), Fixed("--stdin")]).fed(Feed::ObjectIdsOrExcluded);
    /// List the commits, each with its parents, that the input's commits reach and neither its excluded ones nor a remote's tracking refs do.
    REV_LIST_PARENTS_PAST_A_REMOTE = untrusted("rev-list", &[Fixed("--parents"), Fixed("--stdin"), Fixed("--not"), Joined("--remotes=", Text)])
        .fed(Feed::ObjectIdsOrExcluded);
    /// List each ref under a prefix with the object it names.
    FOR_EACH_REF_NAMES_AND_IDS_UNDER = untrusted("for-each-ref", &[Fixed("--format=%(refname) %(objectname)"), Fixed("--"), Value(RefPattern)]);
    /// List every commit the input's commits reach with its parents, each parent before its children.
    REV_LIST_GRAPH = untrusted("rev-list", &[Fixed("--reverse"), Fixed("--topo-order"), Fixed("--parents"), Fixed("--stdin")]).fed(Feed::ObjectIds);
    /// Count the commits the input's commits reach and its excluded ones do not.
    REV_LIST_COUNT_BETWEEN = untrusted("rev-list", &[Fixed("--count"), Fixed("--stdin")]).fed(Feed::ObjectIdsOrExcluded);
    /// Count the objects the input's commits reach and its excluded ones do not.
    REV_LIST_OBJECT_COUNT_BETWEEN = untrusted("rev-list", &[Fixed("--objects"), Fixed("--count"), Fixed("--stdin")]).fed(Feed::ObjectIdsOrExcluded);
    /// Write a bundle at a whole path of what the input's names reach and its excluded ones do not, in a copy saw owns.
    BUNDLE_CREATE_IN_A_COPY = saw_owned("bundle", &[Fixed("create"), Fixed("--"), Value(AbsolutePath), Fixed("--stdin")]).fed(Feed::ObjectNames);
    /// Read a bundle at a whole path back against a copy saw owns.
    BUNDLE_VERIFY_IN_A_COPY = saw_owned("bundle", &[Fixed("verify"), Fixed("--"), Value(AbsolutePath)]);
    /// Read a bundle at a whole path into a copy saw owns, listing each ref it holds with its tip.
    BUNDLE_UNBUNDLE_IN_A_COPY = saw_owned("bundle", &[Fixed("unbundle"), Fixed("--"), Value(AbsolutePath)]);
    /// List the names of the refs whose history holds any of the commits.
    FOR_EACH_REF_NAMES_CONTAINING_ANY = untrusted("for-each-ref", &[Fixed("--format=%(refname)"), EachAfter("--contains", ObjectId)]);
    /// List every commit a branch or a pull-request ref reaches.
    REV_LIST_BRANCHES_AND_PULL_REFS = untrusted("rev-list", &[Fixed("--branches"), Fixed("--glob=refs/pull/*"), Fixed("--")]);
    /// Write every ref and the objects they reach to one bundle file at a whole path.
    BUNDLE_CREATE_EVERY_REF = untrusted("bundle", &[Fixed("create"), Fixed("--"), Value(AbsolutePath), Fixed("--all")]);
}

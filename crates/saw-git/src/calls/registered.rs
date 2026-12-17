//! Every git call saw makes, by its exact shape.

use super::Slot::{
    AbsolutePath, Count, DiffFilter, GitPathName, GithubRepository, LineRange, ObjectFormat, ObjectId, Pattern, RefPattern, Revision,
    RunFolderPath, ScopeFileVariable, SettingName, Text,
};
use super::Word::{Each, Fixed, Joined, Value};
use super::{Feed, Shape, Word};
use crate::contexts::Context;

const AS_STORED: &[&str] = &["-c", "core.commitGraph=false"];
/// Where a replay repository's copy writes its pack, from the repository's own folder.
pub const COPY_PACK: &str = "objects/pack/copy.pack";
const MERGE_STYLE_CONFLICTS: &[&str] = &["-c", "merge.conflictStyle=merge"];
const COMMIT_AND_DATE: Word = Fixed("--format=%H %cs");
const REF_TIPS: Word = Fixed("--format=%(refname)%00%(objectname)%00%(symref)");

const fn untrusted(subcommand: &'static str, words: &'static [Word]) -> Shape {
    Shape::new(Context::Untrusted, subcommand, words)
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
    /// Ask whether a place is in a work tree.
    REV_PARSE_IN_WORK_TREE = untrusted("rev-parse", &[Fixed("--is-inside-work-tree")]);
    /// Ask the working tree's top folder.
    REV_PARSE_TOP_LEVEL = untrusted("rev-parse", &[Fixed("--show-toplevel")]);
    /// Ask the repository's object format.
    REV_PARSE_OBJECT_FORMAT = untrusted("rev-parse", &[Fixed("--show-object-format")]);
    /// Name the object a revision names.
    REV_PARSE_REVISION = untrusted("rev-parse", &[Fixed("--verify"), Value(Revision)]);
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
    /// List every setting with its scope in the repository the operator's command acts on.
    CONFIG_LIST_WITH_SCOPE_OF_A_COMMAND = untrusted("config", &[Fixed("--list"), Fixed("--show-scope"), Fixed("-z")])
        .reading_settings().naming_the_commands_repository();
    /// List the name of every setting with its scope.
    CONFIG_LIST_NAMES_WITH_SCOPES = untrusted("config", &[Fixed("--list"), Fixed("--show-scope"), Fixed("--name-only"), Fixed("-z")]).reading_settings();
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
    /// List the paths the index names.
    LS_FILES = untrusted("ls-files", &[Fixed("-z")]);
    /// List the index's entries with their modes.
    LS_FILES_STAGE = untrusted("ls-files", &[Fixed("--stage"), Fixed("-z")]);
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
    /// List the paths HEAD stores.
    LS_TREE_HEAD_NAMES = untrusted("ls-tree", &[Fixed("-r"), Fixed("-z"), Fixed("--name-only"), Fixed("--full-tree"), Fixed("HEAD"), Fixed("--")]);
    /// List what HEAD stores at paths.
    LS_TREE_HEAD_AT = untrusted("ls-tree", &[Fixed("-r"), Fixed("-z"), Fixed("--full-tree"), Fixed("HEAD"), Fixed("--")]).taking_paths();
    /// List every version HEAD's history stored at paths.
    LOG_VERSIONS = untrusted("log", &[
        Fixed("HEAD"), Fixed("--root"), Fixed("-m"), Fixed("--no-renames"), Fixed("--format="), Fixed("--raw"), Fixed("-z"), Fixed("--no-abbrev"),
        Fixed("--"),
    ]).taking_paths();
    /// List the merges on every branch, tag and fetched branch with the paths each changed.
    LOG_MERGES = untrusted("log", &[
        Fixed("--merges"), Fixed("--branches"), Fixed("--tags"), Fixed("--remotes"), Fixed("--diff-merges=first-parent"), Fixed("--name-only"),
        Fixed("--format=%x01%H"),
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
    /// Count the commits HEAD reaches.
    REV_LIST_COUNT_HEAD = untrusted("rev-list", &[Fixed("--count"), Fixed("HEAD"), Fixed("--")]);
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
        Fixed("--diff-merges=first-parent"), Fixed("-s"), Joined("-n", Count), Joined("-S", Text), COMMIT_AND_DATE, Fixed("HEAD"), Fixed("--"),
    ])
    .after(AS_STORED)
    .taking_paths();
    /// Read the id, type and size of the objects named on the input, from the objects stored.
    STORED_OBJECT_SIZES = untrusted("cat-file", &[Fixed("--batch-check=%(objectname) %(objecttype) %(objectsize)")]).after(AS_STORED).fed(Feed::ObjectNames);
    /// Read the last commit that wrote one line of a file, from the objects stored.
    STORED_LINE_WRITTEN = untrusted("log", &[Fixed("-1"), Fixed("-s"), COMMIT_AND_DATE, Joined("-L", LineRange), Fixed("HEAD"), Fixed("--")]).after(AS_STORED);
    /// Read the last commit that changed paths, from the objects stored.
    STORED_LAST_CHANGE = untrusted("log", &[Fixed("-1"), COMMIT_AND_DATE, Fixed("HEAD"), Fixed("--")]).after(AS_STORED).taking_paths();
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
    /// Find the top of the working tree the operator's command acts on.
    REV_PARSE_TREE_OF_A_COMMAND = untrusted("rev-parse", &[Fixed("--show-toplevel"), Fixed("--show-prefix")]).naming_the_commands_repository();
    /// Name the branch checked out, without failing on a detached HEAD.
    SYMBOLIC_REF_BRANCH = untrusted("symbolic-ref", &[Fixed("--short"), Fixed("-q"), Fixed("HEAD")]);
    /// Name the remote a branch pushes to.
    FOR_EACH_REF_PUSH_REMOTE = untrusted("for-each-ref", &[Fixed("--format=%(push:remotename)"), Fixed("--"), Joined("refs/heads/", Text)]);
    /// Name the remote a branch fetches from.
    FOR_EACH_REF_UPSTREAM_REMOTE = untrusted("for-each-ref", &[Fixed("--format=%(upstream:remotename)"), Fixed("--"), Joined("refs/heads/", Text)]);
    /// List every address a remote pushes to.
    REMOTE_PUSH_ADDRESSES = untrusted("remote", &[Fixed("get-url"), Fixed("--push"), Fixed("--all"), Fixed("--"), Value(Text)]);
    /// Name the address git reaches for a repository, without reaching it.
    LS_REMOTE_ADDRESS = untrusted("ls-remote", &[Fixed("--get-url"), Fixed("--"), Value(Text)]);
}

//! Tests that git runs only a registered call, filled with values that fit its slots.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use saw_git::calls::{
    ALL, CAT_FILE_BATCH, CAT_FILE_BLOB, CAT_FILE_OBJECT_IDS, DIFF_NAMES, HASH_OBJECT, INIT_BARE, LS_FILES, MERGE_BASE, MERGE_TREE, PACK_OBJECTS, REV_LIST_OBJECTS,
    REV_LIST_PARENTS, REV_LIST_TREES_OF, REV_PARSE_REVISION, REPLAYED_CHECKOUT, SHOW_AUTHOR, STORED_COMMITS_CHANGING, STORED_LINE_WRITTEN, Settings, Shape, Slot, Word, registered_call,
};
use saw_git::objects_apart::ObjectFolders;
use saw_git::{Call, Context, Folders, GitError, Request, prepare};

const CONTEXTS: [Context; 4] = [Context::Untrusted, Context::SawOwned, Context::OperatorPush, Context::OperatorConfig];

fn sample(kind: Slot) -> &'static str {
    match kind {
        Slot::Revision => "HEAD",
        Slot::ObjectId => "0123456789abcdef0123456789abcdef01234567",
        Slot::Count => "5",
        Slot::Text => "needle",
        Slot::StoredPath => "a.js",
        Slot::LineRange => "3,3:a.js",
        Slot::Pattern => "^credential",
        Slot::RefPattern => "refs/heads/",
        Slot::SettingName => "extensions.worktreeConfig",
        Slot::AbsolutePath => if cfg!(windows) { r"C:\saw\repo.git" } else { "/saw/repo.git" },
        Slot::DiffFilter => "AM",
        Slot::GitPathName => "hooks",
        Slot::ScopeFileVariable => "GIT_CONFIG_GLOBAL",
        Slot::ObjectFormat => "sha1",
        Slot::GithubRepository => "https://github.com/your-org/your-repo.git",
        Slot::RunFolderPath => if cfg!(windows) { r"C:\saw\saw-run-abcdefgh\a-remote-scan\tmpabcdefgh\repo" } else { "/saw/saw-run-abcdefgh/a-remote-scan/tmpabcdefgh/repo" },
    }
}

fn filled(shape: &'static Shape) -> Call {
    let values: Vec<&str> = shape.slots().into_iter().map(sample).collect();
    shape.with(&values)
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| arg.to_string()).collect()
}

fn refused(context: Context, args: &[&str]) -> bool {
    matches!(registered_call(context, &strings(args)), Err(GitError::Refused(_)))
}

fn folders() -> Folders {
    Folders { empty_hooks: PathBuf::from("/nonexistent/hooks"), neutral: PathBuf::from("/nonexistent/neutral") }
}

#[test]
fn each_registered_call_writes_arguments_that_name_it_again() {
    for shape in ALL {
        let written = filled(shape).arguments().unwrap_or_else(|why| panic!("{}: {why}", shape.subcommand())).all();
        if shape.reads_a_settings_file() || shape.replays_a_typed_command() {
            continue;
        }
        let found = registered_call(shape.context(), &written).unwrap_or_else(|error| panic!("{written:?}: {error}"));
        assert!(std::ptr::eq(found.shape(), *shape), "{written:?} names another call");
    }
}

#[test]
fn a_call_that_takes_paths_ends_its_words_with_a_double_dash() {
    for shape in ALL.iter().filter(|shape| shape.takes_paths()) {
        let written = filled(shape).arguments().unwrap().all();
        assert_eq!(written.last().map(String::as_str), Some("--"), "{written:?}");
    }
}

#[test]
fn only_a_settings_read_runs_without_saws_own_settings() {
    for shape in ALL.iter().filter(|shape| matches!(shape.settings(), Settings::ReadsSettings | Settings::OperatorEnvironment)) {
        let written = filled(shape).arguments().unwrap().all();
        let reads_settings = shape.subcommand() == "config" || written.starts_with(&["remote".to_string(), "get-url".to_string()]) || written.iter().any(|word| word == "--git-path");
        assert!(reads_settings, "{written:?}");
        let operator = shape.settings() == Settings::OperatorEnvironment;
        assert_eq!(operator, shape.context() == Context::OperatorConfig, "{written:?}");
    }
}

#[test]
fn only_where_a_remote_goes_and_what_changed_are_asked_under_the_operators_settings_with_saws_own() {
    for shape in ALL.iter().filter(|shape| shape.settings() == Settings::HardenedWithOperatorSettings) {
        let written = filled(shape).arguments().unwrap().all();
        let asks_where = written.iter().any(|word| word.ends_with("get-url") || word.contains("remotename)"));
        let asks_what_changed = shape.subcommand() == "status" && written.iter().any(|word| word == "--no-optional-locks") && shape.takes_saw_settings();
        assert!(asks_where || asks_what_changed, "{written:?}");
    }
}

#[test]
fn every_earlier_way_past_the_option_rules_is_not_a_registered_call() {
    let unregistered: &[&[&str]] = &[
        &["--namespace", "x", "rev-parse", "HEAD"],
        &["--work-tree", "/elsewhere", "ls-files", "-z"],
        &["--super-prefix", "x/", "ls-files", "-z"],
        &["--exec-path=/elsewhere", "rev-parse", "HEAD"],
        &["--exec-path", "/elsewhere", "rev-parse", "HEAD"],
        &["--git-dir=/elsewhere", "rev-parse", "HEAD"],
        &["--git-dir", "/elsewhere", "ls-files", "-z"],
        &["--attr-source", "version", "-c", "alias.zz=!touch x", "zz"],
        &["-c", "alias.zz=!touch x", "zz"],
        &["-c", "core.fsmonitor=/elsewhere/run", "ls-files", "-z"],
        &["-c", "CORE.FSMONITOR=/elsewhere/run", "ls-files", "-z"],
        &["-ccore.pager=/elsewhere/run", "ls-files", "-z"],
        &["--config-env=core.pager=PAGER", "ls-files", "-z"],
        &["-c", "core.commitGraph=false", "-c", "core.sshCommand=x", "rev-parse", "--is-shallow-repository", "--is-bare-repository"],
        &["hash-object", "--no-filters", "--filters", "--stdin"],
        &["hash-object", "--no-filters", "--stdin", "--filters"],
        &["hash-object", "--no-filters", "--stdin", "--path=a"],
        &["cat-file", "--textc", "HEAD:a"],
        &["cat-file", "--filt", "HEAD:a"],
        &["log", "--outp=/elsewhere/x", "HEAD"],
        &["log", "--output=/elsewhere/x", "HEAD"],
        &["log", "--merges", "--branches", "--tags", "--remotes", "--diff-merges=first-parent", "--name-only", "--format=%x01%H", "--output=/x"],
        &["diff", "--ext", "HEAD", "HEAD~"],
        &["rev-list", "--show-sig", "--parents", "-n", "1", "HEAD"],
        &["rev-parse", "--git-path", "objects"],
        &["rev-parse", "--git-path", "hooks", "--git-path", "config"],
        &["rev-parse", "--output=/elsewhere/x"],
        &["rev-parse", "HEAD"],
        &["diff", "--name-only", "-z", "--diff-filter=AM", "x", "HEAD", "--"],
        &["diff", "--name-only", "-z", "--diff-filter=AM", "0123456789abcdef0123456789abcdef01234567", "0123456789abcdef0123456789abcdef01234567"],
        &["merge-base", "--octopus", "HEAD"],
        &["ls-tree", "-z", "--full-tree", "HEAD", "--", "--output=/x"],
        &["diff", "--unified=0", "--no-color", "HEAD", "HEAD~", "--", "a"],
        &["symbolic-ref", "HEAD", "--", "refs/heads/x"],
        &["symbolic-ref", "HEAD"],
        &["merge-base", "--octopus", "HEAD", "--output=/x"],
        &["for-each-ref", "--format=%(refname)", "--sort=refname"],
        &["config", "--get", "user.signingkey"],
        &["config", "--add", "a.b", "c"],
        &["checkout", "x"],
        &["status"],
        &["-p"],
    ];
    for args in unregistered {
        for context in CONTEXTS {
            assert!(refused(context, args), "{context:?} {args:?}");
        }
    }
}

#[test]
fn a_registered_call_runs_only_under_its_own_context() {
    for context in [Context::SawOwned, Context::OperatorPush, Context::OperatorConfig] {
        assert!(refused(context, &["rev-parse", "--verify", "HEAD"]), "{context:?}");
    }
    assert!(registered_call(Context::Untrusted, &strings(&["rev-parse", "--verify", "HEAD"])).is_ok());
    assert!(refused(Context::Untrusted, &["init", "-q"]));
}

#[test]
fn a_value_that_does_not_fit_its_slot_is_refused_before_git_runs() {
    let repo = Some(Path::new("/nonexistent/repo"));
    let calls = [
        REV_PARSE_REVISION.with(&["--output=/elsewhere/x"]),
        REV_PARSE_REVISION.with(&["-"]),
        REV_PARSE_REVISION.with(&[""]),
        REV_PARSE_REVISION.with(&["HEAD\0x"]),
        REV_PARSE_REVISION.with(&["HEAD", "HEAD"]),
        REV_PARSE_REVISION.call(),
        CAT_FILE_BLOB.with(&["HEAD:a.js"]),
        DIFF_NAMES.with(&["AM;", "HEAD", "HEAD~"]),
        DIFF_NAMES.with(&["AM", "x", "0123456789abcdef0123456789abcdef01234567"]),
        DIFF_NAMES.with(&["AM", "0123456789ABCDEF0123456789ABCDEF01234567", "0123456789abcdef0123456789abcdef01234567"]),
        DIFF_NAMES.with(&["AM", "0123456", "0123456789abcdef0123456789abcdef01234567"]),
        SHOW_AUTHOR.with(&["HEAD"]),
        REV_LIST_PARENTS.with(&["HEAD"]),
        MERGE_TREE.with(&["HEAD", "HEAD~"]),
        MERGE_BASE.with(&["HEAD", "--all"]),
        STORED_COMMITS_CHANGING.with(&["5x", "needle", "HEAD"]),
        STORED_COMMITS_CHANGING.with(&["5", "", "HEAD"]),
        STORED_COMMITS_CHANGING.with(&["5", "needle", "--output=/x"]),
        STORED_LINE_WRITTEN.with(&["--output=/x", "HEAD"]),
    ];
    for call in calls {
        let shown = call.shown();
        let prepared = prepare(&Request::new(repo, call), Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
        assert!(matches!(prepared, Err(GitError::Refused(_))), "{shown}");
    }
    let owned_folder = INIT_BARE.with(&["sha1", "repo.git"]);
    let prepared = prepare(&Request::new(None, owned_folder), Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new());
    assert!(matches!(prepared, Err(GitError::Refused(_))));
}

#[test]
fn a_replay_of_a_typed_command_is_never_read_from_a_command_line() {
    for args in [&["checkout", "x"][..], &["fetch", "origin"], &["merge", "--no-ff", "x"]] {
        for context in CONTEXTS {
            assert!(refused(context, args), "{context:?} {args:?}");
        }
    }
}

#[test]
fn a_replay_takes_only_the_options_a_replay_keeps() {
    let repo = Some(Path::new("/nonexistent/repo"));
    let offered = |options: &[&str]| {
        let mut request = Request::new(None, REPLAYED_CHECKOUT.with(&["-q", "x"]));
        request.typed_options = strings(options);
        let refused_as_given = matches!(prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new()), Err(GitError::Refused(_)));
        let mut elsewhere = Request::new(repo, LS_FILES.call());
        elsewhere.typed_options = strings(options);
        assert!(matches!(prepare(&elsewhere, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new()), Err(GitError::Refused(_))));
        refused_as_given
    };
    for refused_options in [&["-c", "core.hooksPath=/x"][..], &["-c", "HOOK.pre-commit.command=x"], &["-c"], &["--exec-path=/x"], &["-C", "/x"]] {
        assert!(offered(refused_options), "{refused_options:?}");
    }
    let written = REPLAYED_CHECKOUT.with(&["-q", "--", "a b"]).arguments().unwrap().all();
    assert_eq!(written, strings(&["checkout", "-q", "--", "a b"]));
}

#[test]
fn a_joined_value_may_start_with_a_dash_inside_its_one_argument() {
    let written = STORED_COMMITS_CHANGING.with(&["5", "--needle", "HEAD"]).arguments().unwrap().all();
    assert!(written.contains(&"-S--needle".to_string()), "{written:?}");
    assert!(written.contains(&"-n5".to_string()), "{written:?}");
}

#[test]
fn a_refusal_names_the_call_and_why() {
    let Err(GitError::Refused(message)) = registered_call(Context::Untrusted, &strings(&["checkout", "x"])) else { panic!("not refused") };
    assert_eq!(message, "saw refused to run git checkout x as UNTRUSTED: not one of the git calls saw makes");
    let asked = strings(&["rev-parse", "--verify", "--output=x"]);
    let Err(GitError::Refused(message)) = registered_call(Context::Untrusted, &asked) else { panic!("not refused") };
    assert_eq!(message, "saw refused to run git rev-parse --verify --output=x as UNTRUSTED: `--output=x` is not a revision");
}

#[test]
fn each_open_value_or_named_revision_ends_the_options_or_comes_before_the_paths() {
    let closed_sets = [Slot::Count, Slot::DiffFilter, Slot::GitPathName, Slot::ScopeFileVariable, Slot::ObjectFormat];
    let reading_no_paths = ["cat-file", "merge-base", "merge-tree", "symbolic-ref"];
    let reading_paths = ["diff", "log", "show", "rev-list", "ls-tree"];
    for shape in ALL {
        let words = shape.words();
        for (at, word) in words.iter().enumerate() {
            let open = match word {
                Word::Value(Slot::ObjectId) | Word::Each(Slot::ObjectId) => !reading_no_paths.contains(&shape.subcommand()),
                Word::Value(kind) | Word::Each(kind) => !closed_sets.contains(kind),
                Word::Fixed(fixed) => (*fixed == "HEAD" || fixed.starts_with("refs/")) && !reading_no_paths.contains(&shape.subcommand()),
                Word::Joined(..) | Word::EachAfter(..) | Word::AsTyped => false,
            };
            if !open {
                continue;
            }
            if shape.subcommand() == "rev-parse" {
                assert!(words[..at].contains(&Word::Fixed("--verify")), "{words:?}");
                continue;
            }
            let paths_follow = words[at + 1..].contains(&Word::Fixed("--"));
            let options_ended = words[..at].contains(&Word::Fixed("--")) && !reading_paths.contains(&shape.subcommand());
            assert!(paths_follow || options_ended, "{} {words:?}", shape.subcommand());
        }
    }
}

#[test]
fn a_call_reads_on_its_input_only_lines_of_its_declared_kind() {
    let repo = Some(Path::new("/nonexistent/repo"));
    let id = "0123456789abcdef0123456789abcdef01234567";
    let fed = |call: Call, input: &str| {
        let place = if call.shape().context() == Context::SawOwned { None } else { repo };
        let reads_the_index = call.shape().reads_the_index();
        let mut request = Request::new(place, call);
        request.stdin = Some(input.as_bytes().to_vec());
        request.object_folders = reads_the_index.then_some(ObjectFolders { own: Path::new("/saw/objects"), repository: Path::new("/nonexistent/repo/.git/objects") });
        prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &BTreeMap::new())
    };
    let refused = [
        (REV_LIST_TREES_OF.call(), "--alternate-refs\n".to_string()),
        (REV_LIST_TREES_OF.call(), format!("{id}\n--all\n")),
        (REV_LIST_TREES_OF.call(), "HEAD\n".to_string()),
        (REV_LIST_TREES_OF.call(), format!("^{id}\n")),
        (REV_LIST_OBJECTS.call(), "--alternate-refs\n".to_string()),
        (REV_LIST_OBJECTS.call(), format!("{id}\n\n^{id}\n")),
        (PACK_OBJECTS.with(&["/saw/pack"]), "--not\n".to_string()),
        (CAT_FILE_BATCH.call(), "--batch-all-objects\n".to_string()),
        (CAT_FILE_OBJECT_IDS.call(), "HEAD\n".to_string()),
        (LS_FILES.call(), "x\n".to_string()),
    ];
    for (call, input) in refused {
        let shown = call.shown();
        assert!(matches!(fed(call, &input), Err(GitError::Refused(_))), "{shown} {input:?}");
    }
    let admitted = [
        (REV_LIST_TREES_OF.call(), format!("{id}\n")),
        (REV_LIST_OBJECTS.call(), format!("{id}\n^{id}\n")),
        (PACK_OBJECTS.with(&["/saw/pack"]), format!("{id}\n^{id}\n")),
        (CAT_FILE_BATCH.call(), format!("{id}\nHEAD:a.js\n{id}^{{tree}}")),
        (HASH_OBJECT.call(), "--alternate-refs\n-x\0".to_string()),
        (LS_FILES.call(), String::new()),
    ];
    for (call, input) in admitted {
        let shown = call.shown();
        assert!(fed(call, &input).is_ok(), "{shown} {input:?}");
    }
    let Err(GitError::Refused(message)) = fed(REV_LIST_TREES_OF.call(), "--alternate-refs\n") else { panic!("not refused") };
    assert_eq!(message, "saw refused to run git rev-list --stdin --format=%T as UNTRUSTED: `--alternate-refs` on the input is not a whole object id");
}

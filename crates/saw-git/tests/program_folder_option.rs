//! Tests that no context lets a caller point git at a folder of programs to run.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_git::calls::{ALL, Shape, Slot, registered_call};
use saw_git::contexts::Where;
use saw_git::objects_apart::ObjectFolders;
use saw_git::{Call, Context, Folders, GitError, Request, prepare};

const CONTEXTS: [Context; 4] = [Context::Untrusted, Context::SawOwned, Context::OperatorPush, Context::OperatorConfig];

fn folders() -> Folders {
    Folders { empty_hooks: PathBuf::from("/nonexistent/hooks"), neutral: PathBuf::from("/nonexistent/neutral") }
}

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

fn request_for(shape: &'static Shape) -> Request<'static> {
    let place = (shape.context().place() == Where::AnyRepository && !shape.reads_a_settings_file()).then_some(Path::new("/nonexistent/repo"));
    let mut request = Request::new(place, filled(shape));
    if shape.reads_a_settings_file() {
        request.settings_file = Some(Path::new("/nonexistent/config"));
    }
    request.object_folders = shape.reads_the_index().then_some(ObjectFolders { own: Path::new("/saw/objects"), repository: Path::new("/nonexistent/repo/.git/objects") });
    request
}

#[test]
fn an_exec_path_is_refused_in_every_context() {
    for shape in ALL {
        let written = filled(shape).arguments().expect("the call is filled").all();
        for options in [&["--exec-path=/scanned/repo/bin"][..], &["--exec-path", "/scanned/repo/bin"], &["--no-pager", "--exec-path=/x"]] {
            let args: Vec<String> = options.iter().map(|arg| arg.to_string()).chain(written.iter().cloned()).collect();
            for context in CONTEXTS {
                assert!(matches!(registered_call(context, &args), Err(GitError::Refused(_))), "{args:?} as {} was not refused", context.name());
            }
        }
    }
}

#[test]
fn an_exec_path_a_caller_sets_in_the_environment_is_refused_in_every_context() {
    let named: BTreeMap<OsString, OsString> = [("GIT_EXEC_PATH".into(), "/scanned/repo/bin".into())].into();
    for shape in ALL {
        let private_index: BTreeMap<OsString, OsString> = shape.needs_a_private_index().then(|| ("GIT_INDEX_FILE".into(), "/saw/index".into())).into_iter().collect();
        let mut inherited: BTreeMap<OsString, OsString> = [("PATH".into(), "/bin".into()), ("GIT_EXEC_PATH".into(), "/usr/lib/git-core".into())].into();
        inherited.extend(private_index.clone());
        let mut callers = inherited.clone();
        callers.insert("GIT_EXEC_PATH".into(), "/scanned/repo/bin".into());
        let own_environment = (!private_index.is_empty()).then_some(&private_index);
        let mut request = request_for(shape);
        request.env = Some(&inherited);
        prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &inherited).expect("an inherited exec path is the operator's");
        for (env, repository_variables) in [(Some(&callers), None), (own_environment, Some(&named))] {
            let mut request = request_for(shape);
            request.env = env;
            request.operator_repository_variables = repository_variables;
            match prepare(&request, Some(Path::new("/usr/bin/git")), &folders(), &inherited) {
                Err(GitError::Refused(why)) => assert!(why.contains("GIT_EXEC_PATH"), "{why}"),
                other => panic!("GIT_EXEC_PATH for {} was not refused: {other:?}", request.call.shown()),
            }
        }
    }
}

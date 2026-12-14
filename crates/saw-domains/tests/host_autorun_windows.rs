//! The Windows start-up readers: command lines, task definitions, the Startup and Tasks folders, the
//! registry and the WMI consumers, each read from fixture data on any system.

use std::collections::BTreeMap;
use std::fs;

use saw_domains::host::autorun::entry::{AutorunEntry, WINDOWS_RUN_KEY, WINDOWS_SCHEDULED_TASK, WINDOWS_SERVICE, WINDOWS_STARTUP_FOLDER};
use saw_domains::host::autorun::windows::{command_shapes, entries, parse_task, split_command, RegistryReader, WindowsReaders};
use saw_platform::env::Environment;
use saw_platform::files::LocalDisk;
use saw_platform::programs::{Asker, Finished};
use saw_platform::registry::{Data, Hive};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

struct FixtureRegistry;

impl RegistryReader for FixtureRegistry {
    fn values(&self, hive: Hive, key: &str, wow64: bool) -> Option<Vec<(String, Data)>> {
        match (hive, key, wow64) {
            (Hive::CurrentUser, RUN, false) => Some(vec![
                ("updater".to_string(), Data::Text(r"C:\Users\Public\up.exe /silent".to_string())),
                ("list".to_string(), Data::Texts(vec!["a".to_string()])),
            ]),
            (Hive::LocalMachine, RUN, true) => None,
            (Hive::LocalMachine, key, false) if key == format!(r"{SERVICES}\agent") => Some(vec![
                ("ImagePath".to_string(), Data::Text(r"C:\agent.exe".to_string())),
                ("Start".to_string(), Data::Number(2)),
                ("Type".to_string(), Data::Number(0x10)),
            ]),
            _ => Some(Vec::new()),
        }
    }
    fn subkeys(&self, _hive: Hive, key: &str) -> Option<Vec<String>> {
        (key == SERVICES).then(|| vec!["agent".to_string(), "empty".to_string()])
    }
}

struct WmiAnswer(Option<Finished>);

impl Asker for WmiAnswer {
    fn ask(&self, argv: &[String]) -> Option<Finished> {
        assert_eq!(argv[0], "powershell");
        self.0.clone()
    }
}

fn sandbox_env(isolated: &Isolated) -> Environment {
    let mut variables: BTreeMap<String, String> = isolated.sandbox().env().variables().clone();
    variables.insert("APPDATA".to_string(), isolated.root().join("AppData").display().to_string());
    variables.insert("SystemRoot".to_string(), isolated.root().join("Windows").display().to_string());
    Environment::from_variables(variables)
}

fn locations(found: &[AutorunEntry]) -> Vec<&str> {
    found.iter().map(|entry| entry.location.as_str()).collect()
}

#[test]
fn a_command_line_splits_as_create_process_reads_its_program() {
    assert_eq!(split_command(r#""C:\Program Files\a.exe" -x "y z"w"#), [r"C:\Program Files\a.exe", "-x", "\"y z\"", "w"]);
    assert_eq!(split_command(r"C:\Program Files\a.exe -x"), [r"C:\Program Files\a.exe", "-x"]);
    assert_eq!(split_command("notepad a.txt"), ["notepad", "a.txt"]);
    assert_eq!(split_command(r#"run.exe "open"#), ["run.exe", "\"open"]);
    assert!(split_command("   ").is_empty());
}

#[test]
fn a_task_definition_gives_its_actions_triggers_and_whether_it_hides() {
    let xml = "<?xml version=\"1.0\"?><Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Triggers><LogonTrigger/>\
               <BootTrigger/><LogonTrigger/></Triggers><Settings><Hidden>true</Hidden></Settings><Actions><Exec><Command> a.exe </Command>\
               <Arguments>-q</Arguments></Exec></Actions></Task>";
    let task = parse_task(xml.as_bytes()).expect("a task definition");
    assert_eq!(task.actions, [("a.exe".to_string(), "-q".to_string())]);
    assert_eq!(task.triggers, ["at-logon", "at-boot"]);
    assert!(task.hidden);
    assert_eq!(parse_task(b"<Other/>"), None);
    assert_eq!(parse_task(b"not xml"), None);
}

#[test]
fn every_windows_surface_is_read_from_the_fixture_machine() {
    let isolated = Isolated::new("windows-surfaces").expect("sandbox");
    let env = sandbox_env(&isolated);
    let startup = isolated.folder("AppData/Microsoft/Windows/Start Menu/Programs/Startup").expect("startup folder");
    fs::write(startup.join("run.bat"), "start C:\\x.exe\r\n").expect("startup file");
    fs::write(startup.join("desktop.ini"), "[x]").expect("desktop.ini");
    let tasks = isolated.folder("Windows/System32/Tasks/Vendor").expect("tasks folder");
    fs::write(tasks.join("job"), "<Task><Actions><Exec><Command>job.exe</Command></Exec></Actions></Task>").expect("task");
    fs::write(tasks.join("broken"), "<Task>").expect("broken task");
    let wmi = WmiAnswer(Some(Finished { code: Some(0), stdout: br#"{"kind":"script","name":"w","script":"x"}"#.to_vec(), stderr: Vec::new() }));
    let readers = WindowsReaders { registry: &FixtureRegistry, env: &env, programs: &wmi };
    let mut unread = Vec::new();
    let found = entries(&mut unread, &readers);
    assert_eq!(locations(&found), [WINDOWS_RUN_KEY, WINDOWS_STARTUP_FOLDER, WINDOWS_SCHEDULED_TASK, WINDOWS_SERVICE, "windows-wmi-consumer"]);
    assert_eq!(found[0].argv, [r"C:\Users\Public\up.exe", "/silent"]);
    assert_eq!(found[0].path.to_string_lossy(), format!(r"HKCU\{RUN}\updater"));
    assert_eq!(found[1].body, "start C:\\x.exe\r\n");
    assert_eq!(found[4].notes, "runs a script");
    assert_eq!(texts(&unread), [format!(r"HKLM\WOW6432Node\{RUN}"), tasks.join("broken").display().to_string()]);
}

#[test]
fn a_wmi_query_that_fails_leaves_the_subscriptions_unread() {
    let isolated = Isolated::new("windows-wmi").expect("sandbox");
    let env = isolated.sandbox().env().clone();
    let readers = WindowsReaders { registry: &FixtureRegistry, env: &env, programs: &WmiAnswer(None) };
    let mut unread = Vec::new();
    entries(&mut unread, &readers);
    assert!(texts(&unread).contains(&"WMI root\\subscription".to_string()));
}

#[test]
fn an_encoded_command_from_a_public_folder_is_named_twice() {
    let isolated = Isolated::new("windows-shapes").expect("sandbox");
    let env = isolated.sandbox().env().clone();
    let disk = LocalDisk::new(env.home());
    let line = ["C:\\Users\\Public\\p.exe ", "powershell -e", "nc ", "SQBFAFgAIAAoAE4AZQB3AC0A"].concat();
    let mut entry = AutorunEntry::new(WINDOWS_RUN_KEY, "HKCU\\x");
    entry.argv = split_command(&line);
    entry.shell_lines = vec![line];
    let reasons = command_shapes(&entry, &env, &disk).expect("patterns answer");
    assert_eq!(reasons, ["runs an encoded PowerShell command", "runs code from a folder any program can write to"]);
    entry.location = "launch-agent".to_string();
    assert!(command_shapes(&entry, &env, &disk).expect("patterns answer").is_empty());
}

fn texts(items: &[SurrogateText]) -> Vec<String> {
    items.iter().map(SurrogateText::with_surrogates_replaced).collect()
}

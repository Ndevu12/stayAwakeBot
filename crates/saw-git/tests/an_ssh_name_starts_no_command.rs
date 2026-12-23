//! Tests that reading what an SSH name stands for starts no command the operator's SSH settings name.
#![cfg(unix)]

use std::fs;

use saw_git::remote::{host_behind, ssh_place};
use saw_platform::sandbox::Isolated;

/// Give the host found for `git@work` under these settings, and whether their command ran.
fn host_under(isolated: &Isolated, settings: &str) -> (Option<String>, bool) {
    let home = isolated.folder("home/.ssh").unwrap();
    let ran = isolated.root().join("ran");
    let _ = fs::remove_file(&ran);
    let command = format!("touch {}", ran.display());
    fs::write(home.join("more"), format!("Match exec \"{command}\"\n  User x\n")).unwrap();
    let written = settings.replace("COMMAND", &command).replace("MORE", &home.join("more").display().to_string());
    fs::write(home.join("config"), format!("{written}\nHost work\n  HostName github.com\n")).unwrap();
    let mut environment = isolated.sandbox().env().os_variables().clone();
    environment.insert("HOME".into(), isolated.root().join("home").into_os_string());
    let place = ssh_place("git@work:acme/app.git").expect("an SSH address");
    (host_behind(&place, &environment), ran.exists())
}

#[test]
fn no_spelling_of_a_line_that_can_run_a_command_starts_it() {
    let isolated = Isolated::new("ssh-name-commands").unwrap();
    let lines = [
        "Match exec \"COMMAND\"",
        "match exec \"COMMAND\"",
        "Match=exec \"COMMAND\"",
        "=Match exec \"COMMAND\"",
        "\"Match\" exec \"COMMAND\"",
        "Ma\"tch\" exec \"COMMAND\"",
        "\"\" Match exec \"COMMAND\"",
        "Match e\"xe\"c \"COMMAND\"",
        "Match !exec \"COMMAND\"",
        "\rMatch exec \"COMMAND\"",
        "Host work\n\t Match host * exec \"COMMAND\"",
        "Include MORE",
        "In\"clude\" MORE",
    ];
    for line in lines {
        assert_eq!(host_under(&isolated, line), (None, false), "{line:?}");
    }
}

#[test]
fn settings_that_only_name_hosts_give_the_host_also_beside_a_command_ssh_runs_when_it_connects() {
    let isolated = Isolated::new("ssh-name-hosts").unwrap();
    for line in ["", "# Match exec \"COMMAND\"", "Host *\n  ProxyCommand COMMAND\n  LocalCommand COMMAND\n  PermitLocalCommand yes", "Host matchbox included"] {
        assert_eq!(host_under(&isolated, line), (Some("github.com".to_string()), false), "{line:?}");
    }
}

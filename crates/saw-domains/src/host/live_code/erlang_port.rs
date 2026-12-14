//! Tells a shell the Erlang VM runs for one of its own port programs, read from the packaged list of
//! those programs.

use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

use saw_platform::processes::Process;
use saw_utils::data_value::Value;
use saw_utils::yaml;

const PACKAGED_PORT_PROGRAMS: &str = include_str!("../../../../../src/stayawake/bots/security/data/erlang_port_programs.yml");

/// The port programs and the processes that start them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortPrograms {
    pub port_argvs: BTreeSet<Vec<String>>,
    pub spawn_argvs: BTreeSet<Vec<String>>,
    pub helpers: BTreeSet<String>,
    pub vms: BTreeSet<String>,
}

fn names(data: &Value, field: &str) -> Result<BTreeSet<String>, String> {
    let listed = data.get(field);
    let items: Option<Vec<String>> = listed.as_ref().and_then(Value::as_list).filter(|items| !items.is_empty()).and_then(|items| {
        items.iter().map(|name| name.as_text().filter(|name| !name.is_empty()).map(String::from)).collect()
    });
    items.map(|items| items.into_iter().collect()).ok_or_else(|| format!("erlang port programs need a non-empty list of names in `{field}`"))
}

fn port(raw: &Value, shells: &BTreeSet<String>) -> Result<(Vec<Vec<String>>, Vec<String>), String> {
    let argv: Option<Vec<String>> = raw.as_map().and(raw.get("argv")).as_ref().and_then(Value::as_list).filter(|items| !items.is_empty()).and_then(|items| {
        items.iter().map(|word| word.as_text().filter(|word| !word.is_empty()).map(String::from)).collect()
    });
    let spawned_as = raw.as_map().and(raw.get("spawned_as")).and_then(|value| value.as_text().filter(|text| !text.is_empty()).map(String::from));
    let (Some(argv), Some(spawned_as)) = (argv, spawned_as) else {
        return Err(format!("erlang port program entry needs `argv` and `spawned_as`: {}", raw.repr_text()));
    };
    let port_argvs = shells.iter().map(|shell| std::iter::once(shell.clone()).chain(argv.iter().cloned()).collect()).collect();
    Ok((port_argvs, vec!["sh".to_string(), "-c".to_string(), spawned_as]))
}

/// List what main iterates a value as: a list's items, a map's keys or a text's characters. Takes the
/// value. Returns them, none for any other value.
fn entries_of(value: &Value) -> Vec<Value> {
    match value {
        Value::List(items) => items.iter().collect(),
        Value::Map(entries) => entries.iter().map(|(key, _)| key).collect(),
        Value::Text(text) => text.chars().map(|ch| Value::Text(ch.to_string())).collect(),
        _ => Vec::new(),
    }
}

/// Read the port programs from their data's text. Takes the text. Returns them, or why the data is
/// malformed.
pub fn port_programs_from_text(text: &str) -> Result<PortPrograms, String> {
    let data = yaml::load(text).map_err(|error| error.to_string())?;
    let shells = names(&data, "shells")?;
    let entries = data.get("ports").map(|ports| entries_of(&ports)).unwrap_or_default();
    let ports = entries.iter().map(|raw| port(raw, &shells)).collect::<Result<Vec<_>, String>>()?;
    if ports.is_empty() {
        return Err("erlang port programs need at least one entry in `ports`".to_string());
    }
    Ok(PortPrograms {
        port_argvs: ports.iter().flat_map(|(argvs, _)| argvs.iter().cloned()).collect(),
        spawn_argvs: ports.into_iter().map(|(_, spawn)| spawn).collect(),
        helpers: names(&data, "helpers")?,
        vms: names(&data, "vms")?,
    })
}

/// Read the packaged port programs. Returns them, or why the data is malformed.
pub fn port_programs() -> Result<&'static PortPrograms, String> {
    static PROGRAMS: OnceLock<Result<PortPrograms, String>> = OnceLock::new();
    PROGRAMS.get_or_init(|| port_programs_from_text(PACKAGED_PORT_PROGRAMS)).as_ref().map_err(Clone::clone)
}

/// Find the process that started a process. Takes the process and every process by pid. Returns
/// it, or None when it is unknown, has no readable arguments, or started after the process.
fn parent<'p>(process: &Process, processes_by_pid: &HashMap<u32, &'p Process>) -> Option<&'p Process> {
    let identity = process.identity.as_ref()?;
    let parent = *processes_by_pid.get(&identity.ppid)?;
    let parent_identity = parent.identity.as_ref()?;
    if parent.argv_unreadable || parent.argv.is_empty() || parent_identity.start_time > identity.start_time {
        return None;
    }
    Some(parent)
}

/// Tell whether a process is a shell the Erlang VM runs for one of its own port programs: its
/// arguments are that port program's, its parent is the VM's helper, or the shell the helper runs
/// the port's command in, and the helper's parent is the VM. Takes the process, every process by pid
/// and the port programs. Returns false when any of them cannot be read.
pub fn runs_for_the_erlang_vm(process: &Process, processes_by_pid: &HashMap<u32, &Process>, programs: &PortPrograms) -> bool {
    if !programs.port_argvs.contains(&process.argv) {
        return false;
    }
    let mut helper = parent(process, processes_by_pid);
    if let Some(shell) = helper.filter(|shell| programs.spawn_argvs.contains(&shell.argv)) {
        helper = parent(shell, processes_by_pid);
    }
    let Some(helper) = helper.filter(|helper| programs.helpers.contains(&helper.argv[0])) else {
        return false;
    };
    parent(helper, processes_by_pid).is_some_and(|vm| programs.vms.contains(vm.argv[0].rsplit('/').next().unwrap_or_default()))
}

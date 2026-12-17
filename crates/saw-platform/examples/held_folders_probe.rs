//! Read one JSON request a line and print how saw-platform's held folders, entry owners, immutable
//! flag, mount table and denial places answer it. Used to compare with `main`.

#[cfg(unix)]
mod probe {
    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::ffi::OsStr;
    use std::io::{self, BufRead};
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    use saw_platform::env::Environment;
    use saw_platform::files::trusted_ancestor;
    use saw_platform::host_denial::{self, Holder};
    use saw_platform::mount_points::{mount_points, mount_points_in};
    use saw_platform::programs::{Finished, Invocation, RunError};
    use saw_platform::sandbox::write::{self, FdinfoSource, Folder, MountIdReaders};
    use serde_json::{Value, json};

    fn path(value: &Value) -> PathBuf {
        PathBuf::from(value.as_str().unwrap_or_default())
    }

    fn done<T>(result: io::Result<T>, shown: impl Fn(T) -> Value) -> Value {
        result.map_or_else(|_| json!("failed"), |value| json!(["done", shown(value)]))
    }

    fn bytes(text: &OsStr) -> Value {
        json!(text.as_bytes())
    }

    fn held_answer(held: &mut Folder, op: &Value, env: &Environment) -> Value {
        match op[0].as_str().unwrap_or_default() {
            "owned_by" => done(held.owned_by(env), |owner| json!(match owner { Holder::Root => "root", Holder::Operator => "self", Holder::Other => "other" })),
            "device" => done(held.device(), |device| json!(device)),
            "is_at" => json!(held.is_at(&path(&op[1]))),
            "settle_at" => json!(held.settle_at(&path(&op[1]))),
            "make_writable" => json!(held.make_writable()),
            "names" => done(held.names(), |names| json!(names.iter().map(|n| bytes(n)).collect::<Vec<_>>())),
            "remove_at" => done(held.remove_at(&path(&op[1])), |()| Value::Null),
            "read_regular" => done(held.read_regular_entry(OsStr::new(op[1].as_str().unwrap_or_default()), op[2].as_u64().unwrap_or_default()), |read| json!(read)),
            "remove_on_one_device" => {
                let device = op[2].as_u64().map_or_else(|| held.device(), Ok).unwrap_or_default();
                let mounts: BTreeSet<PathBuf> = op[3].as_array().into_iter().flatten().map(path).collect();
                let fdinfo = match &op[5][1] {
                    Value::Bool(false) => FdinfoSource::Off,
                    Value::String(folder) => FdinfoSource::Folder(std::path::Path::new(folder.as_str())),
                    _ => FdinfoSource::System,
                };
                let readers = MountIdReaders { statx: op[5][0].as_bool().unwrap_or(true), fdinfo };
                json!(held.remove_on_one_device_with(OsStr::new(op[1].as_str().unwrap_or_default()), device, &mounts, &path(&op[4]), readers))
            }
            _ => json!("unknown"),
        }
    }

    /// Change the flag for real, or with each command answered by the request's script. Answers
    /// whether it changed, and the commands asked.
    fn scripted_flag_change(request: &Value, set: bool) -> Value {
        let target = path(&request["path"]);
        if request["answers"].is_null() {
            let changed = if set { host_denial::set_immutable(&target) } else { host_denial::clear_immutable(&target) };
            return json!([changed, []]);
        }
        let answers: RefCell<Vec<Value>> = RefCell::new(request["answers"].as_array().cloned().unwrap_or_default().into_iter().rev().collect());
        let asked = RefCell::new(Vec::new());
        let run = |invocation: &Invocation| -> Result<Finished, RunError> {
            let command: Vec<String> = std::iter::once(invocation.program.as_os_str()).chain(invocation.arguments()).map(|part| part.to_string_lossy().into_owned()).collect();
            asked.borrow_mut().push(command);
            let answer = answers.borrow_mut().pop().unwrap_or(Value::Null);
            Ok(Finished { code: answer[0].as_i64().map(|code| code as i32), stdout: answer[1].as_str().unwrap_or_default().as_bytes().to_vec(), stderr: Vec::new() })
        };
        let changed = if set { host_denial::set_immutable_with(&target, &run) } else { host_denial::clear_immutable_with(&target, &run) };
        json!([changed, asked.into_inner()])
    }

    fn answer(request: &Value, env: &Environment) -> Value {
        let target = path(&request["path"]);
        let owner = request["owner"].as_u64().unwrap_or_default() as u32;
        match request["action"].as_str().unwrap_or_default() {
            "trusted_ancestor" => json!(trusted_ancestor(&target)),
            "can_write_into" => json!(host_denial::can_write_into(&target)),
            "privileged" => json!([host_denial::privileged(), host_denial::lock_needs_privilege()]),
            "mount_points" => {
                let table: Option<Vec<u8>> = request["table"].as_array().map(|all| all.iter().map(|b| b.as_u64().unwrap_or_default() as u8).collect());
                let found = table.map_or_else(mount_points, |table| mount_points_in(&table));
                json!(found.iter().map(|p| bytes(p.as_os_str())).collect::<Vec<_>>())
            }
            "set_immutable" => scripted_flag_change(request, true),
            "clear_immutable" => scripted_flag_change(request, false),
            "owner_of" => done(write::owner_of(&target), |uid| json!(uid)),
            "give_to" => done(write::give_to(&target, &owner), |()| Value::Null),
            "give_to_root" => done(write::give_to_root(&target), |()| Value::Null),
            "close_to_writes" => done(write::close_to_writes(&target), |()| Value::Null),
            "open_to_its_owner" => done(write::open_to_its_owner(&target), |()| Value::Null),
            "reachable_by" => json!(write::reachable_by(&target, &owner)),
            "hold_entry" => done(write::hold_entry(&target, request["is_folder"].as_bool().unwrap_or_default()), |_| Value::Null),
            "held" => match write::hold(&target) {
                Ok(mut held) => json!(request["ops"].as_array().into_iter().flatten().map(|op| held_answer(&mut held, op, env)).collect::<Vec<_>>()),
                Err(_) => json!("failed"),
            },
            _ => json!("unknown"),
        }
    }

    pub fn main() {
        let env = Environment::from_process();
        for line in io::stdin().lock().lines() {
            let request: Value = serde_json::from_str(&line.expect("a request line")).expect("the request is JSON");
            println!("{}", answer(&request, &env));
        }
    }
}

fn main() {
    #[cfg(unix)]
    probe::main();
}

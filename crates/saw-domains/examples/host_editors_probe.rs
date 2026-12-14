//! Answer editor, staging kit, risky command and autorun provenance questions given as JSON lines.
//! Used to compare with `main`.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};

use saw_domains::host::autorun::provenance::{self, AutorunEntry, Machine, SawsOwn};
use saw_domains::host::{app_data, editors, risky_commands, staging_kit};
use saw_platform::env::Environment;
use saw_platform::files::LocalDisk;
use saw_platform::programs::{Asker, Finished};
use saw_utils::json::reading::loads;
use serde_json::{Value, json};

struct Scripted {
    outputs: Value,
    asked: RefCell<Vec<Vec<String>>>,
}

impl Asker for Scripted {
    fn ask(&self, argv: &[String]) -> Option<Finished> {
        self.asked.borrow_mut().push(argv.to_vec());
        let given = self.outputs.get(&argv[0])?.as_array()?;
        Some(Finished {
            code: given.first()?.as_i64().map(|code| code as i32),
            stdout: given.get(1)?.as_str()?.as_bytes().to_vec(),
            stderr: Vec::new(),
        })
    }
}

struct Told {
    hook: bool,
    schedule: bool,
}

impl SawsOwn for Told {
    fn is_installed_hook(&self, _script: &str) -> bool {
        self.hook
    }

    fn is_saws_schedule(&self, _path: &Path) -> bool {
        self.schedule
    }
}

fn shown(paths: &[PathBuf]) -> Vec<String> {
    paths.iter().map(|path| path.display().to_string()).collect()
}

fn answer(case: &Value) -> Result<Value, String> {
    let text = |key: &str| case[key].as_str().unwrap_or_default().to_string();
    let env = Environment::from_variables(serde_json::from_value::<BTreeMap<String, String>>(case["env"].clone()).unwrap_or_default());
    let disk = LocalDisk::new(env.home());
    Ok(match case["ask_about"].as_str().unwrap_or_default() {
        "order" => json!(risky_commands::RISKY_IN_ORDER.as_slice()),
        "risky" => json!([risky_commands::invoked_by(&text("rule")).map_err(|e| e.to_string())?, risky_commands::named_in(&text("rule")).map_err(|e| e.to_string())?]),
        "anywhere" => json!(risky_commands::named_anywhere(&text("text")).map_err(|e| e.to_string())?),
        "data_folders" => json!([shown(&app_data::user_data_folders(&env)), shown(&app_data::sandboxed_data_folders(&env))]),
        "editors" => {
            let bases: Option<Vec<PathBuf>> = case["bases"].as_array().map(|bases| bases.iter().filter_map(Value::as_str).map(PathBuf::from).collect());
            let found = editors::installed(bases.as_deref(), &env);
            let listed: Vec<Value> = found.editors.iter().map(|editor| json!([editor.name, editor.settings.display().to_string()])).collect();
            json!({"editors": listed, "unreadable": shown(&found.unreadable), "not_modelled": found.not_modelled})
        }
        "kits" => {
            let kits = staging_kit::kits().map_err(|e| e.to_string())?;
            json!(kits.iter().map(|kit| json!([kit.manifest, kit.only_keys, kit.packages])).collect::<Vec<_>>())
        }
        "kits_from_text" => match staging_kit::kits_from_text(&text("text")) {
            Ok(kits) => json!(kits.len()),
            Err(why) => json!(["error", why]),
        },
        "holds" => match staging_kit::holds_a_kit(Path::new(&text("folder"))) {
            Ok(held) => json!(held),
            Err(staging_kit::KitError::Unreadable(_)) => json!(["error", "OSError"]),
            Err(staging_kit::KitError::MalformedData(_)) => json!(["error", "ValueError"]),
        },
        "is_a_kit" => {
            let held = loads(&text("held")).map_err(|e| e.to_string())?;
            json!(staging_kit::is_a_kit(&text("manifest"), &held).map_err(|e| e.to_string())?)
        }
        "beside" => {
            let location = PathBuf::from(text("location"));
            match (staging_kit::held_aside(&location), staging_kit::being_removed(&location)) {
                (Ok(held), Ok(removing)) => json!([shown(&held), shown(&removing)]),
                _ => json!(["error", "OSError"]),
            }
        }
        "classify" => json!(provenance::classify_path(&text("path"), &env, &disk).map_err(|e| e.to_string())?.as_str()),
        "attribute" => {
            let programs = Scripted { outputs: case["outputs"].clone(), asked: RefCell::new(Vec::new()) };
            let saws_own = Told { hook: case["hook"].as_bool().unwrap_or(false), schedule: case["schedule"].as_bool().unwrap_or(false) };
            let machine = Machine { env: &env, disk: &disk, programs: &programs, saws_own: &saws_own };
            let entry_path = PathBuf::from(case["entry"]["path"].as_str().unwrap_or_default());
            let entry = AutorunEntry {
                location: case["entry"]["location"].as_str().unwrap_or_default(),
                path: &entry_path,
                exec_path: case["entry"]["exec_path"].as_str(),
                script: case["entry"]["script"].as_str().unwrap_or_default(),
            };
            let found = provenance::attribute(&entry, &machine).map_err(|e| e.to_string())?;
            json!([found.exec_class.as_str(), found.owner, found.signed, found.attributed(), programs.asked.into_inner()])
        }
        other => return Err(format!("no such question: {other}")),
    })
}

fn main() -> Result<(), String> {
    for line in io::stdin().lock().lines() {
        let case: Value = serde_json::from_str(&line.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        println!("{}", answer(&case)?);
    }
    Ok(())
}

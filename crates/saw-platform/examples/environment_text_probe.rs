//! Print the answers this process's environment gives for its home, its configuration, cache and
//! state folders, one named variable and the path `SAW_PROBE_PATH` names with `~` expanded, each in
//! the code points of Python's text. Given `child` and a file in place of a name, run a shell that
//! writes the named variable's bytes to that file in the environment saw hands a program, once
//! through the runner and once through the asker into the file with `.asked` added. Used to compare
//! with `main`.

use std::path::Path;
use std::time::Duration;

use saw_platform::env::Environment;
use saw_platform::os_text::os_text;
use saw_platform::programs::{Asker, Runner, SystemAsker, SystemRunner};
use saw_platform::sandbox::paths::expand_user_path;

fn points_of(path: &Path) -> Vec<u32> {
    os_text(path.as_os_str()).code_points()
}

fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let name = args.next().ok_or("give the variable's name")?;
    if name == "child" {
        let file = args.next().ok_or("give the file")?;
        let argv = ["/bin/sh", "-c", "printf %s \"$SAW_PROBE_VARIABLE\" > \"$1\"", "sh", file.as_str()].map(String::from);
        let code = SystemRunner { timeout: Duration::from_secs(10) }.run(&argv, None).map_err(|e| e.to_string())?;
        if code != Some(0) {
            return Err(format!("the shell ended with {code:?}"));
        }
        let asked = argv.map(|arg| if arg == file { format!("{file}.asked") } else { arg });
        let done = SystemAsker { timeout: Duration::from_secs(10) }.ask(&asked).ok_or("the shell did not finish")?;
        return if done.succeeded() { Ok(()) } else { Err(format!("the shell ended with {:?}", done.code)) };
    }
    let env = Environment::from_process();
    let answer = serde_json::json!({
        "text": env.text(&name).map(|text| text.code_points()),
        "path": env.path(&name).as_deref().map(points_of),
        "untrimmed_path": env.untrimmed_path(&name).as_deref().map(points_of),
        "home": points_of(&env.home()),
        "xdg_config_home": points_of(&env.xdg_config_home()),
        "xdg_cache_home": points_of(&env.xdg_cache_home()),
        "xdg_state_home": points_of(&env.xdg_state_home()),
        "expanded": env.os_value("SAW_PROBE_PATH").map(|given| points_of(&expand_user_path(Path::new(given), &env.home()))),
    });
    println!("{answer}");
    Ok(())
}

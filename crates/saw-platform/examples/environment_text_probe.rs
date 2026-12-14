//! Print the answers this process's environment gives for its home, its configuration, cache and
//! state folders and one named variable, each in the code points of Python's text. Used to compare
//! with `main`.

use std::path::Path;

use saw_platform::env::Environment;
use saw_platform::os_text::os_text;

fn points_of(path: &Path) -> Vec<u32> {
    os_text(path.as_os_str()).code_points()
}

fn main() -> Result<(), String> {
    let name = std::env::args().nth(1).ok_or("give the variable's name")?;
    let env = Environment::from_process();
    let answer = serde_json::json!({
        "text": env.text(&name).map(|text| text.code_points()),
        "path": env.path(&name).as_deref().map(points_of),
        "untrimmed_path": env.untrimmed_path(&name).as_deref().map(points_of),
        "home": points_of(&env.home()),
        "xdg_config_home": points_of(&env.xdg_config_home()),
        "xdg_cache_home": points_of(&env.xdg_cache_home()),
        "xdg_state_home": points_of(&env.xdg_state_home()),
    });
    println!("{answer}");
    Ok(())
}

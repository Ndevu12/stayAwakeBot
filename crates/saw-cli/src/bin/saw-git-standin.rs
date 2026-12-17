//! saw's git stand-in, placed where a terminal or an editor runs `git` or `gh`.

use saw_platform::programs::attached::exit_with;

fn main() {
    exit_with(saw_cli::standin::run())
}

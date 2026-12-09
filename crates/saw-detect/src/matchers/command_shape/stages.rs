//! Reads one stage of a pipeline: whether a program is handed code inline, whether it runs what it
//! reads as code, and the scripts a shell is handed with `-c`.

use saw_utils::patterns::PatternError;

use super::{CODE_FROM_INPUT, INLINE_FLAGS, INLINE_LONG, SHELLS, commands, runner};

const CHECK_ONLY: [(&str, &[&str]); 5] =
    [("node", &["--check", "-c"]), ("nodejs", &["--check", "-c"]), ("ruby", &["-c"]), ("perl", &["-c"]), ("php", &["-l", "--syntax-check"])];

/// Tell whether a word is a short flag: one dash and no second. Takes the word. Returns the answer.
fn short_flag(arg: &str) -> bool {
    arg.starts_with('-') && !arg.starts_with("--")
}

/// Tell whether a program is handed code in an argument. Takes its name and arguments. Returns the
/// answer.
pub fn inline(name: &str, args: &[String]) -> bool {
    if name == "deno" {
        return args.iter().any(|arg| arg == "eval");
    }
    let letters = INLINE_FLAGS.iter().find(|(program, _)| *program == name).map(|(_, letters)| *letters);
    if args.iter().any(|arg| INLINE_LONG.contains(&arg.split('=').next().unwrap_or(arg))) {
        return letters.is_some() || SHELLS.contains(&name);
    }
    let letters = letters.unwrap_or("");
    args.iter().filter(|arg| short_flag(arg)).any(|arg| {
        let run: String = arg[1..].chars().take_while(char::is_ascii_alphabetic).collect();
        run.chars().any(|letter| letters.contains(letter))
    })
}

/// Tell whether a stage runs what it reads from its input as code. Takes its program and arguments.
/// Returns the answer.
pub fn reads_code(name: &str, args: &[String]) -> bool {
    let flags: Vec<&String> = args.iter().filter(|arg| short_flag(arg) && *arg != "-").collect();
    let operands: Vec<&String> = args.iter().filter(|arg| !arg.starts_with('-') || *arg == "-").collect();
    let no_operand_or_dash = operands.is_empty() || (operands.len() == 1 && operands[0] == "-");
    if SHELLS.contains(&name) {
        if flags.iter().any(|flag| flag[1..].contains('n')) {
            return false;
        }
        if let Some(dash_c) = args.iter().position(|arg| short_flag(arg) && arg[1..].contains('c')) {
            return dash_c == args.len() - 1;
        }
        return no_operand_or_dash || flags.iter().any(|flag| flag[1..].contains('s'));
    }
    if CODE_FROM_INPUT.contains(&name) {
        let check_only = CHECK_ONLY.iter().find(|(program, _)| *program == name).map_or(&[][..], |(_, flags)| *flags);
        if args.iter().any(|arg| check_only.contains(&arg.as_str())) {
            return false;
        }
        return !args.iter().any(|arg| arg == "-m") && !inline(name, args) && no_operand_or_dash;
    }
    false
}

/// List the scripts a shell in these words is handed with `-c`. Takes the words. Returns them, or why
/// a search stopped.
pub fn shell_scripts(tokens: &[String]) -> Result<Vec<String>, PatternError> {
    let mut scripts = Vec::new();
    for line in commands(tokens) {
        for words in line {
            let (name, args) = runner(&words)?;
            if !SHELLS.contains(&name.as_str()) {
                continue;
            }
            let handed = args.windows(2).find(|pair| short_flag(&pair[0]) && pair[0][1..].contains('c'));
            scripts.extend(handed.map(|pair| pair[1].clone()));
        }
    }
    Ok(scripts)
}

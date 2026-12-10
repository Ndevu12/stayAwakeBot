//! Reads one stage of a pipeline: whether a program is handed code inline, whether it runs what it
//! reads as code, and the scripts a shell is handed with `-c`.

use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText};
use saw_utils::patterns::PatternError;

use super::{CODE_FROM_INPUT, INLINE_FLAGS, INLINE_LONG, SHELLS, commands, runner};

const CHECK_ONLY: [(&str, &[&str]); 5] =
    [("node", &["--check", "-c"]), ("nodejs", &["--check", "-c"]), ("ruby", &["-c"]), ("perl", &["-c"]), ("php", &["-l", "--syntax-check"])];

/// Tell whether a word is a short flag: one dash and no second. Takes the word. Returns the answer.
fn short_flag(arg: SurrogateStr<'_>) -> bool {
    arg.starts_with("-") && !arg.starts_with("--")
}

/// Tell whether a short flag holds a letter. Takes the flag and the letter. Returns the answer.
fn flag_holds(flag: SurrogateStr<'_>, letter: char) -> bool {
    flag.strip_prefix("-").is_some_and(|letters| letters.contains(letter))
}

/// Tell whether a program is handed code in an argument. Takes its name and arguments. Returns the
/// answer.
pub fn inline(name: SurrogateStr<'_>, args: &[SurrogateText]) -> bool {
    if name.is("deno") {
        return args.iter().any(|arg| arg.view().is("eval"));
    }
    let letters = INLINE_FLAGS.iter().find(|(program, _)| name.is(program)).map(|(_, letters)| *letters);
    if args.iter().any(|arg| arg.view().split_once('=').map_or(arg.view(), |(flag, _)| flag).is_one_of(&INLINE_LONG)) {
        return letters.is_some() || name.is_one_of(&SHELLS);
    }
    let letters = letters.unwrap_or("");
    args.iter().map(SurrogateText::view).filter(|arg| short_flag(*arg)).any(|arg| {
        let run = arg.points().skip(1).map_while(char::from_u32).take_while(char::is_ascii_alphabetic);
        run.into_iter().any(|letter| letters.contains(letter))
    })
}

/// Tell whether a stage runs what it reads from its input as code. Takes its program and arguments.
/// Returns the answer.
pub fn reads_code(name: SurrogateStr<'_>, args: &[SurrogateText]) -> bool {
    let flags: Vec<SurrogateStr<'_>> = args.iter().map(SurrogateText::view).filter(|arg| short_flag(*arg) && !arg.is("-")).collect();
    let operands: Vec<SurrogateStr<'_>> = args.iter().map(SurrogateText::view).filter(|arg| !arg.starts_with("-") || arg.is("-")).collect();
    let no_operand_or_dash = operands.is_empty() || (operands.len() == 1 && operands[0].is("-"));
    if name.is_one_of(&SHELLS) {
        if flags.iter().any(|flag| flag_holds(*flag, 'n')) {
            return false;
        }
        if let Some(dash_c) = args.iter().position(|arg| short_flag(arg.view()) && flag_holds(arg.view(), 'c')) {
            return dash_c == args.len() - 1;
        }
        return no_operand_or_dash || flags.iter().any(|flag| flag_holds(*flag, 's'));
    }
    if name.is_one_of(&CODE_FROM_INPUT) {
        let check_only = CHECK_ONLY.iter().find(|(program, _)| name.is(program)).map_or(&[][..], |(_, flags)| *flags);
        if args.iter().any(|arg| arg.view().is_one_of(check_only)) {
            return false;
        }
        return !args.iter().any(|arg| arg.view().is("-m")) && !inline(name, args) && no_operand_or_dash;
    }
    false
}

/// List the scripts a shell in these words is handed with `-c`. Takes the words. Returns them, or why
/// a search stopped.
pub fn shell_scripts(tokens: &[SurrogateText]) -> Result<Vec<SurrogateText>, PatternError> {
    let mut scripts = Vec::new();
    for line in commands(tokens) {
        for words in line {
            let (name, args) = runner(&words)?;
            if !name.view().is_one_of(&SHELLS) {
                continue;
            }
            let handed = args.windows(2).find(|pair| short_flag(pair[0].view()) && flag_holds(pair[0].view(), 'c'));
            scripts.extend(handed.map(|pair| pair[1].clone()));
        }
    }
    Ok(scripts)
}

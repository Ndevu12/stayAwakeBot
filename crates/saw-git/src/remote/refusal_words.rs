//! Reads why a remote refused a push, in its own words, with every address and credential hidden.

const LARGEST_OUTPUT_READ: usize = 8192;
const LARGEST_WORDS: usize = 240;
const LONGEST_SCHEME_TAIL: usize = 20;
const LONGEST_ADDRESS_TAIL: usize = 2048;
const LONGEST_CREDENTIAL_TAIL: usize = 255;
const LONGEST_REFUSAL_PART: usize = 512;
const REMOTE_ERROR: &str = "remote: error:";
const NOT_A_REASON: [&str; 2] = ["to ", "error: failed to push"];
const CREDENTIAL_STARTS: [&str; 6] = ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"];

/// Give the remote's error lines and each refused ref's reason from git's output for a push, joined
/// and bounded, or the last line git printed when there are none.
pub fn what_the_remote_said(output: &str) -> String {
    let chars: Vec<char> = output.chars().collect();
    let tail: String = chars[chars.len().saturating_sub(LARGEST_OUTPUT_READ)..].iter().collect();
    let lines: Vec<&str> = tail.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
    let mut said: Vec<String> = lines.iter().filter(|line| line.to_lowercase().starts_with(REMOTE_ERROR))
        .map(|line| line.splitn(3, ':').nth(2).unwrap_or_default().trim().to_string()).collect();
    said.extend(lines.iter().filter_map(|line| refusal_reason(line)));
    if said.is_empty() {
        said = lines.iter().rfind(|line| !NOT_A_REASON.iter().any(|start| line.to_lowercase().starts_with(start))).map(|line| line.to_string()).into_iter().collect();
    }
    let mut kept: Vec<String> = Vec::new();
    for words in said {
        if !kept.contains(&words) {
            kept.push(words);
        }
    }
    let words = without_credentials(&without_addresses(&kept.join("; ")));
    words.chars().take(LARGEST_WORDS).collect()
}

/// Give the reason in parentheses after a `! [rejected]` or `! [remote rejected]` mark on a line.
fn refusal_reason(line: &str) -> Option<String> {
    let chars: Vec<char> = line.chars().collect();
    (0..chars.len()).filter(|at| chars[*at] == '!').find_map(|at| {
        let mut next = at + 1;
        let spaces = chars[next..].iter().take_while(|c| c.is_whitespace()).count();
        if spaces > 8 {
            return None;
        }
        next += spaces;
        let rest: String = chars[next..].iter().collect();
        let mark = ["[rejected]", "[remote rejected]"].into_iter().find(|mark| rest.starts_with(mark))?;
        next += mark.chars().count();
        let between = chars[next..].iter().take_while(|c| !matches!(c, '(' | ')')).count();
        if between > LONGEST_REFUSAL_PART || chars.get(next + between) != Some(&'(') {
            return None;
        }
        let start = next + between + 1;
        let reason = chars[start..].iter().take_while(|c| !matches!(c, '(' | ')')).count();
        let closed = chars.get(start + reason) == Some(&')');
        (closed && (1..=LONGEST_REFUSAL_PART).contains(&reason)).then(|| chars[start..start + reason].iter().collect())
    })
}

/// Replace each `<scheme>://<address>` with `[address]`.
fn without_addresses(text: &str) -> String {
    replaced(text, "[address]", &|chars, at| {
        if !chars[at].is_ascii_alphabetic() {
            return None;
        }
        let scheme = chars[at + 1..].iter().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')).count();
        let colon = at + 1 + scheme;
        let marked = chars.get(colon..colon + 3).is_some_and(|found| found == [':', '/', '/']);
        if scheme > LONGEST_SCHEME_TAIL || !marked {
            return None;
        }
        Some(colon + 3 + chars[colon + 3..].iter().take(LONGEST_ADDRESS_TAIL).take_while(|c| !c.is_whitespace()).count())
    })
}

/// Replace each GitHub token with `[hidden]`.
fn without_credentials(text: &str) -> String {
    replaced(text, "[hidden]", &|chars, at| {
        let rest: String = chars[at..].iter().take(11).collect();
        let start = CREDENTIAL_STARTS.iter().find(|start| rest.starts_with(*start))?.len();
        let tail = chars[at + start..].iter().take(LONGEST_CREDENTIAL_TAIL).take_while(|c| c.is_ascii_alphanumeric() || **c == '_').count();
        (tail > 0).then_some(at + start + tail)
    })
}

/// Replace each leftmost match `ends_at` finds, scanning on past it, with `hidden`.
fn replaced(text: &str, hidden: &str, ends_at: &dyn Fn(&[char], usize) -> Option<usize>) -> String {
    let chars: Vec<char> = text.chars().collect();
    let (mut out, mut at) = (String::new(), 0);
    while at < chars.len() {
        match ends_at(&chars, at) {
            Some(end) => {
                out.push_str(hidden);
                at = end;
            }
            None => {
                out.push(chars[at]);
                at += 1;
            }
        }
    }
    out
}

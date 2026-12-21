//! The welcome bare `saw` prints and the fuller tour `saw intro` prints, painted to a colour level.

use saw_platform::terminal::ColorLevel;

const LETTER_S: [&str; 5] = [" █████", "██    ", " ████ ", "    ██", "█████ "];
const LETTER_A: [&str; 5] = ["  ███  ", " █████ ", "██   ██", "███████", "██   ██"];
const LETTER_W: [&str; 5] = ["██   ██", "██   ██", "██ █ ██", "███████", " ██ ██ "];

const URL: &str = "github.com/Ndevu12/stayAwakeBot";

/// One colour as each colour level writes it: full colour, the 256-colour index and the 16-colour code.
type Colour = ((u8, u8, u8), u8, &'static str);

const MINT: Colour = ((126, 231, 176), 114, "92");
const GREEN: Colour = ((76, 208, 125), 78, "32");
const CYAN: Colour = ((95, 211, 221), 80, "96");
const DIM: Colour = ((122, 133, 148), 244, "90");
const FAINT: Colour = ((88, 96, 110), 240, "90");
const WHITE: Colour = ((240, 246, 252), 231, "97");
const FOREGROUND: Colour = ((201, 211, 222), 252, "37");

/// A tagline beside one row of the wordmark: its text, its colour and whether it is in italics.
type Tagline = Option<(&'static str, Colour, bool)>;

/// Paint text in one colour, bold or in italics, at a colour level.
struct Painter(ColorLevel);

impl Painter {
    fn styled(&self, text: &str, colour: Colour, bold: bool, italic: bool) -> String {
        if self.0 == ColorLevel::None {
            return text.to_string();
        }
        let mut parts: Vec<String> = Vec::new();
        if bold {
            parts.push("1".into());
        }
        if italic {
            parts.push("3".into());
        }
        let ((red, green, blue), index, code) = colour;
        parts.push(match self.0 {
            ColorLevel::Truecolor => format!("38;2;{red};{green};{blue}"),
            ColorLevel::Ansi256 => format!("38;5;{index}"),
            _ => code.to_string(),
        });
        format!("\x1b[{}m{text}\x1b[0m", parts.join(";"))
    }

    fn plain(&self, text: &str, colour: Colour) -> String {
        self.styled(text, colour, false, false)
    }

    fn bold(&self, text: &str, colour: Colour) -> String {
        self.styled(text, colour, true, false)
    }

    /// Lay out the mint wordmark, each row followed by its tagline when it has one.
    fn wordmark(&self, taglines: [Tagline; 5]) -> Vec<String> {
        let rows: Vec<String> = (0..5).map(|row| [LETTER_S[row], LETTER_A[row], LETTER_W[row]].join("  ")).collect();
        let widest = rows.iter().map(|row| row.chars().count()).max().unwrap_or(0);
        rows.iter()
            .zip(taglines)
            .map(|(row, tagline)| {
                let mut line = self.bold(row, MINT) + &" ".repeat(widest - row.chars().count());
                if let Some((text, colour, italic)) = tagline {
                    line += &format!("   {}", self.styled(text, colour, false, italic));
                }
                line
            })
            .collect()
    }
}

/// Write the screen bare `saw` prints: the wordmark, how to get started and where saw lives.
pub fn render_welcome(level: ColorLevel, version: &str) -> String {
    let paint = Painter(level);
    let mut lines = vec![String::new()];
    lines.extend(paint.wordmark([
        Some(("the sentinel saw the worm", DIM, true)),
        None,
        Some(("supply-chain worm hunter", GREEN, false)),
        Some(("offline · persists nothing", DIM, false)),
        None,
    ]));
    lines.extend([String::new(), paint.bold("Get started", WHITE)]);
    let commands = [
        ("saw scan .", "hunt this repo for supply-chain worms (read-only)"),
        ("saw audit", "credential · editor · CI hygiene"),
        ("saw harden", "put saw's controls in place on this machine"),
        ("saw intro", "a 60-second tour"),
        ("saw <command> -h", "help for any command"),
    ];
    let widest = commands.iter().map(|(command, _)| command.len()).max().unwrap_or(0);
    for (command, said) in commands {
        lines.push(format!("  {}{}{}", paint.bold(command, CYAN), " ".repeat(widest - command.len() + 3), paint.plain(said, DIM)));
    }
    lines.push(String::new());
    lines.push(paint.plain(&format!("saw v{version} "), DIM) + &paint.plain("· ", FAINT) + &paint.plain("zero code runs at install", GREEN)
        + &paint.plain(" · ", FAINT) + &paint.plain(URL, CYAN));
    lines.push(String::new());
    lines.join("\n") + "\n"
}

/// Write the tour `saw intro` prints: what saw is, its four verbs, why it is safe and how to gate CI.
pub fn render_intro(level: ColorLevel, version: &str) -> String {
    let paint = Painter(level);
    let verb = |name: &str, said: String| format!("  {}{said}", paint.bold(name, CYAN));
    let mut lines = vec![String::new()];
    lines.extend(paint.wordmark([
        Some(("stayAwakeBot", WHITE, false)),
        Some(("the sentinel saw the worm", DIM, true)),
        None,
        Some(("detect · report · auto-fix", GREEN, false)),
        None,
    ]));
    lines.extend([
        String::new(),
        paint.bold("What it is", WHITE),
        paint.plain("  A local supply-chain worm hunter — it detects, reports, and auto-fixes", DIM),
        paint.plain("  self-propagating malware: obfuscated loaders, fake fonts, VS Code", DIM),
        paint.plain("  auto-run tasks, and stealth \"evil merges\".", DIM),
        String::new(),
        paint.bold("Four verbs", WHITE),
        verb("saw scan  ", paint.plain("  hunt worms (read-only) — ", DIM) + &paint.plain("one clear verdict", FOREGROUND)),
        verb("saw fix   ", paint.plain("  recover from git onto a clean branch; ", DIM) + &paint.plain("--pr", MINT) + &paint.plain(" opens a PR", DIM)),
        verb("saw audit ", paint.plain("  credential · editor · CI hygiene", DIM)),
        verb("saw harden", paint.plain("  put saw's controls in place on this machine", DIM)),
        String::new(),
        paint.bold("Why it's safe", WHITE),
        format!("  {}{}{}", paint.plain("· runs ", DIM), paint.plain("zero code at install", GREEN), paint.plain(" (that's the very vector it hunts)", DIM)),
        format!("  {}{}{}", paint.plain("· fully accurate ", DIM), paint.plain("offline", GREEN), paint.plain("; only sandbox-escaping -x is opt-in", DIM)),
        paint.plain("  · persists nothing by default", DIM),
        String::new(),
        paint.bold("Gate CI  ", WHITE) + &paint.bold("saw scan", CYAN) + &paint.plain("  →  exit 1 on infection fails the build", DIM),
        paint.bold("Docs     ", WHITE) + &paint.plain(URL, CYAN),
        paint.plain(&format!("saw v{version}"), FAINT),
        String::new(),
    ]);
    lines.join("\n") + "\n"
}

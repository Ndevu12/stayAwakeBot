//! Loader samples that do nothing, joined at run time from pieces no scan names.

/// The loader saw confirms, its start written backwards and every piece joined at run time.
fn loader() -> String {
    let start: String = "'=]'!'[labolg".chars().rev().collect();
    let pieces = [start.as_str(), "inert';", "var _$_", "1e42= 'inert';", "func", "tion s", "fL(w){return w}; var x =s", "fL(\"inert\"); ", "glo", "bal[_$_", "1e42[0]]= req", "uire;", "String.from", "CharCode(127);"];
    pieces.concat()
}

/// The clean configuration with the loader against its last line.
pub fn payload() -> String {
    format!("{}{}{}/* inert padding */\n", CLEAN_CONFIG.trim_end(), loader(), " ".repeat(2100))
}

/// The clean configuration with the loader behind a long run of spaces.
pub fn payload_set_apart() -> String {
    format!("{}{}{}\n", CLEAN_CONFIG.trim_end(), " ".repeat(300), loader())
}

/// A clean build configuration.
pub const CLEAN_CONFIG: &str = "const config = { plugins: [] };\nexport default config;\n";

/// The clean configuration with a loader saw only suspects, behind a long run of spaces.
pub fn suspected() -> String {
    let start = ["func", "tion s", "fL(w){return w};"].concat();
    format!("{}{}{start}{}\n", CLEAN_CONFIG.trim_end(), " ".repeat(470), mixed_letters(300))
}

/// Letters and digits in no order, the same at every run.
fn mixed_letters(count: usize) -> String {
    let known = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let numbers = std::iter::successors(Some(1u32), |last| Some(last.wrapping_mul(1_103_515_245).wrapping_add(12_345)));
    numbers.skip(1).take(count).map(|number| char::from(known[(number >> 16) as usize % known.len()])).collect()
}

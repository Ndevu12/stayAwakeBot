//! HTML character references turned into characters: named ones with and without their `;`, the
//! longest known name at the front of an unknown one, and numeric ones with HTML's replacements.

use saw_utils::html_text::unescape;

#[test]
fn named_references_read_with_or_without_their_end() {
    assert_eq!(unescape("&amp;&lt;&gt;&quot;&apos;"), "&<>\"'");
    assert_eq!(unescape("&copy 2026"), "\u{a9} 2026");
    assert_eq!(unescape("&notin; &notit;"), "\u{2209} \u{ac}it;");
    assert_eq!(unescape("&AEligx"), "\u{c6}x");
    assert_eq!(unescape("&xyz; & &;"), "&xyz; & &;");
}

#[test]
fn numeric_references_follow_html_replacements() {
    assert_eq!(unescape("&#65;&#x42&#X43;"), "ABC");
    assert_eq!(unescape("&#128;&#x80;"), "\u{20ac}\u{20ac}");
    assert_eq!(unescape("&#0;&#xD800;&#1114112;&#99999999999999999999;"), "\u{fffd}".repeat(4));
    assert_eq!(unescape("a&#1;b&#xFFFE;c"), "abc");
    assert_eq!(unescape("&#;&#x;&#"), "&#;&#x;&#");
}

#[test]
fn a_name_runs_at_most_thirty_two_characters() {
    let long = format!("&lt{}", "a".repeat(40));
    assert_eq!(unescape(&long), format!("<{}", "a".repeat(40)));
}

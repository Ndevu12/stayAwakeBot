//! Tests that every CSV cell is safe for a spreadsheet and free of control characters, and that only
//! a whole RFC 3339 time is read as one.

use saw_utils::csv::writing::record;
use saw_utils::rfc3339::utc_microseconds;

#[test]
fn every_cell_is_kept_from_a_spreadsheet_formula_and_loses_its_control_characters() {
    let written = record(&["=HYPERLINK(\"x\")", "+1", "-2", "@SUM(A1)", "\ttab", "plain\u{1b}[31m red\u{7}", "keep\ttab"]);
    assert_eq!(written, "\"'=HYPERLINK(\"\"x\"\")\",'+1,'-2,'@SUM(A1),'\ttab,plain[31m red,keep\ttab\r\n");
    assert_eq!(record(&["a\r\nb"]), "ab\r\n");
}

#[test]
fn only_a_whole_rfc3339_time_is_read() {
    assert_eq!(utc_microseconds("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(utc_microseconds("2025-01-01T00:10:00Z"), Some(1_735_690_200_000_000));
    assert_eq!(utc_microseconds("2025-01-01T02:10:00.5+02:00"), Some(1_735_690_200_500_000));
    assert_eq!(utc_microseconds("2024-02-29t23:59:59z"), Some(1_709_251_199_000_000));
    for not_one in ["yesterday", "2025-01-01", "2025-01-01T00:10", "2025-01-01T00:10:00", "2025-02-29T00:00:00Z", "2025-01-01T24:00:00Z", "2025-01-01T00:00:00.Z", "2025-01-01T00:00:00+1:00", "2025-01-01 00:00:00Z", "2025-01-01T00:00:00+0é:00"] {
        assert_eq!(utc_microseconds(not_one), None, "{not_one}");
    }
}

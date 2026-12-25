use saw_utils::csv::{FIELD_LIMIT, rows, rows_before_failed_read};

fn read(text: &str) -> Vec<Result<Vec<String>, String>> {
    rows(text).map(|row| row.map_err(|error| error.to_string())).collect()
}

fn record(fields: &[&str]) -> Result<Vec<String>, String> {
    Ok(fields.iter().map(|field| field.to_string()).collect())
}

#[test]
fn quotes_hold_commas_doubled_quotes_and_line_ends() {
    assert_eq!(read("\"a,b\",\"c\"\"d\"\r\n\"e\nf\",g\n"), vec![record(&["a,b", "c\"d"]), record(&["e\nf", "g"])]);
    assert_eq!(read("\"a\"b,c"), vec![record(&["ab", "c"])]);
    assert_eq!(read("a\"b\"c,d"), vec![record(&["a\"b\"c", "d"])]);
}

#[test]
fn every_line_end_ends_a_record_and_a_blank_line_is_an_empty_one() {
    assert_eq!(read("a\rb\r\nc\n\nd"), vec![record(&["a"]), record(&["b"]), record(&["c"]), record(&[]), record(&["d"])]);
    assert_eq!(read(","), vec![record(&["", ""])]);
    assert_eq!(read(""), vec![]);
}

#[test]
fn a_quote_left_open_at_the_end_keeps_what_it_holds() {
    assert_eq!(read("x,\"open\nline"), vec![record(&["x", "open\nline"])]);
    assert_eq!(read("\""), vec![record(&[""])]);
}

#[test]
fn a_failed_read_keeps_only_the_lines_that_ended_before_it() {
    let read_before = |text: &str| rows_before_failed_read(text).map(|row| row.map_err(|error| error.to_string())).collect::<Vec<_>>();
    assert_eq!(read_before("a\nb,c\nunended"), vec![record(&["a"]), record(&["b", "c"])]);
    assert_eq!(read_before("a\r\nb\r"), vec![record(&["a"])]);
    assert_eq!(read_before("a\r\r"), vec![record(&["a"])]);
    assert_eq!(read_before("a\n\"open\nline\n"), vec![record(&["a"])]);
    assert_eq!(read_before("unended"), vec![]);
}

#[test]
fn a_field_past_the_limit_stops_the_reading() {
    let at_limit = "a".repeat(FIELD_LIMIT);
    assert_eq!(read(&format!("{at_limit},b")), vec![record(&[&at_limit, "b"])]);
    assert_eq!(read(&format!("ok\n{at_limit}a,b\nnever")), vec![record(&["ok"]), Err("field larger than field limit (131072)".to_string())]);
}

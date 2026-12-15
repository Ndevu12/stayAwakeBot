use saw_utils::data_value::Value;
use saw_utils::yaml::load;

fn read(yaml: &str) -> Option<i64> {
    load(&format!("n: {yaml}\n")).expect("loads").get("n").expect("present").whole_number()
}

#[test]
fn a_value_reads_as_the_whole_number_int_gives() {
    for (yaml, number) in [("1000", 1000), ("'1_000'", 1000), ("' 12 '", 12), ("'-7'", -7), ("1000.7", 1000), ("-2.9", -2), ("true", 1), ("'١٢'", 12)] {
        assert_eq!(read(yaml), Some(number), "{yaml}");
    }
    assert_eq!(read("99999999999999999999999"), Some(i64::MAX));
}

#[test]
fn a_value_int_raises_on_reads_as_no_number() {
    for yaml in ["null", "'abc'", "'1__0'", ".nan", ".inf", "[1]", "{a: 1}", "''"] {
        assert_eq!(read(yaml), None, "{yaml}");
    }
    assert_eq!(Value::Bytes(b" 7 ".as_slice().into()).whole_number(), Some(7));
}

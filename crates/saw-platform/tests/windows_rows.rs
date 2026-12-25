use saw_utils::data_value::Value;
use saw_platform::processes::windows_rows::windows_start;

#[test]
fn a_process_start_holding_a_lone_surrogate_is_still_read() {
    let points: Vec<u32> = std::iter::once(0xd800).chain("/Date(7)/".chars().map(u32::from)).collect();
    assert_eq!(windows_start(&Value::TextWithSurrogates(points.into())), 7);
    assert_eq!(windows_start(&Value::TextWithSurrogates(vec![0xd800].into())), 0);
}

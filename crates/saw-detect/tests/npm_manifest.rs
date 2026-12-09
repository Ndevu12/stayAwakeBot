use saw_detect::matchers::npm_manifest::all_scripts;

#[test]
fn a_manifest_the_reader_raises_on_is_returned_as_an_error() {
    let too_long = format!("{{\"scripts\": {{}}, \"n\": {}}}", "1".repeat(4301));
    assert!(all_scripts(&too_long).is_err());
}

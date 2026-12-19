//! Ref names git lists are kept byte for byte: two names that differ only in a byte that is not
//! UTF-8 stay two refs, each with its own object and target.

use saw_git::governed::listings::refs_listed;

const ONE: &str = "1111111111111111111111111111111111111111";
const TWO: &str = "2222222222222222222222222222222222222222";

#[test]
fn two_ref_names_differing_in_a_byte_not_utf8_stay_two_refs() {
    let listed = [
        format!("{ONE} ").into_bytes(), b"refs/heads/caf\xe9\n".to_vec(),
        format!("{TWO} ").into_bytes(), b"refs/heads/caf\xe8\r\n".to_vec(),
        format!("{ONE} ").into_bytes(), b"refs/remotes/origin/HEAD refs/remotes/origin/caf\xe9\n".to_vec(),
    ].concat();
    let (refs, symbolic) = refs_listed(&listed);
    let found: Vec<(&[u8], &str)> = refs.iter().map(|(name, id)| (name.as_slice(), id.as_str())).collect();
    assert_eq!(found, [(b"refs/heads/caf\xe8".as_slice(), TWO), (b"refs/heads/caf\xe9".as_slice(), ONE)]);
    let targets: Vec<(&[u8], &[u8])> = symbolic.iter().map(|(name, target)| (name.as_slice(), target.as_slice())).collect();
    assert_eq!(targets, [(b"refs/remotes/origin/HEAD".as_slice(), b"refs/remotes/origin/caf\xe9".as_slice())]);
}

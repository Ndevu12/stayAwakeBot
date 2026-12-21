//! A map that keeps its keys in the order they were first added.

/// Each key with its values, in the order the keys were first added.
pub type Ordered<V> = Vec<(String, Vec<V>)>;

/// Add values under a key, each once, keeping the key where it first came.
pub fn add_each_once<V: PartialEq + Clone>(map: &mut Ordered<V>, key: &str, values: &[V]) {
    let at = match map.iter().position(|(held, _)| held == key) {
        Some(at) => at,
        None => {
            map.push((key.to_string(), Vec::new()));
            map.len() - 1
        }
    };
    for value in values {
        if !map[at].1.contains(value) {
            map[at].1.push(value.clone());
        }
    }
}

/// Give the first characters of a text, at most twelve.
pub fn short(text: &str) -> String {
    text.chars().take(12).collect()
}

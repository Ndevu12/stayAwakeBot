//! A finding's evidence as the terminal shows it: what saw wrote, shortened in its middle when long,
//! or a short quoted preview of the scanned file's own bytes.

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::quoted;

use super::safe::FIELD_LIMIT;

/// How much of saw's own evidence a terminal line shows.
const EVIDENCE_LIMIT: usize = 300;
/// The least of the opening kept when evidence is shortened: enough to say what was found.
const OPENING_KEPT: usize = 100;
/// How much of a scanned file's bytes a preview shows.
const PREVIEW_LENGTH: usize = 48;
/// Where saw's evidence breaks between clauses.
const CLAUSE_BREAK: [u32; 2] = [0x3b, 0x20];
const ELLIPSIS: u32 = 0x2026;

/// Show evidence on the terminal. Takes the evidence and whether saw wrote it. Returns what saw
/// wrote, shortened in its middle when long, or a bounded, quoted preview of the file's bytes.
pub fn shown_evidence(evidence: &SurrogateText, composed: bool) -> String {
    let points = evidence.code_points();
    if composed {
        return quoted(&SurrogateText::from_code_points(middle_shortened(&points)), 2 * EVIDENCE_LIMIT);
    }
    let mut preview = points[..points.len().min(PREVIEW_LENGTH)].to_vec();
    if points.len() > preview.len() {
        preview.push(ELLIPSIS);
    }
    quoted(&SurrogateText::from_code_points(preview), FIELD_LIMIT)
}

/// Shorten evidence by cutting its middle. Takes its code points. Returns them whole when they fit;
/// else the opening, "…", and as many of the closing clauses as fit, so what the evidence ends with
/// stays on the line.
fn middle_shortened(text: &[u32]) -> Vec<u32> {
    if text.len() <= EVIDENCE_LIMIT {
        return text.to_vec();
    }
    let budget = EVIDENCE_LIMIT - OPENING_KEPT - 3;
    let mut closing: Vec<&[u32]> = Vec::new();
    let mut closing_length = 0;
    for clause in clauses(text).into_iter().skip(1).rev() {
        let length = clause.len() + closing_length + CLAUSE_BREAK.len() * closing.len();
        if length > budget {
            break;
        }
        closing.insert(0, clause);
        closing_length += clause.len();
    }
    let mut ending = vec![ELLIPSIS];
    for clause in &closing {
        ending.extend_from_slice(&CLAUSE_BREAK);
        ending.extend_from_slice(clause);
    }
    let mut opening = text[..EVIDENCE_LIMIT - ending.len()].to_vec();
    while opening.last().is_some_and(|point| CLAUSE_BREAK.contains(point)) {
        opening.pop();
    }
    opening.extend(ending);
    opening
}

/// Split text at each `; `, left to right. Takes its code points. Returns the clauses.
fn clauses(text: &[u32]) -> Vec<&[u32]> {
    let mut found = Vec::new();
    let mut start = 0;
    let mut at = 0;
    while at + 1 < text.len() {
        if text[at..at + 2] == CLAUSE_BREAK {
            found.push(&text[start..at]);
            at += 2;
            start = at;
        } else {
            at += 1;
        }
    }
    found.push(&text[start..]);
    found
}

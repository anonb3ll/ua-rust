//! Search by several words for `fs_search_symbols`: `agent identity` finds
//! `agent_identity`, `AgentIdentity` and a declaration whose documentation
//! names both. Lexical only; nothing is stored for it.

use ua_store::code_symbols::SymbolText;

/// Words of a query that are used. The answer lists them.
const MAX_WORDS: usize = 16;
/// What a word is worth by where it was found.
const IN_NAME: f64 = 4.0;
const IN_QUALIFIED_NAME: f64 = 2.0;
const IN_TEXT: f64 = 1.0;

/// The words of a query that has more than one, else none: a query without a
/// space stays a plain name match.
pub(super) fn query_words(query: &str) -> Vec<String> {
    if query.split_whitespace().nth(1).is_none() {
        return Vec::new();
    }
    let mut words: Vec<String> = Vec::new();
    for w in split_words(query) {
        if words.len() < MAX_WORDS && !words.contains(&w) {
            words.push(w);
        }
    }
    if words.len() < 2 { Vec::new() } else { words }
}

/// Lowercase words of an identifier or of text: `HTTPServer_v2` is `http`,
/// `server`, `v2`.
fn split_words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in text.split(|c: char| !c.is_alphanumeric()).filter(|p| !p.is_empty()) {
        let chars: Vec<char> = part.chars().collect();
        let mut word = String::new();
        for (i, &c) in chars.iter().enumerate() {
            let starts = c.is_uppercase()
                && i > 0
                && (!chars[i - 1].is_uppercase() || chars.get(i + 1).is_some_and(|n| n.is_lowercase()));
            if starts && !word.is_empty() {
                out.push(std::mem::take(&mut word));
            }
            word.extend(c.to_lowercase());
        }
        out.push(word);
    }
    out
}

/// A plural finds its singular; from three characters on, a word also finds
/// longer ones that start with it.
fn fits(wanted: &str, word: &str) -> bool {
    let stem = match wanted.strip_suffix('s') {
        Some(s) if s.len() > 2 && !s.ends_with('s') => s,
        _ => wanted,
    };
    if stem.chars().count() < 3 { word == wanted } else { word.starts_with(stem) }
}

/// How many of `n` words a declaration has to match: half of them, and never
/// fewer than two.
fn needed(n: usize) -> usize {
    n.div_ceil(2).max(2)
}

struct Candidate {
    path: String,
    id: i64,
    name: String,
    line: i64,
    /// Worth of each query word here, 0 when it was not found.
    worth: Vec<f64>,
}

fn worth(words: &[String], name: &str, qualified: &str, text: [&str; 2]) -> Vec<f64> {
    let in_name = split_words(name);
    let in_qualified = split_words(qualified);
    let in_text: Vec<String> = text.iter().flat_map(|t| split_words(t)).collect();
    let has = |all: &[String], w: &str| all.iter().any(|x| fits(w, x));
    // A long name that happens to hold a word says less than a short one.
    let about = in_name.iter().filter(|x| words.iter().any(|w| fits(w, x))).count() as f64
        / in_name.len().max(1) as f64;
    words
        .iter()
        .map(|w| {
            if has(&in_name, w) {
                IN_NAME * (0.5 + about / 2.0)
            } else if has(&in_qualified, w) {
                IN_QUALIFIED_NAME
            } else if has(&in_text, w) {
                IN_TEXT
            } else {
                0.0
            }
        })
        .collect()
}

/// Ranks the declarations it is given by how well they match the words.
pub(super) struct Ranking<'w> {
    words: &'w [String],
    total: usize,
    /// In how many declarations each word was found.
    seen_in: Vec<usize>,
    matched: Vec<Candidate>,
}

impl<'w> Ranking<'w> {
    pub(super) fn new(words: &'w [String]) -> Self {
        Self { words, total: 0, seen_in: vec![0; words.len()], matched: Vec::new() }
    }

    pub(super) fn add(&mut self, t: &SymbolText<'_>) {
        self.total += 1;
        let worth = worth(self.words, t.name, t.qualified_name, [t.signature, t.docstring]);
        for (n, w) in self.seen_in.iter_mut().zip(&worth) {
            *n += usize::from(*w > 0.0);
        }
        if worth.iter().filter(|w| **w > 0.0).count() >= needed(self.words.len()) {
            self.matched.push(Candidate {
                path: t.file_path.to_string(),
                id: t.id,
                name: t.name.to_string(),
                line: t.line_no,
                worth,
            });
        }
    }

    /// File path and row id of the best `limit` declarations, best first.
    pub(super) fn best(self, limit: usize) -> Vec<(String, i64)> {
        // A word that is everywhere tells declarations apart less than a rare one.
        let rarity: Vec<f64> =
            self.seen_in.iter().map(|n| (1.0 + self.total as f64 / (*n).max(1) as f64).ln()).collect();
        let score = |c: &Candidate| c.worth.iter().zip(&rarity).map(|(w, r)| w * r).sum::<f64>();
        let mut scored: Vec<(f64, Candidate)> = self.matched.into_iter().map(|c| (score(&c), c)).collect();
        scored.sort_by(|(a, x), (b, y)| {
            b.total_cmp(a)
                .then_with(|| x.name.len().cmp(&y.name.len()))
                .then_with(|| (&x.name, &x.path, x.line, x.id).cmp(&(&y.name, &y.path, y.line, y.id)))
        });
        scored.truncate(limit);
        scored.into_iter().map(|(_, c)| (c.path, c.id)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_split_into_words() {
        assert_eq!(split_words("agent_identity"), ["agent", "identity"]);
        assert_eq!(split_words("HTTPServer_v2.newID"), ["http", "server", "v2", "new", "id"]);
        assert_eq!(split_words("Déjà::vu"), ["déjà", "vu"]);
        assert!(split_words(" _ ").is_empty());
    }

    #[test]
    fn only_a_query_with_a_space_has_words() {
        for plain in ["agent_identity", "Greeter.new", "a::b", "", "  one ", "one one", "one _"] {
            assert!(query_words(plain).is_empty(), "{plain:?}");
        }
        assert_eq!(query_words("Agent  identity agent"), ["agent", "identity"]);
        let many: Vec<String> = (0..40).map(|i| format!("w{i}")).collect();
        assert_eq!(query_words(&many.join(" ")).len(), MAX_WORDS);
    }

    #[test]
    fn a_word_fits_its_longer_and_singular_forms() {
        assert!(fits("tokens", "token") && fits("verify", "verifying") && fits("is", "is"));
        assert!(!fits("is", "issue") && !fits("token", "tok") && !fits("class", "clamp"));
        assert_eq!([2, 3, 4, 5].map(needed), [2, 2, 2, 3]);
    }
}

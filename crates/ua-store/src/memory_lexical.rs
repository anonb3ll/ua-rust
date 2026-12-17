//! Scoped lexical BM25 over `memory_fts` (`docs/memory.md` §3, task #2975).
//!
//! SQLite FTS5's built-in `bm25()` computes `N`, document frequency (`df`),
//! and average document length (`avgdl`) over the entire `memory_fts` table
//! regardless of `WHERE`, allowing hidden notes (another organization's notes
//! or another owner's `private` notes) to shift visible notes' raw lexical
//! scores and order.
//!
//! This module uses FTS5 only as a match index and tokenizer, computing BM25
//! in Rust from **eligible-only** statistics:
//! - query terms are tokenized by an in-memory FTS5 table with the identical
//!   `porter unicode61 remove_diacritics 2` tokenizer and read through
//!   `fts5vocab` (capped at [`MAX_QUERY_TERMS`] distinct terms in FTS5 order);
//! - eligible `N`, `avgdl`, and per-document lengths come from
//!   `memory_fts_docsize` joined to `memory` under the caller's scoped
//!   eligibility predicate;
//! - candidate matches come from `memory_fts MATCH` filtered to eligible notes
//!   in deterministic FTS5 rowid (`memory.seq`) order, capped at
//!   [`MAX_LEXICAL_MATCHES`];
//! - per-field term frequencies (`tf`) come from a connection-local
//!   `temp.memory_fts_vocab` (`fts5vocab(main, memory_fts, instance)`) view
//!   over `memory_fts`, filtered strictly to eligible notes;
//! - top-`k` truncation and snippet extraction happen **after** scoped BM25
//!   scoring.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, OptionalExtension, params};
use ua_core::UaResult;

/// Maximum distinct indexed query terms scored per lexical pass (`docs/memory.md` §3).
pub const MAX_QUERY_TERMS: usize = 32;

/// Maximum eligible matches scored per lexical pass (`docs/memory.md` §3).
pub const MAX_LEXICAL_MATCHES: usize = 10_000;

/// FTS5 tokenizer declaration that matches `memory_fts` (`ua-memory/src/schema.rs`).
pub const MEMORY_FTS_TOKENIZER: &str = "porter unicode61 remove_diacritics 2";

const BM25_K1: f64 = 1.2;
const BM25_B: f64 = 0.75;
/// FTS5's floor for IDF when `df >= N / 2` (`ext/fts5/fts5_aux.c`).
const BM25_IDF_FLOOR: f64 = 1e-6;
/// Maximum `memory.seq` for which we allocate a dense bitset + doc-length table.
/// At 500,000 rows: ~62 KiB for the bitset and ~2 MiB for the `u32` lengths.
const DENSE_SEQ_LIMIT: i64 = 500_000;
/// Candidate count threshold below which (when `max_cand` is large) we compute
/// per-candidate term frequencies by tokenizing the small candidate set through
/// the identical FTS5 tokenizer rather than scanning a massive `fts5vocab`
/// posting list up to a high `max_cand`.
const SMALL_CANDIDATE_TF_THRESHOLD: usize = 256;
const HIGH_MAX_CAND_THRESHOLD: i64 = 20_000;

/// One indexed query term returned by FTS5 tokenization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedTerm {
    /// Exact indexed form as stored in `memory_fts` (stemmed and diacritic-folded).
    pub term: String,
    /// An unstemmed literal word that FTS5 tokenizes to exactly `[term]`.
    /// Passing `format!("\"{match_literal}\"")` to `memory_fts MATCH` matches
    /// the exact same postings as `fts5vocab WHERE term = term`, avoiding
    /// Porter double-stemming drift on words like `universal` -> `univers` -> `univ`.
    pub match_literal: Option<String>,
}

/// Distinct indexed query terms from FTS5 tokenization, capped at [`MAX_QUERY_TERMS`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryTerms {
    /// Distinct indexed terms in FTS5 order, at most [`MAX_QUERY_TERMS`].
    pub terms: Vec<IndexedTerm>,
    /// True when the input produced more than [`MAX_QUERY_TERMS`] distinct indexed terms.
    pub truncated: bool,
}

/// One scoped lexical hit after Rust BM25 scoring.
#[derive(Debug, Clone)]
pub struct ScopedLexHit {
    pub seq: i64,
    pub id: String,
    /// Negative BM25 score (more negative = stronger match, matching SQLite FTS5 `bm25()`).
    pub score: f64,
    pub snippet: Option<String>,
}

/// Output of one scoped lexical pass.
#[derive(Debug, Clone, Default)]
pub struct ScopedLexPass {
    /// Top hits sorted best-first (`score ASC, seq ASC`), capped at `top_k`.
    pub hits: Vec<ScopedLexHit>,
    /// True when either [`MAX_QUERY_TERMS`] or [`MAX_LEXICAL_MATCHES`] was hit.
    pub truncated: bool,
}

/// One related-memory row returned for `session_packet`.
#[derive(Debug, Clone)]
pub struct RelatedMemoryRow {
    pub id: String,
    pub title: Option<String>,
    pub content: String,
    pub author: Option<String>,
    pub epistemic: Option<String>,
    pub confidence: Option<f64>,
    pub evidence: Option<String>,
    pub valid_from: Option<String>,
}

// ── SQLite FTS5 varint decoding ────────────────────────────────────────────

/// Decode the total token count across all FTS5 columns from a `memory_fts_docsize.sz`
/// blob. FTS5 encodes one big-endian SQLite varint (1..=9 bytes) per column.
pub fn decode_docsize_total(sz: &[u8]) -> u64 {
    if sz.len() == 3 && (sz[0] | sz[1] | sz[2]) < 0x80 {
        return u64::from(sz[0]) + u64::from(sz[1]) + u64::from(sz[2]);
    }
    let mut total = 0u64;
    let mut i = 0usize;
    while i < sz.len() {
        let (val, consumed) = decode_sqlite_varint(&sz[i..]);
        total = total.saturating_add(val);
        if consumed == 0 {
            break;
        }
        i += consumed;
    }
    total
}

/// Decode one SQLite big-endian varint (`sqlite3Fts5GetVarint`).
fn decode_sqlite_varint(bytes: &[u8]) -> (u64, usize) {
    if bytes.is_empty() {
        return (0, 0);
    }
    let b0 = bytes[0];
    if b0 < 0x80 {
        return (u64::from(b0), 1);
    }
    let mut val = u64::from(b0 & 0x7f);
    let max_len = bytes.len().min(9);
    for (idx, &b) in bytes.iter().enumerate().take(max_len).skip(1) {
        if idx == 8 {
            val = (val << 8) | u64::from(b);
            return (val, 9);
        }
        val = (val << 7) | u64::from(b & 0x7f);
        if b < 0x80 {
            return (val, idx + 1);
        }
    }
    (val, max_len)
}

// ── Thread-local FTS5 tokenizer ────────────────────────────────────────────

struct TokenizerState {
    conn: Connection,
}

impl TokenizerState {
    fn open() -> UaResult<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(&format!(
            "CREATE VIRTUAL TABLE q_fts USING fts5(
                 body,
                 tokenize='{MEMORY_FTS_TOKENIZER}'
             );
             CREATE VIRTUAL TABLE q_vocab USING fts5vocab(q_fts, row);
             CREATE VIRTUAL TABLE doc_fts USING fts5(
                 title, content, tags,
                 tokenize='{MEMORY_FTS_TOKENIZER}'
             );
             CREATE VIRTUAL TABLE doc_vocab USING fts5vocab(doc_fts, instance);"
        ))?;
        Ok(Self { conn })
    }

    fn distinct_terms_capped(&self, text: &str, cap: usize) -> UaResult<(Vec<String>, bool)> {
        self.conn.execute("DELETE FROM q_fts", [])?;
        self.conn.execute("INSERT INTO q_fts(body) VALUES (?1)", [text])?;
        let mut stmt = self.conn.prepare_cached("SELECT term FROM q_vocab LIMIT ?1")?;
        let limit = (cap + 1) as i64;
        let mut terms: Vec<String> =
            stmt.query_map([limit], |r| r.get::<_, String>(0))?.collect::<Result<_, _>>()?;
        let truncated = terms.len() > cap;
        if truncated {
            terms.truncate(cap);
        }
        Ok((terms, truncated))
    }

    fn single_term_of(&self, word: &str) -> UaResult<Option<String>> {
        self.conn.execute("DELETE FROM q_fts", [])?;
        self.conn.execute("INSERT INTO q_fts(body) VALUES (?1)", [word])?;
        let mut stmt = self.conn.prepare_cached("SELECT term FROM q_vocab LIMIT 2")?;
        let terms: Vec<String> = stmt.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<_, _>>()?;
        Ok(if terms.len() == 1 { terms.into_iter().next() } else { None })
    }

    /// Tokenize a small batch of candidate notes through the identical FTS5
    /// tokenizer and return weighted per-term frequencies for `wanted_terms`.
    fn candidate_weighted_tf(
        &self,
        docs: &[(i64, Option<String>, String, String)],
        wanted_terms: &[String],
        weights: [f64; 3],
    ) -> UaResult<HashMap<(i64, usize), f64>> {
        self.conn.execute("DELETE FROM doc_fts", [])?;
        {
            let mut ins = self
                .conn
                .prepare_cached("INSERT INTO doc_fts(rowid, title, content, tags) VALUES (?1, ?2, ?3, ?4)")?;
            for (seq, title, content, tags) in docs {
                ins.execute(params![seq, title, content, tags])?;
            }
        }
        let mut out: HashMap<(i64, usize), f64> = HashMap::new();
        let mut q = self.conn.prepare_cached("SELECT doc, col FROM doc_vocab WHERE term = ?1")?;
        for (t_idx, term) in wanted_terms.iter().enumerate() {
            let mut rows = q.query([term])?;
            while let Some(row) = rows.next()? {
                let doc: i64 = row.get(0)?;
                let col: &str = row.get_ref(1)?.as_str().map_err(rusqlite::Error::from)?;
                let w = column_weight(col, weights);
                if w != 0.0 {
                    *out.entry((doc, t_idx)).or_insert(0.0) += w;
                }
            }
        }
        Ok(out)
    }

    /// Compute FTS5 highlighted snippets for a small batch of final winning
    /// notes (`(seq, title, content, tags_json, fts_match)`) using the identical
    /// in-memory `doc_fts` tokenizer without touching the database pool again.
    fn snippets_for_docs(
        &self,
        docs: &[(i64, Option<&str>, &str, String, &str)],
    ) -> UaResult<HashMap<i64, String>> {
        let mut out = HashMap::with_capacity(docs.len());
        let mut ins = self
            .conn
            .prepare_cached("INSERT INTO doc_fts(rowid, title, content, tags) VALUES (?1, ?2, ?3, ?4)")?;
        let mut q = self.conn.prepare_cached(
            "SELECT snippet(doc_fts, 1, '[', ']', ' … ', 20) \
             FROM doc_fts WHERE doc_fts MATCH ?1 AND doc_fts.rowid = ?2",
        )?;
        for (seq, title, content, tags, fts_match) in docs {
            self.conn.execute("DELETE FROM doc_fts", [])?;
            ins.execute(params![seq, title, content, tags])?;
            if let Ok(Some(Some(snip))) =
                q.query_row(params![fts_match, seq], |r| r.get::<_, Option<String>>(0)).optional()
                && !snip.is_empty()
            {
                out.insert(*seq, snip);
            }
        }
        Ok(out)
    }
}

thread_local! {
    static TOKENIZER: RefCell<Option<TokenizerState>> = const { RefCell::new(None) };
}

fn with_tokenizer<T>(f: impl FnOnce(&TokenizerState) -> UaResult<T>) -> UaResult<T> {
    TOKENIZER.with(|cell| {
        let mut borrow = cell.borrow_mut();
        if borrow.is_none() {
            *borrow = Some(TokenizerState::open()?);
        }
        let state = borrow.as_ref().expect("tokenizer initialized");
        let res = f(state);
        if res.is_err() {
            // Reset on unexpected SQLite failure so subsequent calls start clean.
            *borrow = None;
        }
        res
    })
}

/// Tokenize raw query tokens using FTS5's own tokenizer (`porter unicode61
/// remove_diacritics 2`) via a temporary in-memory `fts5` + `fts5vocab` table.
///
/// Returns up to [`MAX_QUERY_TERMS`] distinct indexed terms in FTS5 order and
/// whether more than [`MAX_QUERY_TERMS`] distinct terms were present. Also
/// records a 1-to-1 unstemmed `match_literal` whenever available so `df` scans
/// can use `memory_fts MATCH` without Porter double-stemming drift.
pub fn tokenize_query_tokens(tokens: &[String]) -> UaResult<QueryTerms> {
    if tokens.is_empty() {
        return Ok(QueryTerms::default());
    }
    let joined = tokens.join(" ");
    with_tokenizer(|tok| {
        let (raw_terms, truncated) = tok.distinct_terms_capped(&joined, MAX_QUERY_TERMS)?;
        if raw_terms.is_empty() {
            return Ok(QueryTerms { terms: Vec::new(), truncated });
        }
        // Build a map from indexed term -> unstemmed raw word from the input
        // tokens (splitting on non-alphanumeric chars so compound tokens like
        // `financial-report` still yield clean single-term literals).
        let wanted: HashSet<&str> = raw_terms.iter().map(String::as_str).collect();
        let mut literals: HashMap<String, String> = HashMap::new();
        for token in tokens {
            for piece in token.split(|c: char| !c.is_alphanumeric()) {
                if piece.is_empty() || piece.contains('"') {
                    continue;
                }
                if let Some(stem) = tok.single_term_of(piece)?
                    && wanted.contains(stem.as_str())
                {
                    literals.entry(stem).or_insert_with(|| piece.to_string());
                }
            }
        }
        // For any term without an extracted literal, check if the indexed term
        // itself is idempotent under FTS5 tokenization.
        let mut terms = Vec::with_capacity(raw_terms.len());
        for term in raw_terms {
            let match_literal = match literals.remove(&term) {
                Some(lit) => Some(lit),
                None => {
                    if !term.contains('"') && tok.single_term_of(&term)?.as_deref() == Some(term.as_str()) {
                        Some(term.clone())
                    } else {
                        None
                    }
                }
            };
            terms.push(IndexedTerm { term, match_literal });
        }
        Ok(QueryTerms { terms, truncated })
    })
}

/// Filter `tokens` down to those whose FTS5 indexed terms overlap `kept`, for
/// building a bounded OR `MATCH` expression when [`QueryTerms::truncated`] is true.
///
/// A multi-term token (e.g. a hyphenated phrase) is kept only if every indexed
/// term it produces is in `kept`, so a dropped term past [`MAX_QUERY_TERMS`]
/// never enters matching. Any kept indexed term not covered by a surviving
/// token is matched via its `match_literal` (when available).
pub fn filter_or_tokens_for_kept_terms(tokens: &[String], kept: &QueryTerms) -> UaResult<Vec<String>> {
    if !kept.truncated {
        return Ok(tokens.to_vec());
    }
    let kept_set: HashSet<&str> = kept.terms.iter().map(|t| t.term.as_str()).collect();
    let mut covered: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    with_tokenizer(|tok| {
        for token in tokens {
            let (its, overflow) = tok.distinct_terms_capped(token, MAX_QUERY_TERMS)?;
            if !overflow && !its.is_empty() && its.iter().all(|t| kept_set.contains(t.as_str())) {
                for t in its {
                    covered.insert(t);
                }
                out.push(token.clone());
            }
        }
        Ok(())
    })?;
    for qt in &kept.terms {
        if !covered.contains(&qt.term)
            && let Some(lit) = &qt.match_literal
        {
            out.push(lit.clone());
            covered.insert(qt.term.clone());
        }
    }
    Ok(out)
}

// ── Connection setup & read snapshot ───────────────────────────────────────

/// Ensure `temp.memory_fts_vocab` exists on `conn`. Works on both read-write
/// and `SQLITE_OPEN_READ_ONLY` pooled connections (the `temp` schema is always
/// in-memory writable and reads `main.memory_fts` live without writing to `main`).
fn ensure_temp_vocab(conn: &Connection) -> UaResult<()> {
    conn.execute_batch(
        "CREATE VIRTUAL TABLE IF NOT EXISTS temp.memory_fts_vocab \
         USING fts5vocab(main, memory_fts, instance);",
    )?;
    Ok(())
}

/// Keeps a read-only snapshot pinned across the multiple queries of a scoped
/// lexical search so concurrent WAL commits cannot skew `N`, `avgdl`, `df`,
/// and `tf` relative to each other. Always releases the transaction on drop.
pub struct ReadSnapshot<'c> {
    conn: &'c Connection,
    owns_tx: bool,
}

impl<'c> ReadSnapshot<'c> {
    pub fn open(conn: &'c Connection) -> UaResult<Self> {
        ensure_temp_vocab(conn)?;
        let owns_tx = if conn.is_autocommit() {
            conn.execute_batch("BEGIN DEFERRED")?;
            true
        } else {
            false
        };
        Ok(Self { conn, owns_tx })
    }
}

impl Drop for ReadSnapshot<'_> {
    fn drop(&mut self) {
        if self.owns_tx && !self.conn.is_autocommit() {
            let _ = self.conn.execute_batch("COMMIT");
        }
    }
}

// ── Eligible corpus statistics ─────────────────────────────────────────────

enum EligibleStorage {
    /// Dense bitset + total token lengths indexed directly by `seq as usize`.
    Dense { bits: Vec<u64>, lens: Vec<u32> },
    /// Sparse fallback when `memory.seq` exceeds [`DENSE_SEQ_LIMIT`] or is non-positive.
    Sparse { lens: HashMap<i64, u32> },
}

impl EligibleStorage {
    fn new_dense() -> Self {
        Self::Dense { bits: Vec::new(), lens: Vec::new() }
    }

    #[inline]
    fn insert(&mut self, seq: i64, doc_len: u32) {
        if !(0..=DENSE_SEQ_LIMIT).contains(&seq) {
            self.promote_to_sparse();
        }
        match self {
            Self::Dense { bits, lens } => {
                let idx = seq as usize;
                let word = idx >> 6;
                if word >= bits.len() {
                    bits.resize(word + 1, 0);
                }
                bits[word] |= 1u64 << (idx & 63);
                if idx == lens.len() {
                    lens.push(doc_len);
                } else {
                    if idx > lens.len() {
                        lens.resize(idx + 1, 0);
                    }
                    lens[idx] = doc_len;
                }
            }
            Self::Sparse { lens } => {
                lens.insert(seq, doc_len);
            }
        }
    }

    fn promote_to_sparse(&mut self) {
        if matches!(self, Self::Sparse { .. }) {
            return;
        }
        let mut map = HashMap::new();
        if let Self::Dense { bits, lens } = self {
            for (word_idx, &word) in bits.iter().enumerate() {
                let mut w = word;
                while w != 0 {
                    let bit = w.trailing_zeros() as usize;
                    let idx = (word_idx << 6) + bit;
                    let len = lens.get(idx).copied().unwrap_or(0);
                    map.insert(idx as i64, len);
                    w &= w - 1;
                }
            }
        }
        *self = Self::Sparse { lens: map };
    }

    #[inline]
    fn contains(&self, seq: i64) -> bool {
        match self {
            Self::Dense { bits, .. } => {
                if seq < 0 {
                    return false;
                }
                let idx = seq as usize;
                let word = idx >> 6;
                bits.get(word).is_some_and(|w| (w & (1u64 << (idx & 63))) != 0)
            }
            Self::Sparse { lens } => lens.contains_key(&seq),
        }
    }

    #[inline]
    fn doc_len(&self, seq: i64) -> u64 {
        match self {
            Self::Dense { lens, .. } => {
                if seq < 0 {
                    0
                } else {
                    u64::from(lens.get(seq as usize).copied().unwrap_or(0))
                }
            }
            Self::Sparse { lens } => u64::from(lens.get(&seq).copied().unwrap_or(0)),
        }
    }
}

/// Eligible-only corpus statistics (`N`, `avgdl`, eligible set, and per-doc
/// lengths) loaded once per search and shared across `AND` and `OR` passes.
pub struct EligibleCorpus {
    n: u64,
    avg_dl: f64,
    storage: EligibleStorage,
}

/// Structured eligibility parameters for scoped lexical corpus loading,
/// keeping raw SQL predicate construction private to `ua-store`.
#[derive(Debug, Clone)]
pub struct MemoryEligibility {
    pub org: String,
    pub owner_binds: [SqlValue; 2],
    pub tags: Vec<String>,
    pub author: Option<String>,
    pub source_host: Option<String>,
    pub knowledge_tier: Option<String>,
    pub include_expired: bool,
    pub as_of: Option<String>,
    pub now: String,
    pub exclude_index_notes: bool,
}

impl Default for MemoryEligibility {
    fn default() -> Self {
        Self {
            org: String::new(),
            owner_binds: [SqlValue::Null, SqlValue::Null],
            tags: Vec::new(),
            author: None,
            source_host: None,
            knowledge_tier: None,
            include_expired: false,
            as_of: None,
            now: String::new(),
            exclude_index_notes: true,
        }
    }
}

const DELETED_TAG: &str = "meta:deleted";
const INDEX_TAG: &str = "meta:index";
const UNTAGGED_TAG: &str = "untagged";

pub(crate) fn build_eligibility_sql(elig: &MemoryEligibility) -> (String, Vec<SqlValue>) {
    let scope_binds =
        || vec![SqlValue::Text(elig.org.clone()), elig.owner_binds[0].clone(), elig.owner_binds[1].clone()];
    let mut p = scope_binds();
    let mut sql = vec![crate::graph::MEMORY_SCOPE_M.to_string()];
    if elig.exclude_index_notes {
        sql.push(
            "(m.tags = '[]' \
             OR (instr(m.tags, '\\u') = 0 AND instr(m.tags, ?) = 0 AND instr(m.tags, ?) = 0) \
             OR (NOT EXISTS (SELECT 1 FROM json_each(m.tags) WHERE value = ?) \
                 AND NOT EXISTS (SELECT 1 FROM json_each(m.tags) WHERE value = ?)))"
                .to_string(),
        );
        p.push(SqlValue::Text(DELETED_TAG.into()));
        p.push(SqlValue::Text(INDEX_TAG.into()));
        p.push(SqlValue::Text(DELETED_TAG.into()));
        p.push(SqlValue::Text(INDEX_TAG.into()));
    } else {
        sql.push(
            "(m.tags = '[]' OR (instr(m.tags, '\\u') = 0 AND instr(m.tags, ?) = 0) \
             OR NOT EXISTS (SELECT 1 FROM json_each(m.tags) WHERE value = ?))"
                .to_string(),
        );
        p.push(SqlValue::Text(DELETED_TAG.into()));
        p.push(SqlValue::Text(DELETED_TAG.into()));
    }
    let sup_sql = crate::graph::MEMORY_SCOPE_S;
    let unsuperseded = format!(
        "(m.superseded_by IS NULL OR NOT EXISTS (SELECT 1 FROM memory s WHERE s.id = m.superseded_by AND {sup_sql}))"
    );
    match &elig.as_of {
        None => {
            sql.push(unsuperseded);
            p.extend(scope_binds());
        }
        Some(at) => {
            sql.push(format!(
                "(m.valid_from IS NULL OR m.valid_from <= ?) AND (m.valid_to IS NULL OR ? < m.valid_to) \
                 AND m.created_at <= ? AND ({unsuperseded} OR m.valid_to IS NOT NULL)"
            ));
            p.extend([SqlValue::Text(at.clone()), SqlValue::Text(at.clone()), SqlValue::Text(at.clone())]);
            p.extend(scope_binds());
        }
    }
    if let Some(h) = &elig.source_host {
        sql.push("LOWER(m.source_host) = LOWER(?)".into());
        p.push(SqlValue::Text(h.clone()));
    }
    if let Some(tier) = &elig.knowledge_tier {
        sql.push("m.knowledge_tier = ?".into());
        p.push(SqlValue::Text(tier.clone()));
    }
    if !elig.include_expired {
        sql.push("(m.expires_at IS NULL OR m.expires_at > ?)".into());
        p.push(SqlValue::Text(elig.as_of.clone().unwrap_or_else(|| elig.now.clone())));
    }
    for t in &elig.tags {
        if t == UNTAGGED_TAG {
            sql.push("(m.tags = '[]' OR EXISTS (SELECT 1 FROM json_each(m.tags) WHERE value = ?))".into());
        } else {
            sql.push("EXISTS (SELECT 1 FROM json_each(m.tags) WHERE value = ?)".into());
        }
        p.push(SqlValue::Text(t.clone()));
    }
    (sql.join(" AND "), p)
}

impl EligibleCorpus {
    /// Load eligible notes and their `memory_fts_docsize` lengths under the
    /// structured [`MemoryEligibility`] scope.
    pub fn for_eligibility(conn: &Connection, elig: &MemoryEligibility) -> UaResult<Self> {
        let (sql, params) = build_eligibility_sql(elig);
        let (corpus, _) = Self::load_inner(conn, &sql, &params, elig.author.as_deref(), None)?;
        Ok(corpus)
    }

    /// Like [`Self::for_eligibility`], also accumulating open `contradicts`
    /// counts (capped per target at `max_contradictions`) in the same table
    /// scan so callers whose eligibility predicate matches `open_contradictions`
    /// avoid a second full scan of `memory`.
    pub fn for_eligibility_with_contradictions(
        conn: &Connection,
        elig: &MemoryEligibility,
        max_contradictions: i64,
    ) -> UaResult<(Self, HashMap<String, i64>)> {
        let (sql, params) = build_eligibility_sql(elig);
        Self::load_inner(conn, &sql, &params, elig.author.as_deref(), Some(max_contradictions))
    }

    fn load_inner(
        conn: &Connection,
        filter_sql: &str,
        filter_params: &[SqlValue],
        author_filter: Option<&str>,
        max_contradictions: Option<i64>,
    ) -> UaResult<(Self, HashMap<String, i64>)> {
        let sql = match (author_filter.is_some(), max_contradictions.is_some()) {
            (false, false) => format!(
                "SELECT m.seq, d.sz FROM memory m \
                 JOIN memory_fts_docsize d ON d.id = m.seq \
                 WHERE {filter_sql}"
            ),
            (false, true) => format!(
                "SELECT m.seq, d.sz, m.contradicts FROM memory m \
                 JOIN memory_fts_docsize d ON d.id = m.seq \
                 WHERE {filter_sql}"
            ),
            (true, false) => format!(
                "SELECT m.seq, d.sz, m.author FROM memory m \
                 JOIN memory_fts_docsize d ON d.id = m.seq \
                 WHERE {filter_sql}"
            ),
            (true, true) => format!(
                "SELECT m.seq, d.sz, m.author, m.contradicts FROM memory m \
                 JOIN memory_fts_docsize d ON d.id = m.seq \
                 WHERE {filter_sql}"
            ),
        };
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(filter_params.iter()))?;
        let mut n = 0u64;
        let mut total_len = 0u64;
        let mut storage = EligibleStorage::new_dense();
        let mut contradictions: HashMap<String, i64> = HashMap::new();
        let contra_col = if author_filter.is_some() { 3 } else { 2 };
        while let Some(row) = rows.next()? {
            if let Some(want_author) = author_filter {
                match row.get_ref(2)? {
                    rusqlite::types::ValueRef::Text(got) if got == want_author.as_bytes() => {}
                    _ => continue,
                }
            }
            let seq: i64 = row.get(0)?;
            let sz: &[u8] = row.get_ref(1)?.as_blob().map_err(rusqlite::Error::from)?;
            let doc_len = decode_docsize_total(sz);
            n += 1;
            total_len = total_len.saturating_add(doc_len);
            storage.insert(seq, doc_len.min(u64::from(u32::MAX)) as u32);
            if let Some(cap) = max_contradictions
                && let rusqlite::types::ValueRef::Text(raw) = row.get_ref(contra_col)?
                && let Ok(list) = serde_json::from_slice::<Vec<serde_json::Value>>(raw)
            {
                for item in list {
                    let target = match item {
                        serde_json::Value::String(s) => s,
                        other => other.to_string(),
                    };
                    let entry = contradictions.entry(target).or_insert(0);
                    if *entry < cap {
                        *entry += 1;
                    }
                }
            }
        }
        let avg_dl = if n > 0 { total_len as f64 / n as f64 } else { 0.0 };
        Ok((Self { n, avg_dl, storage }, contradictions))
    }

    /// Number of eligible notes (`N`).
    pub fn len(&self) -> u64 {
        self.n
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    #[inline]
    pub fn contains(&self, seq: i64) -> bool {
        self.storage.contains(seq)
    }

    #[inline]
    fn doc_len(&self, seq: i64) -> u64 {
        self.storage.doc_len(seq)
    }
}

#[inline]
fn column_weight(col: &str, weights: [f64; 3]) -> f64 {
    column_weight_bytes(col.as_bytes(), weights)
}

#[inline]
fn column_weight_bytes(col: &[u8], weights: [f64; 3]) -> f64 {
    match col {
        b"title" => weights[0],
        b"content" => weights[1],
        b"tags" => weights[2],
        _ => 0.0,
    }
}

/// Compute SQLite-FTS5-consistent BM25 IDF over eligible corpus size `n` and
/// scoped document frequency `df`.
#[inline]
fn bm25_idf(n: u64, df: u64) -> f64 {
    let n_f = n as f64;
    let df_f = df as f64;
    let raw = ((n_f - df_f + 0.5) / (df_f + 0.5)).ln();
    if raw <= 0.0 || !raw.is_finite() { BM25_IDF_FLOOR } else { raw }
}

/// Run one scoped lexical pass:
/// 1. Collect up to [`MAX_LEXICAL_MATCHES`] eligible candidate `seq`s from
///    `memory_fts MATCH fts_match` in FTS5 rowid (`memory.seq`) order.
/// 2. Compute scoped `df` and per-candidate weighted `tf` from
///    `temp.memory_fts_vocab` (filtered strictly by `corpus`).
/// 3. Compute BM25 in Rust, sort best-first (`score ASC, seq ASC`), and keep
///    only the top `top_k`.
/// 4. Fetch `memory.id` (and optional FTS5 snippet) only for the winning `top_k`.
pub fn score_pass(
    conn: &Connection,
    corpus: &EligibleCorpus,
    fts_match: &str,
    query_terms: &QueryTerms,
    weights: [f64; 3],
    top_k: usize,
    with_snippet: bool,
) -> UaResult<ScopedLexPass> {
    let mut truncated = query_terms.truncated;
    if corpus.is_empty() || fts_match.is_empty() || query_terms.terms.is_empty() || top_k == 0 {
        return Ok(ScopedLexPass { hits: Vec::new(), truncated });
    }

    // 1. Collect bounded eligible candidates in FTS5 match order (rowid / memory.seq ASC).
    let mut candidates: Vec<i64> = Vec::new();
    let mut cand_stmt = conn.prepare_cached("SELECT rowid FROM memory_fts WHERE memory_fts MATCH ?1")?;
    let Ok(mut cand_rows) = cand_stmt.query([fts_match]) else {
        // Preserve FTS5 syntax-error tolerance: bad MATCH yields empty hits.
        return Ok(ScopedLexPass { hits: Vec::new(), truncated });
    };
    while let Some(row) = cand_rows.next()? {
        let seq: i64 = row.get(0)?;
        if !corpus.contains(seq) {
            continue;
        }
        if candidates.len() == MAX_LEXICAL_MATCHES {
            truncated = true;
            break;
        }
        candidates.push(seq);
    }
    drop(cand_rows);
    if candidates.is_empty() {
        return Ok(ScopedLexPass { hits: Vec::new(), truncated });
    }
    // Ensure strict ascending order for two-pointer merge with fts5vocab.
    if !candidates.windows(2).all(|w| w[0] < w[1]) {
        candidates.sort_unstable();
        candidates.dedup();
    }
    let max_cand = *candidates.last().expect("candidates non-empty");
    let num_cands = candidates.len();

    // 2. Gather scoped df and per-candidate weighted tf for each kept query term.
    let use_small_cand_tf = num_cands <= SMALL_CANDIDATE_TF_THRESHOLD && max_cand > HIGH_MAX_CAND_THRESHOLD;
    let small_cand_tfs: Option<HashMap<(i64, usize), f64>> = if use_small_cand_tf {
        let mut docs = Vec::with_capacity(num_cands);
        let mut doc_stmt = conn.prepare_cached("SELECT title, content, tags FROM memory WHERE seq = ?1")?;
        for &seq in &candidates {
            if let Some((title, content, tags)) = doc_stmt
                .query_row([seq], |r| {
                    Ok((r.get::<_, Option<String>>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
                })
                .optional()?
            {
                docs.push((seq, title, content, tags));
            }
        }
        let wanted: Vec<String> = query_terms.terms.iter().map(|t| t.term.clone()).collect();
        Some(with_tokenizer(|tok| tok.candidate_weighted_tf(&docs, &wanted, weights))?)
    } else {
        None
    };

    let mut scores = vec![0.0f64; num_cands];
    let avg_dl = corpus.avg_dl;
    let mut vocab_stmt = conn.prepare_cached("SELECT doc, col FROM temp.memory_fts_vocab WHERE term = ?1")?;
    let mut df_tail_stmt =
        conn.prepare_cached("SELECT rowid FROM memory_fts WHERE memory_fts MATCH ?1 AND rowid > ?2")?;
    let mut df_all_stmt = conn.prepare_cached("SELECT rowid FROM memory_fts WHERE memory_fts MATCH ?1")?;

    let max_df = MAX_LEXICAL_MATCHES as u64;
    let mut term_tf = vec![0.0f64; num_cands];
    for (t_idx, qt) in query_terms.terms.iter().enumerate() {
        term_tf.fill(0.0);
        let mut df = 0u64;

        if let Some(precomputed) = &small_cand_tfs {
            // Fast path for tiny candidate set at high seq: tf came from identical
            // FTS5 tokenization of the candidate rows; df comes from MATCH or vocab,
            // bounded at MAX_LEXICAL_MATCHES eligible docs.
            for (c_idx, &seq) in candidates.iter().enumerate() {
                if let Some(&w) = precomputed.get(&(seq, t_idx)) {
                    term_tf[c_idx] = w;
                }
            }
            if let Some(lit) = &qt.match_literal {
                let m_expr = format!("\"{lit}\"");
                let mut rows = df_all_stmt.query([m_expr])?;
                while let Some(row) = rows.next()? {
                    let doc: i64 = row.get(0)?;
                    if corpus.contains(doc) {
                        if df == max_df {
                            truncated = true;
                            break;
                        }
                        df += 1;
                    }
                }
            } else {
                let mut prev_doc = i64::MIN;
                let mut rows = vocab_stmt.query([qt.term.as_str()])?;
                while let Some(row) = rows.next()? {
                    let doc: i64 = row.get(0)?;
                    if doc != prev_doc && corpus.contains(doc) {
                        if df == max_df {
                            truncated = true;
                            break;
                        }
                        df += 1;
                        prev_doc = doc;
                    }
                }
            }
        } else {
            // Standard path: single pass over `temp.memory_fts_vocab` in doc ASC
            // order, two-pointer merging against `candidates` for tf and counting
            // eligible docs for df (bounded at MAX_LEXICAL_MATCHES eligible docs).
            // Once `doc > max_cand`, stop immediately if `df` already reached
            // `MAX_LEXICAL_MATCHES`; otherwise finish `df` via fast `memory_fts MATCH`
            // tail scan up to `MAX_LEXICAL_MATCHES`.
            let mut cand_pos = 0usize;
            let mut prev_eligible_doc = i64::MIN;
            let mut hit_tail = false;

            {
                let mut rows = vocab_stmt.query([qt.term.as_str()])?;
                while let Some(row) = rows.next()? {
                    let doc: i64 = row.get(0)?;
                    if doc > max_cand {
                        if df >= max_df {
                            if corpus.contains(doc) {
                                truncated = true;
                                break;
                            }
                            continue;
                        }
                        if qt.match_literal.is_some() {
                            hit_tail = true;
                            break;
                        }
                        if doc != prev_eligible_doc && corpus.contains(doc) {
                            if df == max_df {
                                truncated = true;
                                break;
                            }
                            df += 1;
                            prev_eligible_doc = doc;
                        }
                        continue;
                    }
                    if !corpus.contains(doc) {
                        continue;
                    }
                    if doc != prev_eligible_doc {
                        if df < max_df {
                            df += 1;
                        } else {
                            truncated = true;
                        }
                        prev_eligible_doc = doc;
                    }
                    while cand_pos < num_cands && candidates[cand_pos] < doc {
                        cand_pos += 1;
                    }
                    if cand_pos < num_cands
                        && candidates[cand_pos] == doc
                        && let rusqlite::types::ValueRef::Text(col_bytes) = row.get_ref(1)?
                    {
                        term_tf[cand_pos] += column_weight_bytes(col_bytes, weights);
                    }
                }
            }

            if hit_tail
                && df < max_df
                && let Some(lit) = &qt.match_literal
            {
                let m_expr = format!("\"{lit}\"");
                let mut rows = df_tail_stmt.query(params![m_expr, max_cand])?;
                while let Some(row) = rows.next()? {
                    let doc: i64 = row.get(0)?;
                    if corpus.contains(doc) {
                        if df == max_df {
                            truncated = true;
                            break;
                        }
                        df += 1;
                    }
                }
            }
        }

        if df == 0 || avg_dl <= 0.0 {
            continue;
        }
        let idf = bm25_idf(corpus.len(), df);
        for (c_idx, &f) in term_tf.iter().enumerate() {
            if f <= 0.0 {
                continue;
            }
            let d_len = corpus.doc_len(candidates[c_idx]) as f64;
            let denom = f + BM25_K1 * (1.0 - BM25_B + BM25_B * d_len / avg_dl);
            if denom > 0.0 {
                scores[c_idx] -= idf * (f * (BM25_K1 + 1.0)) / denom;
            }
        }
    }

    // 3. Rank best-first (`score ASC, seq ASC`) and cap to `top_k` AFTER scoring.
    let mut ranked: Vec<(i64, f64)> = candidates.into_iter().zip(scores).collect();
    ranked.sort_by(|a, b| {
        a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal).then_with(|| a.0.cmp(&b.0))
    });
    ranked.truncate(top_k);

    // 4. Fetch `id` (and optional snippet) only for the winning `top_k` notes.
    let mut hits = Vec::with_capacity(ranked.len());
    if with_snippet {
        let mut snip_stmt = conn.prepare_cached(
            "SELECT m.id, snippet(memory_fts, 1, '[', ']', ' … ', 20) \
             FROM memory_fts JOIN memory m ON m.seq = memory_fts.rowid \
             WHERE memory_fts MATCH ?1 AND memory_fts.rowid = ?2",
        )?;
        for (seq, score) in ranked {
            if let Some((id, snippet)) = snip_stmt
                .query_row(params![fts_match, seq], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                })
                .optional()?
            {
                hits.push(ScopedLexHit { seq, id, score, snippet });
            }
        }
    } else {
        let mut id_stmt = conn.prepare_cached("SELECT id FROM memory WHERE seq = ?1")?;
        for (seq, score) in ranked {
            if let Some(id) = id_stmt.query_row([seq], |r| r.get::<_, String>(0)).optional()? {
                hits.push(ScopedLexHit { seq, id, score, snippet: None });
            }
        }
    }

    Ok(ScopedLexPass { hits, truncated })
}

/// Compute FTS5 highlighted snippets for the final `limit` winning lexical
/// hits in memory using the identical FTS5 tokenizer, avoiding extra DB
/// queries and multi-term index seeks.
pub fn compute_snippets(docs: &[(i64, Option<&str>, &str, String, &str)]) -> UaResult<HashMap<i64, String>> {
    if docs.is_empty() {
        return Ok(HashMap::new());
    }
    with_tokenizer(|tok| tok.snippets_for_docs(docs))
}

/// A note the caller can see that a live note superseded
/// ([`superseded_by_scoped`]).
#[derive(Debug, Clone, PartialEq)]
pub struct SupersededMemoryRow {
    pub id: String,
    pub title: Option<String>,
    pub author: Option<String>,
    pub valid_from: Option<String>,
    pub superseded_by: String,
}

/// The notes visible under `scope_org` and `owner_binds` (the binds of
/// [`crate::graph::MEMORY_SCOPE_S`]) whose `superseded_by` is one of
/// `live_ids`, oldest first (creation time, then id). An invisible superseded
/// note never appears, so lineage cannot reveal it.
pub fn superseded_by_scoped(
    conn: &Connection,
    scope_org: &str,
    owner_binds: [SqlValue; 2],
    live_ids: &[String],
) -> UaResult<Vec<SupersededMemoryRow>> {
    if live_ids.is_empty() {
        return Ok(Vec::new());
    }
    let marks = vec!["?"; live_ids.len()].join(", ");
    let sql = format!(
        "SELECT s.id, s.title, s.author, s.valid_from, s.superseded_by FROM memory s \
         WHERE s.superseded_by IN ({marks}) AND {pred} \
         AND s.id NOT LIKE 'masterindex%' AND s.id NOT LIKE 'tagindex_%' \
         ORDER BY s.created_at, s.id",
        pred = crate::graph::MEMORY_SCOPE_S,
    );
    let mut binds: Vec<SqlValue> = live_ids.iter().map(|id| SqlValue::Text(id.clone())).collect();
    binds.push(SqlValue::Text(scope_org.to_string()));
    binds.extend(owner_binds);
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(binds), |r| {
        Ok(SupersededMemoryRow {
            id: r.get(0)?,
            title: r.get(1)?,
            author: r.get(2)?,
            valid_from: r.get(3)?,
            superseded_by: r.get(4)?,
        })
    })?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

/// Scoped BM25 related-memory lookup for `session_packet` (equal column weights
/// `[1.0, 1.0, 1.0]`, replacing `ORDER BY bm25(memory_fts) LIMIT ?`).
pub fn related_memory_scoped(
    conn: &Connection,
    scope_org: &str,
    owner_binds: [SqlValue; 2],
    tokens: &[String],
    limit: usize,
) -> UaResult<Vec<RelatedMemoryRow>> {
    if tokens.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }
    let query_terms = tokenize_query_tokens(tokens)?;
    if query_terms.terms.is_empty() {
        return Ok(Vec::new());
    }
    let kept_tokens = filter_or_tokens_for_kept_terms(tokens, &query_terms)?;
    let fts_match = kept_tokens
        .iter()
        .map(|t| format!("\"{}\"", t.replace('"', "")))
        .filter(|t| t != "\"\"")
        .collect::<Vec<_>>()
        .join(" OR ");
    if fts_match.is_empty() {
        return Ok(Vec::new());
    }

    let filter_sql = format!(
        "{m} AND (m.superseded_by IS NULL OR NOT EXISTS (SELECT 1 FROM memory s WHERE s.id = m.superseded_by AND {s})) \
         AND m.id NOT LIKE 'masterindex%' AND m.id NOT LIKE 'tagindex_%'",
        m = crate::graph::MEMORY_SCOPE_M,
        s = crate::graph::MEMORY_SCOPE_S,
    );
    let filter_params = vec![
        SqlValue::Text(scope_org.to_string()),
        owner_binds[0].clone(),
        owner_binds[1].clone(),
        SqlValue::Text(scope_org.to_string()),
        owner_binds[0].clone(),
        owner_binds[1].clone(),
    ];

    let _snap = ReadSnapshot::open(conn)?;
    let (corpus, _) = EligibleCorpus::load_inner(conn, &filter_sql, &filter_params, None, None)?;
    let pass = score_pass(conn, &corpus, &fts_match, &query_terms, [1.0, 1.0, 1.0], limit, false)?;

    let mut out = Vec::with_capacity(pass.hits.len());
    let mut row_stmt = conn.prepare_cached(
        "SELECT id, title, content, author, epistemic, confidence, evidence, valid_from \
         FROM memory WHERE seq = ?1",
    )?;
    for hit in pass.hits {
        if let Some(row) = row_stmt
            .query_row([hit.seq], |r| {
                Ok(RelatedMemoryRow {
                    id: r.get(0)?,
                    title: r.get(1)?,
                    content: r.get(2)?,
                    author: r.get(3)?,
                    epistemic: r.get(4)?,
                    confidence: r.get(5)?,
                    evidence: r.get(6)?,
                    valid_from: r.get(7)?,
                })
            })
            .optional()?
        {
            out.push(row);
        }
    }
    Ok(out)
}

/// Ids of the notes `elig` admits that carry `evidence_ref` (for example
/// `task:42`) in their `evidence` list, highest salience first, ties by note
/// id, at most `limit`, for `context_pack`'s task section
/// (`docs/memory.md` §6). The eligibility predicate is the one the scoped
/// lexical corpus uses, so a note the caller cannot see is never returned.
/// A read only: it writes no counter.
pub fn evidence_linked_ids_scoped(
    conn: &Connection,
    elig: &MemoryEligibility,
    evidence_ref: &str,
    limit: i64,
) -> UaResult<Vec<String>> {
    if limit <= 0 {
        return Ok(Vec::new());
    }
    let (filter_sql, mut p) = build_eligibility_sql(elig);
    let sql = format!(
        "SELECT m.id, m.author FROM memory m WHERE {filter_sql} \
         AND m.evidence IS NOT NULL AND json_valid(m.evidence) \
         AND EXISTS (SELECT 1 FROM json_each(m.evidence) e WHERE e.value = ?) \
         ORDER BY (m.knowledge_tier = 'canonical' AND (? IS NULL OR m.promoted_at <= ?)) DESC, \
                  COALESCE(m.salience, 0.5) DESC, m.id ASC"
    );
    p.push(SqlValue::Text(evidence_ref.to_string()));
    let as_of = elig.as_of.clone().map_or(SqlValue::Null, SqlValue::Text);
    p.push(as_of.clone());
    p.push(as_of);
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(p.iter()))?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        // An `author` filter applies in Rust, as `EligibleCorpus` applies it,
        // so the SQL never keys on a principal's label.
        if let Some(want) = elig.author.as_deref() {
            match row.get_ref(1)? {
                rusqlite::types::ValueRef::Text(got) if got == want.as_bytes() => {}
                _ => continue,
            }
        }
        out.push(row.get::<_, String>(0)?);
        if out.len() as i64 >= limit {
            break;
        }
    }
    Ok(out)
}

/// A candidate of `context_pack`'s entity-match section ([`entity_matched_refs_scoped`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityMatchRef {
    /// The matched note id.
    pub id: String,
    /// The entity kind that matched first (`task`, `branch`, or `project`).
    pub kind: String,
    /// The normalized entity value that matched.
    pub value: String,
}

/// Notes admitted by `elig` that carry a live `memory_entities` row matching
/// one of `entities` (`(kind, value)` pairs in specificity order, e.g. `task`,
/// then `branch`, then `project`), for `context_pack`'s entity-match section
/// (`docs/memory.md` §6, task #3113).
///
/// Within each `(kind, value)` pair, notes are ordered by highest salience
/// first, ties by note id. A note already matched by an earlier pair is not
/// repeated. Every candidate passes the exact same [`build_eligibility_sql`]
/// predicate used by `memory_search` and `evidence_linked_ids_scoped` (no
/// second eligibility filter). Under `elig.as_of`, an entity retired after
/// `as_of` still counts as live at `as_of`. A read only: it writes no counter.
pub fn entity_matched_refs_scoped(
    conn: &Connection,
    elig: &MemoryEligibility,
    entities: &[(String, String)],
    limit: i64,
) -> UaResult<Vec<EntityMatchRef>> {
    if limit <= 0 || entities.is_empty() {
        return Ok(Vec::new());
    }
    let (filter_sql, base_p) = build_eligibility_sql(elig);
    let retired_clause = match &elig.as_of {
        None => "e.retired_at IS NULL",
        Some(_) => "(e.retired_at IS NULL OR e.retired_at > ?)",
    };
    let sql = format!(
        "SELECT m.id, m.author FROM memory m \
         JOIN memory_entities e ON e.org_id = m.org_id AND e.note_id = m.id \
         WHERE {filter_sql} \
           AND {retired_clause} \
           AND e.kind = ? AND e.value = ? \
         ORDER BY (m.knowledge_tier = 'canonical' AND (? IS NULL OR m.promoted_at <= ?)) DESC, \
                  COALESCE(m.salience, 0.5) DESC, m.id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    let as_of = elig.as_of.clone().map_or(SqlValue::Null, SqlValue::Text);
    for (kind, value) in entities {
        if out.len() as i64 >= limit {
            break;
        }
        let mut p = base_p.clone();
        if let Some(at) = &elig.as_of {
            p.push(SqlValue::Text(at.clone()));
        }
        p.push(SqlValue::Text(kind.clone()));
        p.push(SqlValue::Text(value.clone()));
        p.push(as_of.clone());
        p.push(as_of.clone());
        let mut rows = stmt.query(rusqlite::params_from_iter(p.iter()))?;
        while let Some(row) = rows.next()? {
            if let Some(want) = elig.author.as_deref() {
                match row.get_ref(1)? {
                    rusqlite::types::ValueRef::Text(got) if got == want.as_bytes() => {}
                    _ => continue,
                }
            }
            let id: String = row.get(0)?;
            if seen.insert(id.clone()) {
                out.push(EntityMatchRef { id, kind: kind.clone(), value: value.clone() });
                if out.len() as i64 >= limit {
                    break;
                }
            }
        }
    }
    Ok(out)
}

/// A candidate of `context_pack`'s decisions section ([`decision_refs_scoped`]).
#[derive(Debug, Clone, PartialEq)]
pub struct DecisionRef {
    /// The note id.
    pub id: String,
    /// The note's salience.
    pub salience: f64,
    /// Owned by a verified human (`owner_type = 'human'` and
    /// `owner_verified = 1`); when `false`, a verified human confirmed or
    /// promoted it.
    pub human_owned: bool,
    /// Promoted to `canonical` by a verified human (at or before `as_of`).
    pub canonical: bool,
}

/// The decisions `elig` admits, for `context_pack`'s decisions section
/// (`docs/memory.md` §6): `org`-visible notes with salience at least
/// `min_salience`, owned by a verified human, promoted to `canonical` by a
/// verified human (at or before `elig.as_of` when set), or confirmed by one
/// (a `helpful` row in `memory_feedback_events` with `actor_type = 'human'`,
/// recorded at or before `elig.as_of` when one is set). Canonical notes come
/// first, then highest salience, ties by note id, at most `limit`. The caller
/// puts the `decision` tag in `elig.tags`, so the tag filter is the
/// eligibility's own.
///
/// The eligibility predicate is the one the scoped lexical corpus uses, so a
/// note the caller cannot see is never returned. `team` visibility is not a
/// tier yet (`memory.scope.v1` refuses it), so `org` is the only reach a
/// decision can have. A read only: it writes no counter.
pub fn decision_refs_scoped(
    conn: &Connection,
    elig: &MemoryEligibility,
    min_salience: f64,
    limit: i64,
) -> UaResult<Vec<DecisionRef>> {
    if limit <= 0 {
        return Ok(Vec::new());
    }
    let (filter_sql, p) = build_eligibility_sql(elig);
    let sql = format!(
        "SELECT m.id, m.author, COALESCE(m.salience, 0.5), \
                (m.owner_type = 'human' AND m.owner_verified = 1), \
                (m.knowledge_tier = 'canonical' AND (? IS NULL OR m.promoted_at <= ?)) \
         FROM memory m WHERE {filter_sql} \
         AND m.visibility = 'org' \
         AND COALESCE(m.salience, 0.5) >= ? \
         AND ((m.owner_type = 'human' AND m.owner_verified = 1) \
              OR (m.knowledge_tier = 'canonical' AND (? IS NULL OR m.promoted_at <= ?)) \
              OR EXISTS (SELECT 1 FROM memory_feedback_events f \
                          WHERE f.org_id = m.org_id AND f.note_id = m.id \
                            AND f.actor_type = 'human' AND f.kind = 'helpful' \
                            AND (? IS NULL OR f.at <= ?))) \
         ORDER BY (m.knowledge_tier = 'canonical' AND (? IS NULL OR m.promoted_at <= ?)) DESC, \
                  COALESCE(m.salience, 0.5) DESC, m.id ASC"
    );
    let as_of = elig.as_of.clone().map_or(SqlValue::Null, SqlValue::Text);
    let mut binds = vec![as_of.clone(), as_of.clone()];
    binds.extend(p);
    binds.push(SqlValue::Real(min_salience));
    binds.push(as_of.clone());
    binds.push(as_of.clone());
    binds.push(as_of.clone());
    binds.push(as_of.clone());
    binds.push(as_of.clone());
    binds.push(as_of);
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(binds.iter()))?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        // An `author` filter applies in Rust, as `EligibleCorpus` applies it,
        // so the SQL never keys on a principal's label.
        if let Some(want) = elig.author.as_deref() {
            match row.get_ref(1)? {
                rusqlite::types::ValueRef::Text(got) if got == want.as_bytes() => {}
                _ => continue,
            }
        }
        out.push(DecisionRef {
            id: row.get(0)?,
            salience: row.get(2)?,
            human_owned: row.get::<_, Option<bool>>(3)?.unwrap_or(false),
            canonical: row.get::<_, Option<bool>>(4)?.unwrap_or(false),
        });
        if out.len() as i64 >= limit {
            break;
        }
    }
    Ok(out)
}

/// Subset of `ids` admitted by `elig` whose `knowledge_tier` is `'canonical'`
/// (and promoted at or before `elig.as_of` when set). Scoped strictly by
/// `elig` so a hidden note is never matched.
pub fn canonical_ids_scoped(
    conn: &Connection,
    elig: &MemoryEligibility,
    ids: &[String],
) -> UaResult<HashSet<String>> {
    if ids.is_empty() {
        return Ok(HashSet::new());
    }
    let encoded =
        serde_json::to_string(ids).map_err(|e| ua_core::UaError::internal(format!("encode ids: {e}")))?;
    let (filter_sql, p) = build_eligibility_sql(elig);
    let sql = format!(
        "SELECT m.id FROM json_each(?) j \
         CROSS JOIN memory m ON m.id = j.value \
         WHERE {filter_sql} \
           AND m.knowledge_tier = 'canonical' \
           AND (? IS NULL OR m.promoted_at <= ?)"
    );
    let as_of = elig.as_of.clone().map_or(SqlValue::Null, SqlValue::Text);
    let mut binds = vec![SqlValue::Text(encoded)];
    binds.extend(p);
    binds.push(as_of.clone());
    binds.push(as_of);
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(binds.iter()), |r| r.get::<_, String>(0))?;
    Ok(rows.collect::<Result<HashSet<_>, _>>()?)
}

/// A candidate of `context_pack`'s episodes section ([`episode_refs_scoped`]).
#[derive(Debug, Clone, PartialEq)]
pub struct EpisodeRef {
    /// The note id.
    pub id: String,
    /// `session:<id>` or `run:<id>`.
    pub episode_key: String,
    /// The note's `updated_at`.
    pub updated_at: String,
    /// Attribution only; the caller filters its own episodes in Rust.
    pub author: Option<String>,
}

/// The caller's own episode notes admitted by `elig`, for `context_pack`'s
/// episodes section (`docs/memory.md` §6): notes with `episode_key` set,
/// owned by the caller's agent principal, updated at or after `since`.
/// Newest first, ties by note id, at most `limit`. `elig.author` is not used
/// here; the caller compares the returned attribution in Rust (SQL does not
/// key on principal labels). The eligibility predicate is the one the scoped
/// lexical corpus uses, so a note the caller cannot see is never returned.
/// A read only: it writes no counter.
pub fn episode_refs_scoped(
    conn: &Connection,
    elig: &MemoryEligibility,
    owner_agent_id: Option<&str>,
    since: &str,
    limit: i64,
) -> UaResult<Vec<EpisodeRef>> {
    if limit <= 0 {
        return Ok(Vec::new());
    }
    let (filter_sql, mut p) = build_eligibility_sql(elig);
    let sql = format!(
        "SELECT m.id, m.episode_key, m.updated_at, m.author
         FROM memory m WHERE {filter_sql}
         AND m.episode_key IS NOT NULL
         AND m.owner_type = 'agent'
         AND m.owner_id IS ?
         AND m.updated_at >= ?
         ORDER BY m.updated_at DESC, m.id ASC
         LIMIT ?"
    );
    p.push(owner_agent_id.map_or(SqlValue::Null, |s| SqlValue::Text(s.to_string())));
    p.push(SqlValue::Text(since.to_string()));
    p.push(SqlValue::Integer(limit.saturating_mul(4)));
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(p.iter()))?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(EpisodeRef {
            id: row.get(0)?,
            episode_key: row.get(1)?,
            updated_at: row.get(2)?,
            author: row.get(3)?,
        });
        if out.len() as i64 >= limit.saturating_mul(4) {
            break;
        }
    }
    Ok(out)
}

/// A candidate of `context_pack`'s contradictions section
/// ([`open_contradiction_refs_scoped`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContradictionRef {
    /// The note not already in the pack: the far side of the contradiction.
    pub other_id: String,
    /// The note already included that the contradiction touches.
    pub counterpart_id: String,
    /// The link's `src_id` (the asserting note).
    pub src_id: String,
    /// The link's `dst_id`.
    pub dst_id: String,
    /// When the accepted link was mirrored.
    pub created_at: String,
}

/// Open, accepted `contradicts` links touching any of `included_ids` whose
/// far side is eligible under `elig`, for `context_pack`'s contradictions
/// section (`docs/memory.md` §6 section 4, task #3055). A link touching two
/// included notes yields the second side as `other_id`, which the caller
/// already holds and skips. Proposed links are excluded (they do not
/// attenuate and are not accepted contradictions). Ordered by link creation
/// then ids, at most `limit`. The eligibility predicate is the one the scoped
/// lexical corpus uses, applied to the far side, so a note the caller cannot
/// see is never returned. A read only: it writes no counter.
pub fn open_contradiction_refs_scoped(
    conn: &Connection,
    elig: &MemoryEligibility,
    included_ids: &[String],
    limit: i64,
) -> UaResult<Vec<ContradictionRef>> {
    if limit <= 0 || included_ids.is_empty() {
        return Ok(Vec::new());
    }
    let included = serde_json::to_string(included_ids)
        .map_err(|e| ua_core::UaError::internal(format!("encode included ids: {e}")))?;
    let (filter_sql, mut p) = build_eligibility_sql(elig);
    let sql = format!(
        "WITH inc AS (SELECT value FROM json_each(?)) \
         SELECT l.src_id, l.dst_id, l.created_at, \
                CASE WHEN l.src_id IN (SELECT value FROM inc) THEN l.dst_id ELSE l.src_id END AS other, \
                CASE WHEN l.src_id IN (SELECT value FROM inc) THEN l.src_id ELSE l.dst_id END AS counterpart \
           FROM memory_links l \
          WHERE l.rel = 'contradicts' AND l.proposed = 0 AND l.retired_at IS NULL \
            AND (l.src_id IN (SELECT value FROM inc) OR l.dst_id IN (SELECT value FROM inc)) \
            AND EXISTS (SELECT 1 FROM memory m \
                         WHERE m.id = CASE WHEN l.src_id IN (SELECT value FROM inc) \
                                           THEN l.dst_id ELSE l.src_id END \
                           AND {filter_sql}) \
          ORDER BY l.created_at, l.src_id, l.dst_id, other \
          LIMIT ?"
    );
    let mut binds = vec![SqlValue::Text(included)];
    binds.append(&mut p);
    binds.push(SqlValue::Integer(limit));
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(binds.iter()))?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(ContradictionRef {
            other_id: row.get(3)?,
            counterpart_id: row.get(4)?,
            src_id: row.get(0)?,
            dst_id: row.get(1)?,
            created_at: row.get(2)?,
        });
        if out.len() as i64 >= limit {
            break;
        }
    }
    Ok(out)
}

/// Bulk-insert `count` synthetic notes in a single transaction for the
/// 100,000-note stopword-heavy lexical latency benchmark (`docs/memory.md` §3,
/// acceptance item 29).
pub fn seed_synthetic_bench_notes(
    tx: &mut crate::WriteTx<'_>,
    org_id: &str,
    count: usize,
    created_at: &str,
) -> UaResult<()> {
    let mut stmt = tx.prepare(
        "INSERT INTO memory (org_id, id, title, content, tags, visibility, owner_type, owner_id, \
         owner_verified, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'org', 'org', ?1, 0, ?6, ?6)",
    )?;
    for i in 0..count {
        let id = format!("bench{i:07}");
        let title = if i % 100 == 0 {
            format!("The system service note {i}")
        } else {
            format!("Routine cluster log {i}")
        };
        let content = format!(
            "The quick system note for the service and the handler number {i} in the cluster of the node."
        );
        let tags = if i % 50 == 0 { "[\"ops\"]" } else { "[]" };
        stmt.execute(params![org_id, id, title, content, tags, created_at])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Db, SchemaPart};

    const TEST_MEMORY_PART: SchemaPart = SchemaPart {
        name: "test.memory_lexical.v1",
        sql: "
CREATE TABLE memory (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    org_id TEXT NOT NULL DEFAULT 'default',
    visibility TEXT NOT NULL DEFAULT 'org',
    owner_type TEXT,
    owner_id TEXT,
    title TEXT,
    content TEXT NOT NULL,
    tags TEXT NOT NULL DEFAULT '[]',
    author TEXT,
    epistemic TEXT,
    confidence REAL,
    evidence TEXT,
    valid_from TEXT,
    superseded_by TEXT,
    knowledge_tier TEXT NOT NULL DEFAULT 'learned',
    promoted_at TEXT
);
CREATE VIRTUAL TABLE memory_fts USING fts5(
    title, content, tags,
    content='memory', content_rowid='seq',
    tokenize='porter unicode61 remove_diacritics 2'
);
CREATE TRIGGER memory_fts_ai AFTER INSERT ON memory BEGIN
    INSERT INTO memory_fts(rowid, title, content, tags)
        VALUES (new.seq, new.title, new.content, new.tags);
END;
",
    };

    #[test]
    fn docsize_varint_decoding_matches_real_fts5_docsize_blobs() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(TEST_MEMORY_PART.sql).unwrap();

        let cases: &[(&str, &str, String, &str, u64)] = &[
            ("n0", "", String::new(), "[]", 0),
            ("n1", "One", "two three".to_string(), "[\"four\"]", 4),
            ("n127", "t", "w ".repeat(127), "[]", 128),
            ("n128", "t", "w ".repeat(128), "[]", 129),
            ("n300", "t", "w ".repeat(300), "[]", 301),
            ("n16384", "t", "w ".repeat(16_384), "[\"tag1\",\"tag2\"]", 16_387),
        ];
        for (id, title, content, tags, expected) in cases {
            conn.execute(
                "INSERT INTO memory (id, title, content, tags) VALUES (?1, ?2, ?3, ?4)",
                params![id, title, content, tags],
            )
            .unwrap();
            let sz: Vec<u8> = conn
                .query_row(
                    "SELECT d.sz FROM memory_fts_docsize d JOIN memory m ON m.seq = d.id WHERE m.id = ?1",
                    [id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(decode_docsize_total(&sz), *expected, "docsize mismatch for {id}");
        }
    }

    #[test]
    fn tokenize_query_matches_fts5_stemming_diacritics_and_caps_at_32() {
        // Stemming, diacritics, and non-idempotent Porter stem (`universal` -> `univers`).
        let qt = tokenize_query_tokens(&[
            "Café".into(),
            "running".into(),
            "universal".into(),
            "financial".into(),
            "running".into(), // duplicate does not count twice
        ])
        .unwrap();
        assert!(!qt.truncated);
        let terms: Vec<&str> = qt.terms.iter().map(|t| t.term.as_str()).collect();
        assert_eq!(terms, vec!["cafe", "financi", "run", "univers"]);
        // Non-idempotent stems preserve their unstemmed literal for MATCH.
        assert_eq!(
            qt.terms.iter().find(|t| t.term == "univers").and_then(|t| t.match_literal.as_deref()),
            Some("universal")
        );
        assert_eq!(
            qt.terms.iter().find(|t| t.term == "financi").and_then(|t| t.match_literal.as_deref()),
            Some("financial")
        );

        // Back-to-back call leaks nothing from previous call.
        let qt2 = tokenize_query_tokens(&["orchid".into()]).unwrap();
        assert!(!qt2.truncated);
        assert_eq!(qt2.terms.iter().map(|t| t.term.as_str()).collect::<Vec<_>>(), vec!["orchid"]);

        // > MAX_QUERY_TERMS (40 distinct terms) caps deterministically at first 32 in FTS5 order.
        let many: Vec<String> = (1..=40).map(|i| format!("term{i:02}")).collect();
        let a = tokenize_query_tokens(&many).unwrap();
        let b = tokenize_query_tokens(&many).unwrap();
        assert!(a.truncated);
        assert_eq!(a.terms.len(), MAX_QUERY_TERMS);
        assert_eq!(a, b);
        let got: Vec<&str> = a.terms.iter().map(|t| t.term.as_str()).collect();
        let want: Vec<String> = (1..=32).map(|i| format!("term{i:02}")).collect();
        assert_eq!(got, want.iter().map(String::as_str).collect::<Vec<_>>());
    }

    #[test]
    fn scoped_bm25_matches_sqlite_fts5_bm25_when_all_rows_are_eligible() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(TEST_MEMORY_PART.sql).unwrap();

        let docs = [
            ("n1", "Amber orchid", "The orchid shelf is by the window with café light.", "[\"orchid\"]"),
            (
                "n2",
                "Running logs",
                "Amber orchid notes: amber orchid, running universal tests.",
                "[\"amber\"]",
            ),
            ("n3", "Orchid room", "Orchid orchid orchid in the long north hallway.", "[]"),
            ("n4", "Hallway", "An amber light sits near one orchid in the hallway.", "[\"hall\"]"),
            ("n5", "Shed", "Amber resin is stored in the shed.", "[\"shed\"]"),
            ("n6", "Other one", "Completely unrelated prose about gardens and rain.", "[\"misc\"]"),
            ("n7", "Other two", "Another unrelated note with many words about bridges.", "[\"misc\"]"),
            ("n8", "Other three", "Third unrelated note about ceramics and glaze.", "[\"misc\"]"),
        ];
        for (id, title, content, tags) in docs {
            conn.execute(
                "INSERT INTO memory (id, title, content, tags) VALUES (?1, ?2, ?3, ?4)",
                params![id, title, content, tags],
            )
            .unwrap();
        }

        let weights = [3.0, 1.0, 2.0];
        let _snap = ReadSnapshot::open(&conn).unwrap();
        let (corpus, _) = EligibleCorpus::load_inner(&conn, "1 = 1", &[], None, None).unwrap();

        for (fts_q, raw_tokens) in [
            ("\"amber\" OR \"orchid\"", vec!["amber".into(), "orchid".into()]),
            ("\"amber\" \"orchid\"", vec!["amber".into(), "orchid".into()]),
            ("\"café\"", vec!["café".into()]),
            ("\"running\"", vec!["running".into()]),
            ("\"universal\"", vec!["universal".into()]),
        ] {
            let qt = tokenize_query_tokens(&raw_tokens).unwrap();
            let pass = score_pass(&conn, &corpus, fts_q, &qt, weights, 50, true).unwrap();
            let mut stmt = conn
                .prepare(
                    "SELECT m.id, bm25(memory_fts, 3.0, 1.0, 2.0) AS s \
                     FROM memory_fts JOIN memory m ON m.seq = memory_fts.rowid \
                     WHERE memory_fts MATCH ?1 ORDER BY s, m.seq",
                )
                .unwrap();
            let sqlite_rows: Vec<(String, f64)> = stmt
                .query_map([fts_q], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(pass.hits.len(), sqlite_rows.len(), "hit count for {fts_q}");
            for (ours, (sql_id, sql_score)) in pass.hits.iter().zip(sqlite_rows.iter()) {
                assert_eq!(&ours.id, sql_id, "order for {fts_q}");
                assert!(
                    (ours.score - sql_score).abs() < 1e-12,
                    "score mismatch for {fts_q} on {sql_id}: ours={} sqlite={sql_score}",
                    ours.score
                );
            }
        }
    }

    #[test]
    fn temp_fts5vocab_works_on_read_only_file_pool_and_sees_live_writes() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("lex.db"), &[TEST_MEMORY_PART]).unwrap();
        db.write(|tx| {
            tx.execute(
                "INSERT INTO memory (id, title, content, tags) VALUES ('n1', 'Café', 'running fast', '[]')",
                [],
            )?;
            Ok(())
        })
        .unwrap();

        let first = db
            .read(|c| {
                let _snap = ReadSnapshot::open(c)?;
                let (corpus, _) = EligibleCorpus::load_inner(c, "m.org_id = 'default'", &[], None, None)?;
                let qt = tokenize_query_tokens(&["café".into()]).unwrap();
                score_pass(c, &corpus, "\"café\"", &qt, [3.0, 1.0, 2.0], 10, true)
            })
            .unwrap();
        assert_eq!(first.hits.len(), 1);
        assert_eq!(first.hits[0].id, "n1");

        // Write a second note and verify pooled RO reader immediately sees it.
        db.write(|tx| {
            tx.execute(
                "INSERT INTO memory (id, title, content, tags) VALUES ('n2', 'Second', 'café second note', '[]')",
                [],
            )?;
            Ok(())
        })
        .unwrap();

        let second = db
            .read(|c| {
                let _snap = ReadSnapshot::open(c)?;
                let (corpus, _) = EligibleCorpus::load_inner(c, "m.org_id = 'default'", &[], None, None)?;
                let qt = tokenize_query_tokens(&["café".into()]).unwrap();
                score_pass(c, &corpus, "\"café\"", &qt, [3.0, 1.0, 2.0], 10, true)
            })
            .unwrap();
        assert_eq!(second.hits.len(), 2);
        assert_eq!(second.hits[0].id, "n1"); // title weight 3.0 beats content weight 1.0
        assert_eq!(second.hits[1].id, "n2");
    }

    #[test]
    fn hidden_notes_leave_scoped_bm25_scores_bit_for_bit_identical() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(TEST_MEMORY_PART.sql).unwrap();

        for (id, title, content) in [
            ("v1", "Orchid guide", "Amber orchid shelf by the window."),
            ("v2", "Amber log", "Amber amber resin notes in the shed."),
            ("v3", "Other", "Completely unrelated note about stone bridges."),
        ] {
            conn.execute(
                "INSERT INTO memory (id, org_id, visibility, title, content, tags) \
                 VALUES (?1, 'org-a', 'org', ?2, ?3, '[]')",
                params![id, title, content],
            )
            .unwrap();
        }

        let run = |c: &Connection| -> Vec<(String, f64)> {
            let _snap = ReadSnapshot::open(c).unwrap();
            let (corpus, _) =
                EligibleCorpus::load_inner(c, "m.org_id = 'org-a' AND m.visibility = 'org'", &[], None, None)
                    .unwrap();
            let qt = tokenize_query_tokens(&["amber".into(), "orchid".into()]).unwrap();
            let pass =
                score_pass(c, &corpus, "\"amber\" OR \"orchid\"", &qt, [3.0, 1.0, 2.0], 50, true).unwrap();
            pass.hits.into_iter().map(|h| (h.id, h.score)).collect()
        };

        let before = run(&conn);
        assert_eq!(before.len(), 2);

        // Insert 300 hidden notes (other org + private) sharing the exact query terms.
        for i in 0..150 {
            conn.execute(
                "INSERT INTO memory (id, org_id, visibility, title, content, tags) \
                 VALUES (?1, 'org-b', 'org', 'Amber orchid', 'amber orchid amber orchid', '[]')",
                [format!("hb-{i}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO memory (id, org_id, visibility, owner_type, owner_id, title, content, tags) \
                 VALUES (?1, 'org-a', 'private', 'agent', 'other-agent', 'Amber', 'amber amber orchid', '[]')",
                [format!("hp-{i}")],
            )
            .unwrap();
        }

        let after = run(&conn);
        assert_eq!(before, after, "hidden notes shifted scoped BM25 scores");
    }

    #[test]
    fn an_author_filter_limits_the_eligible_corpus_to_that_author() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(TEST_MEMORY_PART.sql).unwrap();
        for (id, author) in [("a1", "alice"), ("b1", "bob"), ("b2", "bob")] {
            conn.execute(
                "INSERT INTO memory (id, org_id, visibility, title, content, tags, author) \
                 VALUES (?1, 'org-a', 'org', 'Amber', 'amber orchid', '[]', ?2)",
                params![id, author],
            )
            .unwrap();
        }
        let elig = |author: Option<&str>| MemoryEligibility {
            org: "org-a".into(),
            author: author.map(str::to_string),
            include_expired: true,
            ..MemoryEligibility::default()
        };
        let _snap = ReadSnapshot::open(&conn).unwrap();
        assert_eq!(EligibleCorpus::for_eligibility(&conn, &elig(None)).unwrap().len(), 3);
        let alice = EligibleCorpus::for_eligibility(&conn, &elig(Some("alice"))).unwrap();
        assert_eq!(
            alice.len(),
            1,
            "another author's notes must not take lexical slots or shift N (load_inner's author_filter)"
        );
        let qt = tokenize_query_tokens(&["amber".into()]).unwrap();
        let pass = score_pass(&conn, &alice, "\"amber\"", &qt, [3.0, 1.0, 2.0], 50, false).unwrap();
        assert_eq!(pass.hits.iter().map(|h| h.id.as_str()).collect::<Vec<_>>(), ["a1"]);
    }
}

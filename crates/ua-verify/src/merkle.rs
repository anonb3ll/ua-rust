//! Pure-Rust RFC 6962 / RFC 9162 binary Merkle hash tree primitives for
//! `ua.evidence.merkle.v1` checkpoints (`docs/evidence-v4-design.md` §4).
//!
//! All hashing uses SHA-256 with RFC 6962 §2.1 domain separation:
//! - Empty tree (`n = 0`): `SHA-256("")`
//! - Leaf node (`n = 1`): `SHA-256(0x00 || leaf_bytes)`
//! - Internal node (`n > 1`): `SHA-256(0x01 || left || right)`, split at the
//!   largest power of two strictly less than `n`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Relative path of the optional RFC 6962 Merkle file in `v4` bundles.
pub const MERKLE_FILE: &str = "ledger/merkle.json";
/// Format identifier for `ledger/merkle.json`.
pub const MERKLE_FILE_FORMAT: &str = "ua.evidence.merkle.v1";
/// Hash tree algorithm identifier.
pub const MERKLE_ALGORITHM_RFC6962_SHA256: &str = "rfc6962-sha256";
/// Canonicalization identifier for Merkle leaf preimages in v4 bundles.
pub const MERKLE_LEAF_CANONICALIZATION_JCS: &str = "rfc8785-jcs";
/// `MTH({}) = SHA-256("")` as lowercase hex.
pub const EMPTY_TREE_ROOT_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// `MTH({}) = SHA-256("")` as raw 32 bytes.
pub const EMPTY_TREE_ROOT: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24, 0x27,
    0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];
/// Maximum Merkle tree size accepted within the RFC 8785 JCS IEEE-754 safe
/// integer range (`2^53 - 1`).
pub const MAX_SAFE_TREE_SIZE: u64 = (1u64 << 53) - 1;
/// Hard upper bound on inclusion and consistency proof lengths for any tree
/// within [`MAX_SAFE_TREE_SIZE`] (a `2^53 - 1` tree needs at most 53 inclusion
/// hashes and at most 54 consistency hashes).
pub const MAX_MERKLE_PROOF_LEN: usize = 64;

/// Named verification failure for RFC 6962 Merkle proofs and checkpoint files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MerkleError {
    /// Claimed tree size or root hash does not match the recomputed tree.
    RootMismatch(String),
    /// `ledger/merkle.json` metadata (format, algorithm, canonicalization, or
    /// epoch identifier) is invalid or disagrees with bundle metadata.
    MetadataMismatch(String),
    /// An inclusion proof (`PATH(m, D[n])`) is malformed or fails verification.
    InclusionInvalid(String),
    /// A consistency proof (`PROOF(m, D[n])`) is malformed or fails verification.
    ConsistencyInvalid(String),
    /// The tree contradicts a verifier-pinned Merkle head at the same or earlier size.
    PinnedMerkleMismatch(String),
    /// The claimed tree size is smaller than a prior/pinned tree size.
    ShortenedMerkleTree(String),
}

impl MerkleError {
    /// Stable machine-readable reason code (`docs/evidence-v4-design.md` §4.2 & §6.2).
    pub fn code(&self) -> &'static str {
        match self {
            Self::RootMismatch(_) => "merkle_root_mismatch",
            Self::MetadataMismatch(_) => "merkle_metadata_mismatch",
            Self::InclusionInvalid(_) => "merkle_inclusion_invalid",
            Self::ConsistencyInvalid(_) => "merkle_consistency_invalid",
            Self::PinnedMerkleMismatch(_) => "pinned_merkle_mismatch",
            Self::ShortenedMerkleTree(_) => "shortened_merkle_tree",
        }
    }
}

impl fmt::Display for MerkleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let detail = match self {
            Self::RootMismatch(msg)
            | Self::MetadataMismatch(msg)
            | Self::InclusionInvalid(msg)
            | Self::ConsistencyInvalid(msg)
            | Self::PinnedMerkleMismatch(msg)
            | Self::ShortenedMerkleTree(msg) => msg,
        };
        write!(f, "{}: {detail}", self.code())
    }
}

impl std::error::Error for MerkleError {}

/// An optional precomputed inclusion proof entry inside `ledger/merkle.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MerkleInclusionProofEntry {
    pub leaf_index: u64,
    pub leaf_hash: String,
    pub proof_hashes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ulid: Option<String>,
}

/// An optional append-only consistency proof entry inside `ledger/merkle.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MerkleConsistencyProofEntry {
    pub first_tree_size: u64,
    pub first_root_hash: String,
    pub proof_hashes: Vec<String>,
}

/// A verifier-pinned prior Merkle tree head `(tree_size, root_hash)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedMerkleHead {
    pub tree_size: u64,
    pub root_hash: String,
}

/// On-disk schema of `ledger/merkle.json` (`ua.evidence.merkle.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UaV4MerkleFile {
    pub format: String,
    pub algorithm: String,
    pub leaf_canonicalization: String,
    pub tree_size: u64,
    pub root_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inclusion_proofs: Vec<MerkleInclusionProofEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistency_proof: Option<MerkleConsistencyProofEntry>,
}

/// RFC 6962 §2.1 leaf hash: `SHA-256(0x00 || leaf_bytes)`.
pub fn leaf_hash(leaf_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(leaf_bytes);
    hasher.finalize().into()
}

/// RFC 6962 §2.1 internal node hash: `SHA-256(0x01 || left || right)`.
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Largest power of two strictly less than `n` (requires `n > 1`).
#[inline]
fn largest_power_of_two_less_than(n: usize) -> usize {
    debug_assert!(n > 1);
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// RFC 6962 §2.1 Merkle Tree Hash `MTH(D[n])` over precomputed leaf hashes.
///
/// An empty slice returns `SHA-256("")`.
pub fn mth_from_hashes(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    match leaf_hashes.len() {
        0 => EMPTY_TREE_ROOT,
        1 => leaf_hashes[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = mth_from_hashes(&leaf_hashes[..k]);
            let right = mth_from_hashes(&leaf_hashes[k..]);
            node_hash(&left, &right)
        }
    }
}

/// Precomputed RFC 6962 binary Merkle tree over a fixed slice of leaf hashes.
///
/// Built once in `O(n)` (`n - 1` internal hashes, `2n - 1` nodes) so any
/// number of [`MerkleTree::inclusion_proof`] queries run in `O(log n)` without
/// rehashing sibling subtrees.
#[derive(Debug, Clone)]
pub struct MerkleTree {
    leaf_count: usize,
    root_idx: Option<usize>,
    nodes: Vec<MerkleNode>,
}

#[derive(Debug, Clone, Copy)]
struct MerkleNode {
    hash: [u8; 32],
    left: usize,
    right: usize,
}

impl MerkleTree {
    /// Build a reusable RFC 6962 tree from precomputed leaf hashes in `O(n)`.
    pub fn from_leaf_hashes(leaf_hashes: &[[u8; 32]]) -> Self {
        let n = leaf_hashes.len();
        if n == 0 {
            return Self { leaf_count: 0, root_idx: None, nodes: Vec::new() };
        }
        let mut nodes = Vec::with_capacity(2 * n - 1);
        let root_idx = Self::build_node(leaf_hashes, &mut nodes);
        Self { leaf_count: n, root_idx: Some(root_idx), nodes }
    }

    fn build_node(slice: &[[u8; 32]], nodes: &mut Vec<MerkleNode>) -> usize {
        let n = slice.len();
        debug_assert!(n >= 1);
        if n == 1 {
            let idx = nodes.len();
            nodes.push(MerkleNode { hash: slice[0], left: usize::MAX, right: usize::MAX });
            return idx;
        }
        let k = largest_power_of_two_less_than(n);
        let left = Self::build_node(&slice[..k], nodes);
        let right = Self::build_node(&slice[k..], nodes);
        let hash = node_hash(&nodes[left].hash, &nodes[right].hash);
        let idx = nodes.len();
        nodes.push(MerkleNode { hash, left, right });
        idx
    }

    /// Number of leaves committed by this tree.
    pub fn len(&self) -> usize {
        self.leaf_count
    }

    /// Whether this tree has zero leaves.
    pub fn is_empty(&self) -> bool {
        self.leaf_count == 0
    }

    /// RFC 6962 root hash `MTH(D[n])` (`SHA-256("")` for an empty tree).
    pub fn root(&self) -> [u8; 32] {
        self.root_idx.map_or(EMPTY_TREE_ROOT, |idx| self.nodes[idx].hash)
    }

    /// RFC 6962 §2.1.1 audit / inclusion proof `PATH(leaf_index, D[n])` in `O(log n)`.
    pub fn inclusion_proof(&self, leaf_index: usize) -> Result<Vec<[u8; 32]>, MerkleError> {
        let Some(root_idx) = self.root_idx else {
            return Err(MerkleError::InclusionInvalid(format!(
                "leaf_index {leaf_index} out of bounds for tree_size 0"
            )));
        };
        if leaf_index >= self.leaf_count {
            return Err(MerkleError::InclusionInvalid(format!(
                "leaf_index {leaf_index} out of bounds for tree_size {}",
                self.leaf_count
            )));
        }
        let mut out = Vec::new();
        self.collect_inclusion_proof(root_idx, leaf_index, self.leaf_count, &mut out);
        Ok(out)
    }

    fn collect_inclusion_proof(&self, node_idx: usize, m: usize, n: usize, out: &mut Vec<[u8; 32]>) {
        if n <= 1 {
            return;
        }
        let node = self.nodes[node_idx];
        let k = largest_power_of_two_less_than(n);
        if m < k {
            self.collect_inclusion_proof(node.left, m, k, out);
            out.push(self.nodes[node.right].hash);
        } else {
            self.collect_inclusion_proof(node.right, m - k, n - k, out);
            out.push(self.nodes[node.left].hash);
        }
    }
}

/// Merge verifier-pinned prior Merkle heads across all supplied sources (such
/// as a trust file's `pinned_merkle_heads` and CLI `--pinned-merkle-*` flags).
///
/// Rejects conflicting roots at any `tree_size` (including older, smaller
/// sizes) and returns all deduplicated pins sorted ascending by `tree_size`.
pub fn resolve_pinned_merkle_heads<'a>(
    heads: impl IntoIterator<Item = &'a PinnedMerkleHead>,
) -> Result<Vec<PinnedMerkleHead>, String> {
    let mut pins: BTreeMap<u64, &str> = BTreeMap::new();
    for head in heads {
        match pins.get(&head.tree_size) {
            Some(existing) if *existing != head.root_hash.as_str() => {
                return Err(format!("conflicting pinned_merkle_heads at tree_size {}", head.tree_size));
            }
            Some(_) => {}
            None => {
                pins.insert(head.tree_size, head.root_hash.as_str());
            }
        }
    }
    Ok(pins
        .into_iter()
        .map(|(tree_size, root_hash)| PinnedMerkleHead { tree_size, root_hash: root_hash.to_string() })
        .collect())
}

/// RFC 6962 §2.1 Merkle Tree Hash `MTH(D[n])` over raw leaf byte slices.
pub fn mth(leaves: &[&[u8]]) -> [u8; 32] {
    let hashes: Vec<[u8; 32]> = leaves.iter().map(|leaf| leaf_hash(leaf)).collect();
    mth_from_hashes(&hashes)
}

/// Lowercase hex encoding of [`mth`].
pub fn mth_hex(leaves: &[&[u8]]) -> String {
    hex::encode(mth(leaves))
}

/// RFC 6962 §2.1.1 Merkle audit / inclusion proof `PATH(leaf_index, D[n])`.
pub fn inclusion_proof(leaf_index: usize, leaf_hashes: &[[u8; 32]]) -> Result<Vec<[u8; 32]>, MerkleError> {
    if leaf_hashes.is_empty() || leaf_index >= leaf_hashes.len() {
        return Err(MerkleError::InclusionInvalid(format!(
            "leaf_index {leaf_index} out of bounds for tree_size {}",
            leaf_hashes.len()
        )));
    }
    let mut out = Vec::new();
    build_inclusion_proof(leaf_index, leaf_hashes, &mut out);
    Ok(out)
}

fn build_inclusion_proof(m: usize, leaf_hashes: &[[u8; 32]], out: &mut Vec<[u8; 32]>) {
    let n = leaf_hashes.len();
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m < k {
        build_inclusion_proof(m, &leaf_hashes[..k], out);
        out.push(mth_from_hashes(&leaf_hashes[k..]));
    } else {
        build_inclusion_proof(m - k, &leaf_hashes[k..], out);
        out.push(mth_from_hashes(&leaf_hashes[..k]));
    }
}

/// Verify an RFC 6962 §2.1.1 / RFC 9162 §2.1.3.2 Merkle inclusion proof.
///
/// Fails closed with `merkle_inclusion_invalid` on `tree_size == 0`,
/// `leaf_index >= tree_size`, truncated or excess proof hashes, or root mismatch.
pub fn verify_inclusion_proof(
    leaf_index: u64,
    tree_size: u64,
    leaf_hash: &[u8; 32],
    root_hash: &[u8; 32],
    proof: &[[u8; 32]],
) -> Result<(), MerkleError> {
    if tree_size == 0 {
        return Err(MerkleError::InclusionInvalid("cannot verify inclusion in an empty tree".into()));
    }
    if tree_size > MAX_SAFE_TREE_SIZE {
        return Err(MerkleError::InclusionInvalid(format!(
            "tree_size {tree_size} exceeds JCS safe integer bound {MAX_SAFE_TREE_SIZE}"
        )));
    }
    if leaf_index >= tree_size {
        return Err(MerkleError::InclusionInvalid(format!(
            "leaf_index {leaf_index} >= tree_size {tree_size}"
        )));
    }
    if proof.len() > MAX_MERKLE_PROOF_LEN {
        return Err(MerkleError::InclusionInvalid(format!(
            "inclusion proof length {} exceeds maximum {MAX_MERKLE_PROOF_LEN}",
            proof.len()
        )));
    }

    let mut fn_idx = leaf_index;
    let mut sn = tree_size - 1;
    let mut r = *leaf_hash;

    for p in proof {
        if sn == 0 {
            return Err(MerkleError::InclusionInvalid("inclusion proof contains excess hashes".into()));
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = node_hash(p, &r);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }

    if sn != 0 {
        return Err(MerkleError::InclusionInvalid("inclusion proof is truncated".into()));
    }
    if r != *root_hash {
        return Err(MerkleError::InclusionInvalid("computed root hash does not match expected root".into()));
    }
    Ok(())
}

/// RFC 6962 §2.1.2 Merkle consistency proof `PROOF(first_size, D[n])`.
///
/// Requires `first_size <= leaf_hashes.len()`. Returns an empty vector when
/// `first_size == 0` or `first_size == leaf_hashes.len()`.
pub fn consistency_proof(first_size: usize, leaf_hashes: &[[u8; 32]]) -> Result<Vec<[u8; 32]>, MerkleError> {
    let second_size = leaf_hashes.len();
    if first_size > second_size {
        return Err(MerkleError::ConsistencyInvalid(format!(
            "first_size {first_size} exceeds tree_size {second_size}"
        )));
    }
    if first_size == 0 || first_size == second_size {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    build_consistency_subproof(first_size, leaf_hashes, true, &mut out);
    Ok(out)
}

fn build_consistency_subproof(
    m: usize,
    leaf_hashes: &[[u8; 32]],
    complete_subtree: bool,
    out: &mut Vec<[u8; 32]>,
) {
    let n = leaf_hashes.len();
    if m == n {
        if !complete_subtree {
            out.push(mth_from_hashes(leaf_hashes));
        }
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m <= k {
        build_consistency_subproof(m, &leaf_hashes[..k], complete_subtree, out);
        out.push(mth_from_hashes(&leaf_hashes[k..]));
    } else {
        build_consistency_subproof(m - k, &leaf_hashes[k..], false, out);
        out.push(mth_from_hashes(&leaf_hashes[..k]));
    }
}

/// Verify an RFC 6962 §2.1.2 / RFC 9162 §2.1.4.2 Merkle consistency proof.
///
/// - `second_size < first_size` fails with `shortened_merkle_tree`.
/// - `first_size == 0` requires `first_root == EMPTY_TREE_ROOT`, `proof.is_empty()`,
///   and (when `second_size == 0`) `second_root == EMPTY_TREE_ROOT`.
/// - `first_size == second_size` requires `proof.is_empty()` and
///   `first_root == second_root`.
/// - `0 < first_size < second_size` runs the RFC 9162 §2.1.4.2 bit-walk and
///   fails closed on empty/truncated/excess proofs or root mismatch.
pub fn verify_consistency_proof(
    first_size: u64,
    second_size: u64,
    first_root: &[u8; 32],
    second_root: &[u8; 32],
    proof: &[[u8; 32]],
) -> Result<(), MerkleError> {
    if first_size > MAX_SAFE_TREE_SIZE || second_size > MAX_SAFE_TREE_SIZE {
        return Err(MerkleError::ConsistencyInvalid(format!(
            "tree size ({first_size}, {second_size}) exceeds JCS safe integer bound {MAX_SAFE_TREE_SIZE}"
        )));
    }
    if proof.len() > MAX_MERKLE_PROOF_LEN {
        return Err(MerkleError::ConsistencyInvalid(format!(
            "consistency proof length {} exceeds maximum {MAX_MERKLE_PROOF_LEN}",
            proof.len()
        )));
    }
    if second_size < first_size {
        return Err(MerkleError::ShortenedMerkleTree(format!(
            "tree size decreased from {first_size} to {second_size}"
        )));
    }
    if first_size == 0 {
        if *first_root != EMPTY_TREE_ROOT {
            return Err(MerkleError::ConsistencyInvalid(
                "empty first tree root does not match SHA-256(\"\")".into(),
            ));
        }
        if second_size == 0 && *second_root != EMPTY_TREE_ROOT {
            return Err(MerkleError::ConsistencyInvalid(
                "empty second tree root does not match SHA-256(\"\")".into(),
            ));
        }
        if !proof.is_empty() {
            return Err(MerkleError::ConsistencyInvalid(
                "consistency proof from empty tree must be empty".into(),
            ));
        }
        return Ok(());
    }
    if first_size == second_size {
        if !proof.is_empty() {
            return Err(MerkleError::ConsistencyInvalid(
                "consistency proof for identical tree size must be empty".into(),
            ));
        }
        if first_root != second_root {
            return Err(MerkleError::PinnedMerkleMismatch(
                "identical tree sizes have mismatched roots".into(),
            ));
        }
        return Ok(());
    }

    if proof.is_empty() {
        return Err(MerkleError::ConsistencyInvalid(
            "consistency proof must be non-empty when 0 < first_size < second_size".into(),
        ));
    }

    let (mut fr, mut sr, rest) = if first_size.is_power_of_two() {
        (*first_root, *first_root, proof)
    } else {
        (proof[0], proof[0], &proof[1..])
    };

    let mut fn_idx = first_size - 1;
    let mut sn = second_size - 1;
    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn >>= 1;
    }

    for c in rest {
        if sn == 0 {
            return Err(MerkleError::ConsistencyInvalid("consistency proof contains excess hashes".into()));
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }

    if sn != 0 {
        return Err(MerkleError::ConsistencyInvalid("consistency proof is truncated".into()));
    }
    if fr != *first_root {
        return Err(MerkleError::ConsistencyInvalid(
            "consistency proof does not reconstruct first_root".into(),
        ));
    }
    if sr != *second_root {
        return Err(MerkleError::ConsistencyInvalid(
            "consistency proof does not reconstruct second_root".into(),
        ));
    }
    Ok(())
}

fn parse_hash_hex(hex_str: &str) -> Result<[u8; 32], String> {
    if hex_str.len() != 64 || !hex_str.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("expected 64 lowercase hex characters".into());
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut out).map_err(|e| format!("invalid hex digest: {e}"))?;
    Ok(out)
}

/// Verify a parsed `UaV4MerkleFile` (`ledger/merkle.json`) against the exact
/// canonical leaf bytes (`JCS(row)` for each exported ledger row) and any
/// verifier-pinned prior Merkle heads.
///
/// Every supplied pin is validated and checked:
/// - Each pin with `pin.tree_size <= file.tree_size` must match the exported
///   tree's root (when equal), `EMPTY_TREE_ROOT` (when `0`), or the recomputed
///   RFC 6962 prefix root `MTH(leaf_hashes[..pin.tree_size])` (`pinned_merkle_mismatch`
///   otherwise).
/// - Any pin with `pin.tree_size > file.tree_size` is refused with
///   `shortened_merkle_tree` once all fitting pins have been checked.
pub fn verify_merkle_file_against_leaf_bytes(
    file: &UaV4MerkleFile,
    leaves: &[&[u8]],
    pinned: &[PinnedMerkleHead],
) -> Result<(), MerkleError> {
    if file.format != MERKLE_FILE_FORMAT {
        return Err(MerkleError::MetadataMismatch(format!("unsupported merkle format {:?}", file.format)));
    }
    if file.algorithm != MERKLE_ALGORITHM_RFC6962_SHA256 {
        return Err(MerkleError::MetadataMismatch(format!(
            "unsupported merkle algorithm {:?}",
            file.algorithm
        )));
    }
    if file.leaf_canonicalization != MERKLE_LEAF_CANONICALIZATION_JCS {
        return Err(MerkleError::MetadataMismatch(format!(
            "unsupported leaf_canonicalization {:?}",
            file.leaf_canonicalization
        )));
    }
    if let Some(epoch_id) = &file.epoch_id
        && epoch_id.trim().is_empty()
    {
        return Err(MerkleError::MetadataMismatch("epoch_id must not be blank".into()));
    }

    let expected_size = u64::try_from(leaves.len())
        .map_err(|_| MerkleError::RootMismatch("leaf count exceeds u64::MAX".into()))?;
    if file.tree_size > MAX_SAFE_TREE_SIZE {
        return Err(MerkleError::RootMismatch(format!(
            "tree_size {} exceeds JCS safe integer bound {MAX_SAFE_TREE_SIZE}",
            file.tree_size
        )));
    }
    if file.tree_size != expected_size {
        return Err(MerkleError::RootMismatch(format!(
            "tree_size {} does not match leaf count {expected_size}",
            file.tree_size
        )));
    }

    let claimed_root = parse_hash_hex(&file.root_hash)
        .map_err(|e| MerkleError::RootMismatch(format!("invalid root_hash: {e}")))?;

    let leaf_hashes: Vec<[u8; 32]> = leaves.iter().map(|leaf| leaf_hash(leaf)).collect();
    let computed_root = mth_from_hashes(&leaf_hashes);
    if claimed_root != computed_root {
        return Err(MerkleError::RootMismatch(format!(
            "claimed root {} does not match recomputed root {}",
            file.root_hash,
            hex::encode(computed_root)
        )));
    }

    for (idx, entry) in file.inclusion_proofs.iter().enumerate() {
        let leaf_idx = usize::try_from(entry.leaf_index).map_err(|_| {
            MerkleError::InclusionInvalid(format!(
                "inclusion_proofs[{idx}]: leaf_index {} out of bounds",
                entry.leaf_index
            ))
        })?;
        let Some(actual_leaf_hash) = leaf_hashes.get(leaf_idx) else {
            return Err(MerkleError::InclusionInvalid(format!(
                "inclusion_proofs[{idx}]: leaf_index {} >= tree_size {}",
                entry.leaf_index, file.tree_size
            )));
        };
        let claimed_leaf_hash = parse_hash_hex(&entry.leaf_hash).map_err(|e| {
            MerkleError::InclusionInvalid(format!("inclusion_proofs[{idx}]: invalid leaf_hash: {e}"))
        })?;
        if claimed_leaf_hash != *actual_leaf_hash {
            return Err(MerkleError::InclusionInvalid(format!(
                "inclusion_proofs[{idx}]: leaf_hash does not match leaf at index {}",
                entry.leaf_index
            )));
        }
        if entry.seq.is_some() || entry.ulid.is_some() {
            let parsed: serde_json::Value = serde_json::from_slice(leaves[leaf_idx]).map_err(|e| {
                MerkleError::InclusionInvalid(format!(
                    "inclusion_proofs[{idx}]: leaf at index {} is not valid JSON for seq/ulid check: {e}",
                    entry.leaf_index
                ))
            })?;
            let Some(obj) = parsed.as_object() else {
                return Err(MerkleError::InclusionInvalid(format!(
                    "inclusion_proofs[{idx}]: leaf at index {} is not a JSON object",
                    entry.leaf_index
                )));
            };
            if let Some(expected_seq) = entry.seq {
                let actual_seq = obj.get("seq").and_then(serde_json::Value::as_i64);
                if actual_seq != Some(expected_seq) {
                    return Err(MerkleError::InclusionInvalid(format!(
                        "inclusion_proofs[{idx}]: seq {expected_seq} does not match leaf at index {} ({actual_seq:?})",
                        entry.leaf_index
                    )));
                }
            }
            if let Some(expected_ulid) = entry.ulid.as_deref() {
                let actual_ulid = obj.get("ulid").and_then(serde_json::Value::as_str);
                if actual_ulid != Some(expected_ulid) {
                    return Err(MerkleError::InclusionInvalid(format!(
                        "inclusion_proofs[{idx}]: ulid {expected_ulid:?} does not match leaf at index {} ({actual_ulid:?})",
                        entry.leaf_index
                    )));
                }
            }
        }
        if entry.proof_hashes.len() > MAX_MERKLE_PROOF_LEN {
            return Err(MerkleError::InclusionInvalid(format!(
                "inclusion_proofs[{idx}]: proof length {} exceeds maximum {MAX_MERKLE_PROOF_LEN}",
                entry.proof_hashes.len()
            )));
        }
        let mut proof_hashes = Vec::with_capacity(entry.proof_hashes.len());
        for (p_idx, h) in entry.proof_hashes.iter().enumerate() {
            let parsed = parse_hash_hex(h).map_err(|e| {
                MerkleError::InclusionInvalid(format!("inclusion_proofs[{idx}].proof_hashes[{p_idx}]: {e}"))
            })?;
            proof_hashes.push(parsed);
        }
        verify_inclusion_proof(
            entry.leaf_index,
            file.tree_size,
            &claimed_leaf_hash,
            &claimed_root,
            &proof_hashes,
        )?;
    }

    if let Some(cp) = &file.consistency_proof {
        if cp.proof_hashes.len() > MAX_MERKLE_PROOF_LEN {
            return Err(MerkleError::ConsistencyInvalid(format!(
                "consistency_proof length {} exceeds maximum {MAX_MERKLE_PROOF_LEN}",
                cp.proof_hashes.len()
            )));
        }
        let first_root = parse_hash_hex(&cp.first_root_hash)
            .map_err(|e| MerkleError::ConsistencyInvalid(format!("invalid first_root_hash: {e}")))?;
        let mut proof_hashes = Vec::with_capacity(cp.proof_hashes.len());
        for (p_idx, h) in cp.proof_hashes.iter().enumerate() {
            let parsed = parse_hash_hex(h).map_err(|e| {
                MerkleError::ConsistencyInvalid(format!("consistency_proof.proof_hashes[{p_idx}]: {e}"))
            })?;
            proof_hashes.push(parsed);
        }
        verify_consistency_proof(
            cp.first_tree_size,
            file.tree_size,
            &first_root,
            &claimed_root,
            &proof_hashes,
        )
        .map_err(|err| match err {
            MerkleError::PinnedMerkleMismatch(msg) => MerkleError::ConsistencyInvalid(msg),
            other => other,
        })?;
    }

    // Validate every supplied pin first so malformed pins cannot slip past.
    let mut parsed_pins: Vec<(u64, &str, [u8; 32])> = Vec::with_capacity(pinned.len());
    for pin in pinned {
        if pin.tree_size > MAX_SAFE_TREE_SIZE {
            return Err(MerkleError::PinnedMerkleMismatch(format!(
                "pinned tree_size {} exceeds JCS safe integer bound {MAX_SAFE_TREE_SIZE}",
                pin.tree_size
            )));
        }
        let pinned_root = parse_hash_hex(&pin.root_hash)
            .map_err(|e| MerkleError::PinnedMerkleMismatch(format!("invalid pinned root_hash: {e}")))?;
        parsed_pins.push((pin.tree_size, pin.root_hash.as_str(), pinned_root));
    }

    // Check every pin that fits within the exported tree first so prefix
    // tampering is caught even when another larger pin is also present.
    for &(pin_tree_size, pin_root_hex, pinned_root) in &parsed_pins {
        if pin_tree_size > file.tree_size {
            continue;
        }
        if file.tree_size == pin_tree_size {
            if claimed_root != pinned_root {
                return Err(MerkleError::PinnedMerkleMismatch(format!(
                    "tree_size {} root {} disagrees with pinned root {}",
                    file.tree_size, file.root_hash, pin_root_hex
                )));
            }
        } else if pin_tree_size == 0 {
            if pinned_root != EMPTY_TREE_ROOT {
                return Err(MerkleError::PinnedMerkleMismatch(
                    "pinned empty tree head root_hash does not match SHA-256(\"\")".into(),
                ));
            }
        } else {
            // Recompute the prefix root over the first `pin_tree_size` exported
            // leaves directly. Because `claimed_root` already matches every
            // leaf hash in `leaf_hashes`, verifying `MTH(leaf_hashes[..pin]) == pinned_root`
            // proves append-only consistency from the pinned head even when
            // `ledger/merkle.json` carries no embedded `consistency_proof` (while
            // any embedded `consistency_proof` was still verified above).
            let pin_size = usize::try_from(pin_tree_size).map_err(|_| {
                MerkleError::PinnedMerkleMismatch(format!(
                    "pinned tree_size {} exceeds platform index range",
                    pin_tree_size
                ))
            })?;
            let prefix_root = mth_from_hashes(&leaf_hashes[..pin_size]);
            if prefix_root != pinned_root {
                return Err(MerkleError::PinnedMerkleMismatch(format!(
                    "prefix of {} leaves hashes to {}, disagrees with pinned root {}",
                    pin_tree_size,
                    hex::encode(prefix_root),
                    pin_root_hex
                )));
            }
        }
    }

    // Refuse if any supplied pin is larger than the exported tree.
    for &(pin_tree_size, _, _) in &parsed_pins {
        if file.tree_size < pin_tree_size {
            return Err(MerkleError::ShortenedMerkleTree(format!(
                "tree_size {} is smaller than pinned tree_size {}",
                file.tree_size, pin_tree_size
            )));
        }
    }

    Ok(())
}

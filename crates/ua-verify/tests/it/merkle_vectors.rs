//! Pinned RFC 6962 Merkle tree vectors, exhaustive round-trip checks, and
//! tamper refusal tests for `ua_verify::merkle`.

use serde::Deserialize;
use ua_verify::merkle::{
    EMPTY_TREE_ROOT, EMPTY_TREE_ROOT_HEX, MAX_MERKLE_PROOF_LEN, MAX_SAFE_TREE_SIZE,
    MERKLE_ALGORITHM_RFC6962_SHA256, MERKLE_FILE_FORMAT, MERKLE_LEAF_CANONICALIZATION_JCS,
    MerkleConsistencyProofEntry, MerkleError, MerkleInclusionProofEntry, MerkleTree, PinnedMerkleHead,
    UaV4MerkleFile, consistency_proof, inclusion_proof, leaf_hash, mth, mth_from_hashes, mth_hex, node_hash,
    resolve_pinned_merkle_heads, verify_consistency_proof, verify_inclusion_proof,
    verify_merkle_file_against_leaf_bytes,
};

const VECTORS_JSON: &str = include_str!("../../../../spec/evidence/vectors/v4/merkle.json");

#[derive(Deserialize)]
struct VectorFile {
    format: String,
    algorithm: String,
    leaf_canonicalization: String,
    empty_tree_root_hash: String,
    mth_vectors: Vec<MthVector>,
    inclusion_vectors: Vec<InclusionVector>,
    consistency_vectors: Vec<ConsistencyVector>,
}

#[derive(Deserialize)]
struct MthVector {
    name: String,
    leaves: Vec<String>,
    tree_size: usize,
    root_hash: String,
}

#[derive(Deserialize)]
struct InclusionVector {
    name: String,
    leaves: Vec<String>,
    leaf_index: usize,
    tree_size: usize,
    leaf_hash: String,
    root_hash: String,
    proof_hashes: Vec<String>,
}

#[derive(Deserialize)]
struct ConsistencyVector {
    name: String,
    leaves: Vec<String>,
    first_tree_size: usize,
    second_tree_size: usize,
    first_root_hash: String,
    second_root_hash: String,
    proof_hashes: Vec<String>,
}

fn load_vectors() -> VectorFile {
    serde_json::from_str(VECTORS_JSON).expect("parse spec/evidence/vectors/v4/merkle.json")
}

fn decode_hash(hex_str: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut out).expect("valid 64-hex hash");
    out
}

#[test]
fn pinned_mth_vectors_match_spec() {
    let vf = load_vectors();
    assert_eq!(vf.format, MERKLE_FILE_FORMAT);
    assert_eq!(vf.algorithm, MERKLE_ALGORITHM_RFC6962_SHA256);
    assert_eq!(vf.leaf_canonicalization, MERKLE_LEAF_CANONICALIZATION_JCS);
    assert_eq!(vf.empty_tree_root_hash, EMPTY_TREE_ROOT_HEX);
    assert_eq!(hex::encode(EMPTY_TREE_ROOT), EMPTY_TREE_ROOT_HEX);
    assert_eq!(vf.mth_vectors.len(), 5);

    for v in &vf.mth_vectors {
        assert_eq!(v.leaves.len(), v.tree_size, "{}", v.name);
        let slices: Vec<&[u8]> = v.leaves.iter().map(String::as_bytes).collect();
        assert_eq!(mth_hex(&slices), v.root_hash, "{}", v.name);
        assert_eq!(mth(&slices), decode_hash(&v.root_hash), "{}", v.name);
    }

    // Domain separation: leaf_hash(0x00||x) != node_hash(l, r) for crafted payload.
    let l = leaf_hash(b"a");
    let r = leaf_hash(b"b");
    let mut concat = Vec::with_capacity(64);
    concat.extend_from_slice(&l);
    concat.extend_from_slice(&r);
    assert_ne!(leaf_hash(&concat), node_hash(&l, &r));
}

#[test]
fn pinned_inclusion_and_consistency_vectors_match_spec() {
    let vf = load_vectors();
    assert!(!vf.inclusion_vectors.is_empty());
    assert!(!vf.consistency_vectors.is_empty());

    for v in &vf.inclusion_vectors {
        let hashes: Vec<[u8; 32]> = v.leaves.iter().map(|s| leaf_hash(s.as_bytes())).collect();
        assert_eq!(hashes.len(), v.tree_size, "{}", v.name);
        assert_eq!(hex::encode(hashes[v.leaf_index]), v.leaf_hash, "{}", v.name);
        assert_eq!(hex::encode(mth_from_hashes(&hashes)), v.root_hash, "{}", v.name);

        let proof = inclusion_proof(v.leaf_index, &hashes).expect("build inclusion proof");
        let proof_hex: Vec<String> = proof.iter().map(hex::encode).collect();
        assert_eq!(proof_hex, v.proof_hashes, "{}", v.name);

        verify_inclusion_proof(
            v.leaf_index as u64,
            v.tree_size as u64,
            &decode_hash(&v.leaf_hash),
            &decode_hash(&v.root_hash),
            &proof,
        )
        .unwrap_or_else(|e| panic!("{} failed: {e}", v.name));
    }

    for v in &vf.consistency_vectors {
        let hashes: Vec<[u8; 32]> = v.leaves.iter().map(|s| leaf_hash(s.as_bytes())).collect();
        assert_eq!(hashes.len(), v.second_tree_size, "{}", v.name);
        assert_eq!(
            hex::encode(mth_from_hashes(&hashes[..v.first_tree_size])),
            v.first_root_hash,
            "{}",
            v.name
        );
        assert_eq!(hex::encode(mth_from_hashes(&hashes)), v.second_root_hash, "{}", v.name);

        let proof = consistency_proof(v.first_tree_size, &hashes).expect("build consistency proof");
        let proof_hex: Vec<String> = proof.iter().map(hex::encode).collect();
        assert_eq!(proof_hex, v.proof_hashes, "{}", v.name);

        verify_consistency_proof(
            v.first_tree_size as u64,
            v.second_tree_size as u64,
            &decode_hash(&v.first_root_hash),
            &decode_hash(&v.second_root_hash),
            &proof,
        )
        .unwrap_or_else(|e| panic!("{} failed: {e}", v.name));
    }
}

#[test]
fn exhaustive_inclusion_proof_round_trip_1_through_17() {
    let leaves: Vec<String> = (0..17).map(|i| format!(r#"{{"seq":{i}}}"#)).collect();
    let hashes: Vec<[u8; 32]> = leaves.iter().map(|s| leaf_hash(s.as_bytes())).collect();

    for n in 1..=17 {
        let slice = &hashes[..n];
        let root = mth_from_hashes(slice);
        for m in 0..n {
            let proof = inclusion_proof(m, slice).expect("generate inclusion proof");
            verify_inclusion_proof(m as u64, n as u64, &slice[m], &root, &proof)
                .unwrap_or_else(|e| panic!("inclusion failed for m={m}, n={n}: {e}"));
        }
    }
}

#[test]
fn exhaustive_consistency_proof_round_trip_0_through_17() {
    let leaves: Vec<String> = (0..17).map(|i| format!(r#"{{"seq":{i}}}"#)).collect();
    let hashes: Vec<[u8; 32]> = leaves.iter().map(|s| leaf_hash(s.as_bytes())).collect();
    let roots: Vec<[u8; 32]> = (0..=17).map(|n| mth_from_hashes(&hashes[..n])).collect();

    for n in 0..=17 {
        for m in 0..=n {
            let proof = consistency_proof(m, &hashes[..n]).expect("generate consistency proof");
            verify_consistency_proof(m as u64, n as u64, &roots[m], &roots[n], &proof)
                .unwrap_or_else(|e| panic!("consistency failed for m={m}, n={n}: {e}"));
        }
    }
}

#[test]
fn inclusion_proof_tamper_and_boundary_refusals() {
    let leaves: Vec<&[u8]> = vec![b"a", b"b", b"c", b"d", b"e", b"f", b"g"];
    let hashes: Vec<[u8; 32]> = leaves.iter().map(|b| leaf_hash(b)).collect();
    let root = mth_from_hashes(&hashes);

    // Out-of-bounds generation.
    assert_eq!(inclusion_proof(0, &[]).unwrap_err().code(), "merkle_inclusion_invalid");
    assert_eq!(inclusion_proof(7, &hashes).unwrap_err().code(), "merkle_inclusion_invalid");

    // Empty tree / out-of-bounds verification.
    assert_eq!(
        verify_inclusion_proof(0, 0, &hashes[0], &EMPTY_TREE_ROOT, &[]).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );
    assert_eq!(
        verify_inclusion_proof(7, 7, &hashes[0], &root, &[]).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );

    let proof = inclusion_proof(4, &hashes).unwrap();
    assert_eq!(proof.len(), 3);

    // Flipped bit in proof hash.
    let mut flipped = proof.clone();
    flipped[0][0] ^= 0x01;
    assert_eq!(
        verify_inclusion_proof(4, 7, &hashes[4], &root, &flipped).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );

    // Truncated proof.
    assert_eq!(
        verify_inclusion_proof(4, 7, &hashes[4], &root, &proof[..proof.len() - 1]).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );

    // Extra trailing hash.
    let mut extended = proof.clone();
    extended.push(hashes[0]);
    assert_eq!(
        verify_inclusion_proof(4, 7, &hashes[4], &root, &extended).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );

    // Extra hash on single-leaf tree.
    assert_eq!(
        verify_inclusion_proof(0, 1, &hashes[0], &hashes[0], &[hashes[1]]).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );

    // Wrong leaf_index with valid proof for index 4.
    assert_eq!(
        verify_inclusion_proof(5, 7, &hashes[4], &root, &proof).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );

    // Mutated leaf hash.
    let mut bad_leaf = hashes[4];
    bad_leaf[31] ^= 0x80;
    assert_eq!(
        verify_inclusion_proof(4, 7, &bad_leaf, &root, &proof).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );

    // Duplicate leaf payload at distinct subtrees: proof for index 0 cannot authenticate index 2 (or vice versa).
    let dup_leaves: Vec<&[u8]> = vec![b"dup", b"mid", b"dup"];
    let dup_hashes: Vec<[u8; 32]> = dup_leaves.iter().map(|b| leaf_hash(b)).collect();
    let dup_root = mth_from_hashes(&dup_hashes);
    let dup_proof_0 = inclusion_proof(0, &dup_hashes).unwrap();
    let dup_proof_2 = inclusion_proof(2, &dup_hashes).unwrap();
    verify_inclusion_proof(0, 3, &dup_hashes[0], &dup_root, &dup_proof_0).unwrap();
    verify_inclusion_proof(2, 3, &dup_hashes[2], &dup_root, &dup_proof_2).unwrap();
    assert_eq!(
        verify_inclusion_proof(2, 3, &dup_hashes[2], &dup_root, &dup_proof_0).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );
    assert_eq!(
        verify_inclusion_proof(0, 3, &dup_hashes[0], &dup_root, &dup_proof_2).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );

    // Oversized tree_size (> 2^53 - 1 JCS safe bound) and oversized proof length.
    assert_eq!(
        verify_inclusion_proof(0, MAX_SAFE_TREE_SIZE + 1, &hashes[0], &root, &[]).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );
    let huge_proof = vec![hashes[0]; MAX_MERKLE_PROOF_LEN + 1];
    assert_eq!(
        verify_inclusion_proof(0, 7, &hashes[0], &root, &huge_proof).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );
}

#[test]
fn consistency_proof_tamper_and_edge_refusals() {
    let leaves: Vec<&[u8]> = vec![b"a", b"b", b"c", b"d", b"e", b"f", b"g"];
    let hashes: Vec<[u8; 32]> = leaves.iter().map(|b| leaf_hash(b)).collect();
    let r3 = mth_from_hashes(&hashes[..3]);
    let r4 = mth_from_hashes(&hashes[..4]);
    let r7 = mth_from_hashes(&hashes[..7]);

    // Generation out-of-bounds.
    assert_eq!(consistency_proof(8, &hashes).unwrap_err().code(), "merkle_consistency_invalid");

    // Shortened tree (second_size < first_size).
    assert_eq!(verify_consistency_proof(7, 4, &r7, &r4, &[]).unwrap_err().code(), "shortened_merkle_tree");

    // first_size == 0 edge cases.
    assert_eq!(
        verify_consistency_proof(0, 4, &r4, &r4, &[]).unwrap_err().code(),
        "merkle_consistency_invalid"
    );
    assert_eq!(
        verify_consistency_proof(0, 0, &EMPTY_TREE_ROOT, &r4, &[]).unwrap_err().code(),
        "merkle_consistency_invalid"
    );
    assert_eq!(
        verify_consistency_proof(0, 4, &EMPTY_TREE_ROOT, &r4, &[hashes[0]]).unwrap_err().code(),
        "merkle_consistency_invalid"
    );

    // first_size == second_size edge cases.
    assert_eq!(
        verify_consistency_proof(4, 4, &r4, &r4, &[hashes[0]]).unwrap_err().code(),
        "merkle_consistency_invalid"
    );
    assert_eq!(verify_consistency_proof(4, 4, &r3, &r4, &[]).unwrap_err().code(), "pinned_merkle_mismatch");

    // Empty proof when 0 < first < second.
    assert_eq!(
        verify_consistency_proof(3, 7, &r3, &r7, &[]).unwrap_err().code(),
        "merkle_consistency_invalid"
    );
    assert_eq!(
        verify_consistency_proof(4, 7, &r4, &r7, &[]).unwrap_err().code(),
        "merkle_consistency_invalid"
    );

    // Non-power-of-two (3 -> 7): bit flip, truncation, extra hash.
    let proof_3_7 = consistency_proof(3, &hashes).unwrap();
    let mut flipped = proof_3_7.clone();
    flipped[1][0] ^= 0x01;
    assert_eq!(
        verify_consistency_proof(3, 7, &r3, &r7, &flipped).unwrap_err().code(),
        "merkle_consistency_invalid"
    );
    assert_eq!(
        verify_consistency_proof(3, 7, &r3, &r7, &proof_3_7[..proof_3_7.len() - 1]).unwrap_err().code(),
        "merkle_consistency_invalid"
    );
    let mut extended = proof_3_7.clone();
    extended.push(hashes[0]);
    assert_eq!(
        verify_consistency_proof(3, 7, &r3, &r7, &extended).unwrap_err().code(),
        "merkle_consistency_invalid"
    );

    // Power-of-two (4 -> 7): bit flip and extra hash.
    let proof_4_7 = consistency_proof(4, &hashes).unwrap();
    let mut flipped_pow2 = proof_4_7.clone();
    flipped_pow2[0][15] ^= 0x04;
    assert_eq!(
        verify_consistency_proof(4, 7, &r4, &r7, &flipped_pow2).unwrap_err().code(),
        "merkle_consistency_invalid"
    );
    let mut extended_pow2 = proof_4_7.clone();
    extended_pow2.push(hashes[0]);
    assert_eq!(
        verify_consistency_proof(4, 7, &r4, &r7, &extended_pow2).unwrap_err().code(),
        "merkle_consistency_invalid"
    );

    // Forged consistency prefix: tree with mutated leaf 0 cannot claim consistency from original r3.
    let mut alt_hashes = hashes.clone();
    alt_hashes[0] = leaf_hash(b"A-tampered");
    let alt_r7 = mth_from_hashes(&alt_hashes);
    let alt_proof_3_7 = consistency_proof(3, &alt_hashes).unwrap();
    assert_eq!(
        verify_consistency_proof(3, 7, &r3, &alt_r7, &alt_proof_3_7).unwrap_err().code(),
        "merkle_consistency_invalid"
    );

    // Oversized tree_size (> 2^53 - 1) and oversized proof length.
    assert_eq!(
        verify_consistency_proof(3, MAX_SAFE_TREE_SIZE + 1, &r3, &r7, &proof_3_7).unwrap_err().code(),
        "merkle_consistency_invalid"
    );
    let huge_proof = vec![hashes[0]; MAX_MERKLE_PROOF_LEN + 1];
    assert_eq!(
        verify_consistency_proof(3, 7, &r3, &r7, &huge_proof).unwrap_err().code(),
        "merkle_consistency_invalid"
    );
}

fn sample_event_leaves(count: usize) -> Vec<String> {
    (1..=count)
        .map(|seq| format!(r#"{{"event":"ev-{seq}","seq":{seq},"ulid":"01JQZ00000000000000000000{seq}"}}"#))
        .collect()
}

fn sample_valid_merkle_file(leaves: &[&[u8]], prior_size: usize) -> UaV4MerkleFile {
    let hashes: Vec<[u8; 32]> = leaves.iter().map(|b| leaf_hash(b)).collect();
    let root = mth_from_hashes(&hashes);
    let inc_idx = leaves.len() - 1;
    let inc_proof = inclusion_proof(inc_idx, &hashes).unwrap();
    let cons_proof = consistency_proof(prior_size, &hashes).unwrap();
    let seq = (inc_idx + 1) as i64;
    UaV4MerkleFile {
        format: MERKLE_FILE_FORMAT.to_string(),
        algorithm: MERKLE_ALGORITHM_RFC6962_SHA256.to_string(),
        leaf_canonicalization: MERKLE_LEAF_CANONICALIZATION_JCS.to_string(),
        tree_size: leaves.len() as u64,
        root_hash: hex::encode(root),
        epoch_id: Some("01JQZ000000000000000000001".to_string()),
        inclusion_proofs: vec![MerkleInclusionProofEntry {
            leaf_index: inc_idx as u64,
            leaf_hash: hex::encode(hashes[inc_idx]),
            proof_hashes: inc_proof.iter().map(hex::encode).collect(),
            seq: Some(seq),
            ulid: Some(format!("01JQZ00000000000000000000{seq}")),
        }],
        consistency_proof: Some(MerkleConsistencyProofEntry {
            first_tree_size: prior_size as u64,
            first_root_hash: hex::encode(mth_from_hashes(&hashes[..prior_size])),
            proof_hashes: cons_proof.iter().map(hex::encode).collect(),
        }),
    }
}

#[test]
fn merkle_file_verification_accepts_valid_and_refuses_all_tamper_modes() {
    let leaf_strings = sample_event_leaves(7);
    let leaves: Vec<&[u8]> = leaf_strings.iter().map(String::as_bytes).collect();
    let hashes: Vec<[u8; 32]> = leaves.iter().map(|b| leaf_hash(b)).collect();
    let valid = sample_valid_merkle_file(&leaves, 3);

    // Valid without pin.
    verify_merkle_file_against_leaf_bytes(&valid, &leaves, &[]).unwrap();

    // Valid with matching prior pin (size 3).
    let pin_3 = PinnedMerkleHead { tree_size: 3, root_hash: hex::encode(mth_from_hashes(&hashes[..3])) };
    verify_merkle_file_against_leaf_bytes(&valid, &leaves, std::slice::from_ref(&pin_3)).unwrap();

    // Valid with matching same-size pin (size 7).
    let pin_7 = PinnedMerkleHead { tree_size: 7, root_hash: hex::encode(mth_from_hashes(&hashes)) };
    verify_merkle_file_against_leaf_bytes(&valid, &leaves, std::slice::from_ref(&pin_7)).unwrap();

    // Valid with empty-tree pin (size 0).
    let pin_0 = PinnedMerkleHead { tree_size: 0, root_hash: EMPTY_TREE_ROOT_HEX.to_string() };
    verify_merkle_file_against_leaf_bytes(&valid, &leaves, std::slice::from_ref(&pin_0)).unwrap();

    // Valid with multiple matching pins across sizes (0, 3, 7).
    verify_merkle_file_against_leaf_bytes(&valid, &leaves, &[pin_0.clone(), pin_3.clone(), pin_7.clone()])
        .unwrap();

    // Unknown JSON field rejected by #[serde(deny_unknown_fields)].
    let mut val = serde_json::to_value(&valid).unwrap();
    val.as_object_mut().unwrap().insert("extra_field".into(), serde_json::json!(true));
    assert!(serde_json::from_value::<UaV4MerkleFile>(val).is_err());

    // Bad format / algorithm / leaf_canonicalization / blank epoch_id -> merkle_metadata_mismatch.
    let mut bad_fmt = valid.clone();
    bad_fmt.format = "ua.evidence.merkle.v99".into();
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&bad_fmt, &leaves, &[]).unwrap_err().code(),
        "merkle_metadata_mismatch"
    );

    let mut bad_alg = valid.clone();
    bad_alg.algorithm = "sha512".into();
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&bad_alg, &leaves, &[]).unwrap_err().code(),
        "merkle_metadata_mismatch"
    );

    let mut bad_canon = valid.clone();
    bad_canon.leaf_canonicalization = "legacy".into();
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&bad_canon, &leaves, &[]).unwrap_err().code(),
        "merkle_metadata_mismatch"
    );

    let mut bad_epoch = valid.clone();
    bad_epoch.epoch_id = Some("   ".into());
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&bad_epoch, &leaves, &[]).unwrap_err().code(),
        "merkle_metadata_mismatch"
    );

    // Wrong tree_size, mutated root_hash, mutated leaf, invalid hex root -> merkle_root_mismatch.
    let mut bad_size = valid.clone();
    bad_size.tree_size = 6;
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&bad_size, &leaves, &[]).unwrap_err().code(),
        "merkle_root_mismatch"
    );

    let mut bad_root = valid.clone();
    bad_root.root_hash = EMPTY_TREE_ROOT_HEX.to_string();
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&bad_root, &leaves, &[]).unwrap_err().code(),
        "merkle_root_mismatch"
    );

    let mut bad_root_hex = valid.clone();
    bad_root_hex.root_hash = valid.root_hash.to_uppercase();
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&bad_root_hex, &leaves, &[]).unwrap_err().code(),
        "merkle_root_mismatch"
    );

    let mut mutated_leaves = leaves.clone();
    mutated_leaves[2] = b"C";
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&valid, &mutated_leaves, &[]).unwrap_err().code(),
        "merkle_root_mismatch"
    );

    // Tampered inclusion proof (bad hex, mismatched leaf_hash, out-of-bounds leaf_index, bad proof hash).
    let mut bad_inc_hex = valid.clone();
    bad_inc_hex.inclusion_proofs[0].proof_hashes[0] = "not-hex".into();
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&bad_inc_hex, &leaves, &[]).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );

    let mut bad_inc_leaf = valid.clone();
    bad_inc_leaf.inclusion_proofs[0].leaf_hash = hex::encode(hashes[0]);
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&bad_inc_leaf, &leaves, &[]).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );

    let mut bad_inc_idx = valid.clone();
    bad_inc_idx.inclusion_proofs[0].leaf_index = 99;
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&bad_inc_idx, &leaves, &[]).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );

    // Valid inclusion proof relabeled with wrong seq or wrong ulid -> merkle_inclusion_invalid.
    let mut bad_inc_seq = valid.clone();
    bad_inc_seq.inclusion_proofs[0].seq = Some(6);
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&bad_inc_seq, &leaves, &[]).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );

    let mut bad_inc_ulid = valid.clone();
    bad_inc_ulid.inclusion_proofs[0].ulid = Some("01JQZ000000000000000000006".into());
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&bad_inc_ulid, &leaves, &[]).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );

    // Non-JSON leaf cannot satisfy seq/ulid cross-check -> merkle_inclusion_invalid.
    let raw_leaves: Vec<&[u8]> = vec![b"a", b"b", b"c"];
    let raw_file = sample_valid_merkle_file(&raw_leaves, 1);
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&raw_file, &raw_leaves, &[]).unwrap_err().code(),
        "merkle_inclusion_invalid"
    );

    // Omitting seq and ulid allows raw non-JSON leaves to verify cleanly.
    let mut raw_no_meta = raw_file;
    raw_no_meta.inclusion_proofs[0].seq = None;
    raw_no_meta.inclusion_proofs[0].ulid = None;
    verify_merkle_file_against_leaf_bytes(&raw_no_meta, &raw_leaves, &[]).unwrap();

    // Tampered consistency proof (invalid hex, forged first_root_hash, extra proof hash).
    let mut bad_cons_hex = valid.clone();
    bad_cons_hex.consistency_proof.as_mut().unwrap().first_root_hash = "zzzz".into();
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&bad_cons_hex, &leaves, &[]).unwrap_err().code(),
        "merkle_consistency_invalid"
    );

    let mut bad_cons_root = valid.clone();
    bad_cons_root.consistency_proof.as_mut().unwrap().first_root_hash = EMPTY_TREE_ROOT_HEX.to_string();
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&bad_cons_root, &leaves, &[]).unwrap_err().code(),
        "merkle_consistency_invalid"
    );

    // Pinned head failures: shortened tree, mismatched same-size root, mismatched prior root, multi-pin hardening, invalid pin hex.
    let pin_8 = PinnedMerkleHead { tree_size: 8, root_hash: valid.root_hash.clone() };
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&valid, &leaves, std::slice::from_ref(&pin_8))
            .unwrap_err()
            .code(),
        "shortened_merkle_tree"
    );

    let pin_7_wrong = PinnedMerkleHead { tree_size: 7, root_hash: EMPTY_TREE_ROOT_HEX.to_string() };
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&valid, &leaves, std::slice::from_ref(&pin_7_wrong))
            .unwrap_err()
            .code(),
        "pinned_merkle_mismatch"
    );

    let pin_3_wrong = PinnedMerkleHead { tree_size: 3, root_hash: EMPTY_TREE_ROOT_HEX.to_string() };
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&valid, &leaves, std::slice::from_ref(&pin_3_wrong))
            .unwrap_err()
            .code(),
        "pinned_merkle_mismatch"
    );

    // Multi-pin hardening (#3411): an older mismatched pin MUST be caught even
    // when a larger matching pin (or an oversized future pin) is also present.
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&valid, &leaves, &[pin_3_wrong.clone(), pin_7.clone()])
            .unwrap_err()
            .code(),
        "pinned_merkle_mismatch"
    );
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&valid, &leaves, &[pin_7.clone(), pin_3_wrong.clone()])
            .unwrap_err()
            .code(),
        "pinned_merkle_mismatch"
    );
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&valid, &leaves, &[pin_3_wrong.clone(), pin_8.clone()])
            .unwrap_err()
            .code(),
        "pinned_merkle_mismatch"
    );
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&valid, &leaves, &[pin_3.clone(), pin_8.clone()])
            .unwrap_err()
            .code(),
        "shortened_merkle_tree"
    );

    // Honest longer tree without an embedded consistency_proof still verifies
    // against an older matching pin by recomputing the prefix root directly,
    // and refuses if the prefix disagrees (e.g. an older leaf was rewritten).
    let mut no_cons = valid.clone();
    no_cons.consistency_proof = None;
    verify_merkle_file_against_leaf_bytes(&no_cons, &leaves, std::slice::from_ref(&pin_3)).unwrap();
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&no_cons, &leaves, std::slice::from_ref(&pin_3_wrong))
            .unwrap_err()
            .code(),
        "pinned_merkle_mismatch"
    );

    let mut rewritten_leaves = leaf_strings.clone();
    rewritten_leaves[0] = r#"{"event":"ev-1-rewritten","seq":1,"ulid":"01JQZ000000000000000000001"}"#.into();
    let rewritten_slices: Vec<&[u8]> = rewritten_leaves.iter().map(String::as_bytes).collect();
    let mut rewritten_no_cons = sample_valid_merkle_file(&rewritten_slices, 3);
    rewritten_no_cons.consistency_proof = None;
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(
            &rewritten_no_cons,
            &rewritten_slices,
            std::slice::from_ref(&pin_3)
        )
        .unwrap_err()
        .code(),
        "pinned_merkle_mismatch"
    );

    let pin_bad_hex = PinnedMerkleHead { tree_size: 3, root_hash: "invalid".into() };
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&valid, &leaves, std::slice::from_ref(&pin_bad_hex))
            .unwrap_err()
            .code(),
        "pinned_merkle_mismatch"
    );

    let pin_0_wrong = PinnedMerkleHead { tree_size: 0, root_hash: valid.root_hash.clone() };
    assert_eq!(
        verify_merkle_file_against_leaf_bytes(&valid, &leaves, std::slice::from_ref(&pin_0_wrong))
            .unwrap_err()
            .code(),
        "pinned_merkle_mismatch"
    );

    // Error Display includes the machine-readable code.
    let err = MerkleError::ShortenedMerkleTree("shrunk".into());
    assert!(err.to_string().contains("shortened_merkle_tree"));
}

#[test]
fn merkle_tree_matches_mth_and_inclusion_proof_exhaustively() {
    let empty = MerkleTree::from_leaf_hashes(&[]);
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.root(), EMPTY_TREE_ROOT);
    assert_eq!(empty.inclusion_proof(0).unwrap_err().code(), "merkle_inclusion_invalid");

    let leaves: Vec<String> = (0..33).map(|i| format!(r#"{{"seq":{i}}}"#)).collect();
    let hashes: Vec<[u8; 32]> = leaves.iter().map(|s| leaf_hash(s.as_bytes())).collect();

    for n in 1..=33 {
        let slice = &hashes[..n];
        let tree = MerkleTree::from_leaf_hashes(slice);
        assert_eq!(tree.len(), n);
        assert_eq!(tree.root(), mth_from_hashes(slice), "root mismatch for n={n}");
        assert_eq!(tree.inclusion_proof(n).unwrap_err().code(), "merkle_inclusion_invalid");
        for m in 0..n {
            let fast = tree.inclusion_proof(m).expect("fast proof");
            let reference = inclusion_proof(m, slice).expect("reference proof");
            assert_eq!(fast, reference, "proof mismatch for m={m}, n={n}");
        }
    }
}

#[test]
fn resolve_pinned_merkle_heads_checks_all_sizes_and_returns_sorted() {
    assert!(resolve_pinned_merkle_heads(std::iter::empty()).unwrap().is_empty());

    let p3 = PinnedMerkleHead { tree_size: 3, root_hash: "11".repeat(32) };
    let p7 = PinnedMerkleHead { tree_size: 7, root_hash: "22".repeat(32) };
    let p3_dup = p3.clone();
    let p3_conflict = PinnedMerkleHead { tree_size: 3, root_hash: "33".repeat(32) };

    assert_eq!(resolve_pinned_merkle_heads([&p7, &p3, &p3_dup]).unwrap(), vec![p3.clone(), p7.clone()]);
    let err = resolve_pinned_merkle_heads([&p3, &p7, &p3_conflict]).unwrap_err();
    assert!(err.contains("tree_size 3"), "got: {err}");
}

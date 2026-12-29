//! The spec test vectors (`spec/evidence/vectors/`).
//!
//! `vectors_match_expected` runs this verifier over every vector and checks
//! the exit code and reason `expected.json` documents. `regenerate_vectors`
//! rebuilds the vectors from the reference exporter's checked-in fixtures;
//! run it by hand after a spec change:
//!
//! `cargo test -p ua-verify --test it vectors::regenerate_vectors -- --ignored`

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Value, json};
use ua_verify::canonical::{
    RowFields, entry_hash, org_chain_fold, parse_strict, sha256_hex, to_canonical_bytes,
};
use ua_verify::model::{Checkpoint, Manifest, Receipt};
use ua_verify::{Trust, TrustFile, verify_bundle};

fn vectors_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/evidence/vectors")
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    spec_version: String,
    vectors: Vec<Vector>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    name: String,
    description: String,
    rule: String,
    trust: Option<String>,
    exit: u8,
    reason: Option<String>,
}

fn load_trust(root: &Path, trust: Option<&str>) -> Trust {
    match trust {
        None => Trust::default(),
        Some(rel) => {
            let tf: TrustFile = parse_strict(&std::fs::read(root.join(rel)).unwrap()).unwrap();
            Trust::from_file(tf).unwrap()
        }
    }
}

#[test]
fn vectors_match_expected() {
    let root = vectors_root();
    let expected: Expected = parse_strict(&std::fs::read(root.join("expected.json")).unwrap()).unwrap();
    assert_eq!(expected.spec_version, ua_verify::SPEC_VERSION);
    assert!(expected.vectors.len() >= 65, "the vector set shrank");
    let mut failures = Vec::new();
    for v in &expected.vectors {
        assert!(!v.description.is_empty() && !v.rule.is_empty(), "{} needs a description and rule", v.name);
        let verdict =
            verify_bundle(&root.join("bundles").join(&v.name), &load_trust(&root, v.trust.as_deref()));
        if verdict.exit_code != v.exit || verdict.reason != v.reason {
            failures.push(format!(
                "{}: expected exit {} {:?}, got exit {} {:?} ({})",
                v.name,
                v.exit,
                v.reason,
                verdict.exit_code,
                verdict.reason,
                verdict.detail.as_deref().unwrap_or("")
            ));
        }
        if v.exit == 0 {
            assert!(verdict.ok && verdict.reason.is_none(), "{}", v.name);
            assert!(!verdict.not_checked.is_empty(), "{}: a core verdict lists the extended checks", v.name);
        }
    }
    assert!(failures.is_empty(), "vector mismatches:\n{}", failures.join("\n"));
}

#[test]
fn every_bundle_directory_has_an_expected_result() {
    let root = vectors_root();
    let expected: Expected = parse_strict(&std::fs::read(root.join("expected.json")).unwrap()).unwrap();
    let mut names: Vec<String> = expected.vectors.iter().map(|v| v.name.clone()).collect();
    names.sort();
    let mut dirs: Vec<String> = std::fs::read_dir(root.join("bundles"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    dirs.sort();
    assert_eq!(names, dirs);
}

// ---------------------------------------------------------------------------
// Generator.
// ---------------------------------------------------------------------------

/// The fixture checkpoint key (`k-fixture-1`).
const FIXTURE_SEED: [u8; 32] = [0x42; 32];
const FIXTURE_KEY_ID: &str = "k-fixture-1";
/// A key no trust file knows.
const UNKNOWN_SEED: [u8; 32] = [0x99; 32];
const UNKNOWN_KEY_ID: &str = "k-unknown-99";
/// The pinned git anchor key.
const GIT_SEED: [u8; 32] = [0x5a; 32];
/// A git key nobody pins.
const OTHER_GIT_SEED: [u8; 32] = [0x77; 32];

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ua-store/tests/fixtures/evidence_bundles")
}

mod sign {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha512};

    pub fn key(seed: [u8; 32]) -> SigningKey {
        SigningKey::from_bytes(&seed)
    }

    pub fn public_hex(seed: [u8; 32]) -> String {
        hex::encode(key(seed).verifying_key().to_bytes())
    }

    /// Ed25519 over the raw 32 digest bytes, hex.
    pub fn digest(seed: [u8; 32], digest_hex: &str) -> String {
        let bytes: [u8; 32] = hex::decode(digest_hex).unwrap().try_into().unwrap();
        hex::encode(key(seed).sign(&bytes).to_bytes())
    }

    fn ssh_string(out: &mut Vec<u8>, data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
    }

    fn public_blob(sk: &SigningKey) -> Vec<u8> {
        let mut out = Vec::new();
        ssh_string(&mut out, b"ssh-ed25519");
        ssh_string(&mut out, &sk.verifying_key().to_bytes());
        out
    }

    pub fn ssh_public_line(seed: [u8; 32]) -> String {
        format!("ssh-ed25519 {} evidence-anchor", STANDARD.encode(public_blob(&key(seed))))
    }

    /// An armored SSHSIG, as `ssh-keygen -Y sign -n git` writes it.
    fn sshsig(sk: &SigningKey, msg: &[u8]) -> String {
        let mut data = b"SSHSIG".to_vec();
        ssh_string(&mut data, b"git");
        ssh_string(&mut data, b"");
        ssh_string(&mut data, b"sha512");
        ssh_string(&mut data, &Sha512::digest(msg));
        let sig = sk.sign(&data).to_bytes();
        let mut sig_blob = Vec::new();
        ssh_string(&mut sig_blob, b"ssh-ed25519");
        ssh_string(&mut sig_blob, &sig);
        let mut blob = b"SSHSIG".to_vec();
        blob.extend_from_slice(&1u32.to_be_bytes());
        ssh_string(&mut blob, &public_blob(sk));
        ssh_string(&mut blob, b"git");
        ssh_string(&mut blob, b"");
        ssh_string(&mut blob, b"sha512");
        ssh_string(&mut blob, &sig_blob);
        let b64 = STANDARD.encode(blob);
        let mut out = String::from("-----BEGIN SSH SIGNATURE-----");
        for chunk in b64.as_bytes().chunks(70) {
            out.push('\n');
            out.push_str(std::str::from_utf8(chunk).unwrap());
        }
        out.push_str("\n-----END SSH SIGNATURE-----");
        out
    }

    /// A commit object signed the way git signs with `gpg.format = ssh`.
    pub fn commit(seed: [u8; 32], checkpoint_digest: &str) -> Vec<u8> {
        let payload = format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
             author Evidence Anchor <anchor@example.invalid> 1764504000 +0000\n\
             committer Evidence Anchor <anchor@example.invalid> 1764504000 +0000\n\n\
             Evidence anchor\n\nUA-Evidence-Checkpoint: {checkpoint_digest}\n"
        );
        let sig = sshsig(&key(seed), payload.as_bytes());
        let (head, msg) = payload.split_once("\n\n").unwrap();
        format!("{head}\ngpgsig {}\n\n{msg}", sig.replace('\n', "\n ")).into_bytes()
    }
}

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for e in std::fs::read_dir(src).unwrap() {
        let e = e.unwrap();
        let to = dst.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to);
        } else {
            std::fs::copy(e.path(), to).unwrap();
        }
    }
}

fn read_json(p: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

fn write_json(p: &Path, v: &Value) {
    std::fs::write(p, to_canonical_bytes(v).unwrap()).unwrap();
}

fn read_jsonl(p: &Path) -> Vec<Value> {
    std::fs::read_to_string(p)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn write_jsonl(p: &Path, rows: &[Value]) {
    let mut out = Vec::new();
    for r in rows {
        out.extend_from_slice(&to_canonical_bytes(r).unwrap());
        out.push(b'\n');
    }
    std::fs::write(p, out).unwrap();
}

struct B(PathBuf);

impl B {
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    fn events(&self) -> Vec<Value> {
        read_jsonl(&self.p("ledger/events.jsonl"))
    }

    fn set_events(&self, ev: &[Value]) {
        write_jsonl(&self.p("ledger/events.jsonl"), ev);
    }

    fn edit_events(&self, f: impl FnOnce(&mut Vec<Value>)) {
        let mut ev = self.events();
        f(&mut ev);
        self.set_events(&ev);
    }

    fn edit_json(&self, rel: &str, f: impl FnOnce(&mut Value)) {
        let mut v = read_json(&self.p(rel));
        f(&mut v);
        write_json(&self.p(rel), &v);
    }

    /// Edit the checkpoint object, then recompute its digest and sign it.
    fn edit_checkpoint(&self, seed: [u8; 32], f: impl FnOnce(&mut Value)) {
        self.edit_json("ledger/checkpoint.json", |file| {
            f(&mut file["checkpoint"]);
            let cp: Checkpoint = serde_json::from_value(file["checkpoint"].clone()).unwrap();
            let d = cp.digest();
            file["signature"] = json!(sign::digest(seed, &d));
            file["digest"] = json!(d);
        });
    }

    fn checkpoint_digest(&self) -> String {
        read_json(&self.p("ledger/checkpoint.json"))["digest"].as_str().unwrap().to_string()
    }

    /// Edit `approvals/<id>.json`, then recompute its `receipt_id`.
    fn edit_receipt(&self, id: i64, f: impl FnOnce(&mut Value)) {
        self.edit_json(&format!("approvals/{id}.json"), |r| {
            f(r);
            let rec: Receipt = serde_json::from_value(r.clone()).unwrap();
            r["receipt_id"] = json!(rec.compute_receipt_id().unwrap());
        });
    }

    fn edit_manifest(&self, f: impl FnOnce(&mut Value)) {
        self.edit_json("manifest.json", f);
    }

    /// Refresh `manifest.files` digests and the counts derived from the files.
    fn refresh(&self) {
        let ev = self.events();
        let legacy = ev.iter().take_while(|e| e["entry_hash"].is_null()).count();
        let redacted = ev.iter().filter(|e| e["redacted"] == json!(true)).count();
        let pol = read_json(&self.p("policy/revisions.json")).as_array().unwrap().len();
        let arts = read_json(&self.p("artifacts/index.json")).as_array().unwrap().len();
        let rows = read_jsonl(&self.p("evidence/rows.jsonl")).len();
        let mut files: BTreeMap<String, String> = BTreeMap::new();
        let listed: Vec<String> =
            read_json(&self.p("manifest.json"))["files"].as_object().unwrap().keys().cloned().collect();
        for rel in listed {
            if let Ok(b) = std::fs::read(self.p(&rel)) {
                files.insert(rel, sha256_hex(&b));
            }
        }
        let mut approvals = 0;
        if let Ok(dir) = std::fs::read_dir(self.p("approvals")) {
            for e in dir {
                let name = e.unwrap().file_name().to_string_lossy().into_owned();
                let rel = format!("approvals/{name}");
                files.insert(rel.clone(), sha256_hex(&std::fs::read(self.p(&rel)).unwrap()));
                approvals += 1;
            }
        }
        self.edit_manifest(|m| {
            m["files"] = serde_json::to_value(&files).unwrap();
            let c = &mut m["counts"];
            c["events"] = json!(ev.len());
            c["redacted_events"] = json!(redacted);
            c["unhashed_legacy_prefix"] = json!(legacy);
            c["policy_revisions"] = json!(pol);
            c["artifacts"] = json!(arts);
            c["evidence_rows"] = json!(rows);
            c["approvals"] = json!(approvals);
        });
    }

    /// Recompute the manifest digest and sign `manifest.sig`.
    fn seal(&self, seed: [u8; 32]) {
        let mut d = String::new();
        self.edit_manifest(|m| {
            let man: Manifest = serde_json::from_value(m.clone()).unwrap();
            d = man.compute_digest().unwrap();
            m["digest"] = json!(d);
        });
        std::fs::write(self.p("manifest.sig"), sign::digest(seed, &d)).unwrap();
    }

    fn remanifest(&self) {
        self.refresh();
        self.seal(FIXTURE_SEED);
    }

    fn attach_anchor(&self, commit: &[u8], commit_id: Option<&str>) {
        std::fs::create_dir_all(self.p("anchor")).unwrap();
        std::fs::write(self.p("anchor/commit"), commit).unwrap();
        let id = commit_id.map_or_else(|| ua_verify::anchor::git_commit_id_sha1(commit), str::to_string);
        self.edit_manifest(|m| {
            m["files"]["anchor/commit"] = json!(sha256_hex(commit));
            m["anchor"] = json!({
                "class": "git_commit_ssh",
                "commit": id,
                "object_format": "sha1",
                "ref": "refs/heads/evidence",
            });
        });
        self.seal(FIXTURE_SEED);
    }
}

fn row_hash(ev: &Value) -> String {
    let s = |k: &str| ev[k].as_str();
    let fields = RowFields {
        prev_hash: s("prev_hash"),
        ulid: s("ulid").unwrap(),
        channel: s("channel").unwrap(),
        payload: s("payload").unwrap(),
        originator: s("originator"),
        episode_id: s("episode_id"),
        causal_parent_id: s("causal_parent_id"),
        created_at: s("created_at").unwrap(),
        dedupe_key: s("dedupe_key"),
        org_id: s("org_id").unwrap(),
    };
    entry_hash(ev["hash_v"].as_i64().unwrap(), &fields).unwrap()
}

/// Rehash row `from`, then relink and rehash every later row.
fn rechain_from(ev: &mut [Value], from: usize) {
    for j in from..ev.len() {
        if j > from {
            ev[j]["prev_hash"] = ev[j - 1]["entry_hash"].clone();
        }
        ev[j]["entry_hash"] = json!(row_hash(&ev[j]));
    }
}

fn head(ev: &[Value]) -> Value {
    ev.last().unwrap()["entry_hash"].clone()
}

struct Spec {
    name: &'static str,
    description: &'static str,
    rule: &'static str,
    trust: Option<&'static str>,
    exit: u8,
    reason: Option<&'static str>,
}

const T: Option<&str> = Some("trust/trust.json");

fn ok(name: &'static str, description: &'static str, rule: &'static str) -> Spec {
    Spec { name, description, rule, trust: T, exit: 0, reason: None }
}

fn bad(
    name: &'static str,
    exit: u8,
    reason: &'static str,
    rule: &'static str,
    description: &'static str,
) -> Spec {
    Spec { name, description, rule, trust: T, exit, reason: Some(reason) }
}

#[test]
#[ignore]
fn regenerate_vectors() {
    let root = vectors_root();
    let bundles = root.join("bundles");
    let _ = std::fs::remove_dir_all(&bundles);
    let _ = std::fs::remove_dir_all(root.join("trust"));
    std::fs::create_dir_all(&bundles).unwrap();
    std::fs::create_dir_all(root.join("trust")).unwrap();

    // Trust files.
    let key = json!({ "key_id": FIXTURE_KEY_ID, "public_key": sign::public_hex(FIXTURE_SEED) });
    let git = sign::ssh_public_line(GIT_SEED);
    let write_trust = |name: &str, v: Value| write_json_pretty(&root.join("trust").join(name), &v);
    write_trust("trust.json", json!({ "keys": [key], "git_anchor_keys": [git] }));
    write_trust("no-git-key.json", json!({ "keys": [key] }));
    write_trust(
        "revoked.json",
        json!({ "keys": [key], "revoked_key_ids": [FIXTURE_KEY_ID], "git_anchor_keys": [git] }),
    );
    let seq1_hash = read_jsonl(&fixtures().join("good_hub/ledger/events.jsonl"))[0]["entry_hash"].clone();
    let pin = |seq: i64, hash: Value| {
        json!({ "keys": [key], "git_anchor_keys": [git], "signed_checkpoints": [
            { "checkpoint_id": format!("cp-pinned-{seq}"), "seq": seq, "hash": hash, "digest": "0".repeat(64) }
        ]})
    };
    write_trust("pinned-seq1.json", pin(1, seq1_hash));
    write_trust("pinned-seq20.json", pin(20, json!("ab".repeat(32))));
    write_trust("pinned-seq5-wrong.json", pin(5, json!("cd".repeat(32))));

    let mut specs: Vec<Spec> = Vec::new();
    let new = |name: &str, from: &Path| {
        let b = B(bundles.join(name));
        copy_dir(from, &b.0);
        b
    };

    // --- Valid bundles. ----------------------------------------------------
    let v1 = new("valid-hub-v1", &fixtures().join("good_hub"));
    specs.push(ok("valid-hub-v1", "A complete hub bundle in format v1 (no principal pairs).", "§9"));

    let hub = new("valid-hub", &v1.0);
    hub.edit_manifest(|m| m["format"] = json!("ua.evidence.bundle.v2"));
    hub.edit_receipt(10, |r| {
        r["requester_pair_source"] = json!("bundle");
        r["requested_id_source"] = json!("approval_id");
        r["resolver_is_requester_source"] = json!("label");
    });
    hub.remanifest();
    specs.push(ok("valid-hub", "A complete hub bundle in format v2 with one receipt.", "§9"));

    let org = new("valid-org", &fixtures().join("good_org"));
    org.edit_manifest(|m| m["format"] = json!("ua.evidence.bundle.v2"));
    org.remanifest();
    specs.push(ok(
        "valid-org",
        "An org bundle from its genesis: org_chain_hash refolds over rows 1..=3.",
        "§6.3",
    ));

    let anchored = new("valid-hub-anchored", &hub.0);
    anchored.attach_anchor(&sign::commit(GIT_SEED, &hub.checkpoint_digest()), None);
    specs.push(ok("valid-hub-anchored", "valid-hub plus a git anchor signed by the pinned git key.", "§7"));

    let redacted = new("valid-hub-redacted", &hub.0);
    let stub = |ev: &mut Vec<Value>, keep_originator: bool| {
        let e = &mut ev[2];
        assert_eq!(e["channel"], "agent.task.created");
        e["channel"] = json!("[redacted]");
        e["payload"] = json!("");
        if !keep_originator {
            e["originator"] = Value::Null;
        }
        e["episode_id"] = Value::Null;
        e["causal_parent_id"] = Value::Null;
        e["dedupe_key"] = Value::Null;
        e["redacted"] = json!(true);
        e["redacted_class"] = json!("free_text_payload");
    };
    redacted.edit_events(|ev| stub(ev, false));
    redacted.edit_json("withheld.json", |w| {
        w["classes"]["free_text_payload"] = json!(1);
        w["total"] = json!(w["total"].as_u64().unwrap() + 1);
    });
    redacted.edit_manifest(|m| {
        m["counts"]["withheld_total"] = json!(m["counts"]["withheld_total"].as_u64().unwrap() + 1)
    });
    redacted.remanifest();
    specs.push(ok(
        "valid-hub-redacted",
        "valid-hub with seq 3 replaced by a redacted stub; the chain still links through its entry_hash.",
        "§6.2",
    ));

    // --- Layout and manifest. ---------------------------------------------
    let b = new("unknown-format", &hub.0);
    b.edit_manifest(|m| m["format"] = json!("ua.evidence.bundle.v9"));
    b.seal(FIXTURE_SEED);
    specs.push(bad(
        "unknown-format",
        2,
        "unsupported_format",
        "§3.2",
        "A bundle format this verifier does not know.",
    ));

    let b = new("unexpected-file", &hub.0);
    std::fs::write(b.p("notes.txt"), b"not a bundle file\n").unwrap();
    b.edit_manifest(|m| m["files"]["notes.txt"] = json!(sha256_hex(b"not a bundle file\n")));
    b.seal(FIXTURE_SEED);
    specs.push(bad(
        "unexpected-file",
        1,
        "unexpected_bundle_file",
        "§2.1",
        "manifest.files lists a file the layout does not define.",
    ));

    let b = new("missing-required-file", &hub.0);
    std::fs::remove_file(b.p("withheld.json")).unwrap();
    b.edit_manifest(|m| {
        m["files"].as_object_mut().unwrap().remove("withheld.json");
    });
    b.seal(FIXTURE_SEED);
    specs.push(bad(
        "missing-required-file",
        1,
        "missing_required_file",
        "§2.1",
        "withheld.json is absent from manifest.files.",
    ));

    let b = new("manifest-digest", &hub.0);
    b.edit_manifest(|m| m["digest"] = json!("0".repeat(64)));
    specs.push(bad(
        "manifest-digest",
        1,
        "manifest_digest_mismatch",
        "§3.3",
        "manifest.digest is not the digest of the manifest.",
    ));

    let b = new("file-digest", &hub.0);
    let mut bytes = std::fs::read(b.p("ledger/events.jsonl")).unwrap();
    bytes[10] ^= 0x01;
    std::fs::write(b.p("ledger/events.jsonl"), bytes).unwrap();
    specs.push(bad(
        "file-digest",
        1,
        "file_digest_mismatch",
        "§3.4",
        "One byte of ledger/events.jsonl changed after sealing.",
    ));

    let b = new("count-mismatch", &hub.0);
    b.edit_manifest(|m| m["counts"]["events"] = json!(13));
    b.seal(FIXTURE_SEED);
    specs.push(bad(
        "count-mismatch",
        1,
        "count_mismatch",
        "§3.5",
        "manifest.counts.events says 13; the ledger holds 14 rows.",
    ));

    let b = new("withheld-total", &hub.0);
    b.edit_json("withheld.json", |w| w["total"] = json!(6));
    b.remanifest();
    specs.push(bad(
        "withheld-total",
        1,
        "withheld_count_mismatch",
        "§3.5",
        "withheld.json total is not the sum of its classes.",
    ));

    let b = new("window", &hub.0);
    b.edit_manifest(|m| m["window"]["start"] = json!("2026-11-28T00:00:00Z"));
    b.seal(FIXTURE_SEED);
    specs.push(bad(
        "window",
        1,
        "manifest_window_mismatch",
        "§3.6",
        "manifest.window.start is not the first row's created_at.",
    ));

    // --- Checkpoint and signatures. ---------------------------------------
    let b = new("checkpoint-digest", &hub.0);
    b.edit_json("ledger/checkpoint.json", |f| f["checkpoint"]["signed_at"] = json!("2026-11-25T12:06:00Z"));
    b.remanifest();
    specs.push(bad(
        "checkpoint-digest",
        1,
        "checkpoint_digest_mismatch",
        "§4.2",
        "signed_at changed without recomputing the checkpoint digest.",
    ));

    let b = new("checkpoint-signature", &hub.0);
    b.edit_json("ledger/checkpoint.json", |f| {
        let d = f["digest"].as_str().unwrap().to_string();
        f["signature"] = json!(sign::digest(UNKNOWN_SEED, &d));
    });
    b.remanifest();
    specs.push(bad(
        "checkpoint-signature",
        1,
        "invalid_checkpoint_signature",
        "§4.3",
        "The checkpoint signature is by another key.",
    ));

    let b = new("manifest-signature", &hub.0);
    let d = read_json(&b.p("manifest.json"))["digest"].as_str().unwrap().to_string();
    std::fs::write(b.p("manifest.sig"), sign::digest(UNKNOWN_SEED, &d)).unwrap();
    specs.push(bad(
        "manifest-signature",
        1,
        "invalid_manifest_signature",
        "§4.3",
        "manifest.sig is by another key.",
    ));

    let b = new("unknown-key", &hub.0);
    b.edit_checkpoint(UNKNOWN_SEED, |cp| cp["key_id"] = json!(UNKNOWN_KEY_ID));
    b.refresh();
    b.seal(UNKNOWN_SEED);
    specs.push(bad(
        "unknown-key",
        2,
        "unknown_key",
        "§4.3",
        "A well-signed bundle under a key the trust file does not hold.",
    ));

    let mut s = bad(
        "key-revoked",
        2,
        "key_revoked",
        "§4.3",
        "valid-hub, with its signing key revoked by verifier trust.",
    );
    s.trust = Some("trust/revoked.json");
    copy_dir(&hub.0, &bundles.join("key-revoked"));
    specs.push(s);

    let b = new("unsigned-bundle", &hub.0);
    std::fs::remove_file(b.p("manifest.sig")).unwrap();
    specs.push(bad("unsigned-bundle", 2, "unsigned_bundle", "§4.3", "manifest.sig is missing."));

    let mut s = bad(
        "unanchored",
        2,
        "unanchored",
        "§4.3",
        "valid-hub verified with no trust at all: integrity only.",
    );
    s.trust = None;
    copy_dir(&hub.0, &bundles.join("unanchored"));
    specs.push(s);

    // --- Rows and the hash chain. -----------------------------------------
    let b = new("row-hash", &hub.0);
    b.edit_events(|ev| {
        let p = ev[2]["payload"].as_str().unwrap().replace("\"task_id\":42", "\"task_id\":43");
        ev[2]["payload"] = json!(p);
    });
    b.remanifest();
    specs.push(bad(
        "row-hash",
        1,
        "row_hash_mismatch",
        "§5.2",
        "seq 3's payload changed; its entry_hash no longer recomputes.",
    ));

    let b = new("hash-v-downgrade", &hub.0);
    let mut ev = b.events();
    ev[13]["hash_v"] = json!(1);
    ev[13]["entry_hash"] = json!(row_hash(&ev[13]));
    b.set_events(&ev);
    b.edit_checkpoint(FIXTURE_SEED, |cp| cp["hash"] = head(&ev));
    b.remanifest();
    specs.push(bad(
        "hash-v-downgrade",
        1,
        "hash_v_downgrade",
        "§5.3",
        "seq 14 is hashed under hash_v 1 after hash_v 2 rows.",
    ));

    let b = new("unsupported-hash-v", &hub.0);
    b.edit_events(|ev| ev[13]["hash_v"] = json!(3));
    b.remanifest();
    specs.push(bad("unsupported-hash-v", 1, "unsupported_hash_v", "§5.3", "seq 14 names hash_v 3."));

    let b = new("bad-stub", &hub.0);
    b.edit_events(|ev| stub(ev, true));
    b.edit_json("withheld.json", |w| {
        w["classes"]["free_text_payload"] = json!(1);
        w["total"] = json!(6);
    });
    b.edit_manifest(|m| m["counts"]["withheld_total"] = json!(6));
    b.remanifest();
    specs.push(bad(
        "bad-stub",
        1,
        "invalid_redacted_event",
        "§6.2",
        "A redacted stub that keeps its originator.",
    ));

    let b = new("dropped-event", &hub.0);
    b.edit_events(|ev| {
        ev.remove(2);
    });
    b.remanifest();
    specs.push(bad("dropped-event", 1, "sequence_gap", "§6.1", "seq 3 removed from a hub bundle."));

    let b = new("reordered", &hub.0);
    b.edit_events(|ev| ev.swap(1, 2));
    b.remanifest();
    specs.push(bad("reordered", 1, "sequence_out_of_order", "§6.1", "seq 2 and seq 3 swapped."));

    let b = new("duplicate-seq", &hub.0);
    b.edit_events(|ev| {
        let dup = ev[2].clone();
        ev.insert(3, dup);
    });
    b.remanifest();
    specs.push(bad("duplicate-seq", 1, "sequence_duplicate", "§6.1", "seq 3 appears twice."));

    let b = new("chain-broken", &hub.0);
    let mut ev = b.events();
    ev[4]["prev_hash"] = json!("a".repeat(64));
    rechain_from(&mut ev, 4);
    b.set_events(&ev);
    b.edit_checkpoint(FIXTURE_SEED, |cp| cp["hash"] = head(&ev));
    let resolved = ev[8]["entry_hash"].clone();
    b.edit_receipt(10, |r| r["ledger"]["hash"] = resolved);
    b.remanifest();
    specs.push(bad(
        "chain-broken",
        1,
        "chain_broken",
        "§6.1",
        "seq 5's prev_hash is not seq 4's entry_hash; every row rehashes and the checkpoint is re-signed.",
    ));

    let b = new("checkpoint-head", &hub.0);
    b.edit_checkpoint(FIXTURE_SEED, |cp| cp["seq"] = json!(15));
    b.remanifest();
    specs.push(bad(
        "checkpoint-head",
        1,
        "checkpoint_head_mismatch",
        "§6.1",
        "The checkpoint names seq 15; the bundle ends at seq 14.",
    ));

    let b = new("incremental-hub", &hub.0);
    let first_ulid = b.events()[0]["ulid"].clone();
    b.edit_events(|ev| {
        ev.remove(0);
    });
    let rows: Vec<Value> =
        read_jsonl(&b.p("evidence/rows.jsonl")).into_iter().filter(|r| r["id"] != first_ulid).collect();
    write_jsonl(&b.p("evidence/rows.jsonl"), &rows);
    b.remanifest();
    specs.push(bad(
        "incremental-hub",
        2,
        "missing_pinned_checkpoint",
        "§6.1",
        "A hub bundle from seq 2 with no pinned checkpoint at seq 1.",
    ));
    let mut s =
        ok("incremental-hub-pinned", "incremental-hub with the seq 1 checkpoint pinned in trust.", "§6.1");
    s.trust = Some("trust/pinned-seq1.json");
    copy_dir(&b.0, &bundles.join("incremental-hub-pinned"));
    specs.push(s);

    let mut s = bad(
        "shortened-range",
        1,
        "shortened_range",
        "§6.1",
        "valid-hub against a pinned checkpoint at seq 20.",
    );
    s.trust = Some("trust/pinned-seq20.json");
    copy_dir(&hub.0, &bundles.join("shortened-range"));
    specs.push(s);

    // --- Org bundles. -----------------------------------------------------
    let b = new("org-missing-row", &org.0);
    b.edit_events(|ev| {
        ev.remove(1);
    });
    b.remanifest();
    specs.push(bad("org-missing-row", 1, "sequence_gap", "§6.3", "org_seq 2 removed."));

    let b = new("org-chain-hash", &org.0);
    b.edit_checkpoint(FIXTURE_SEED, |cp| cp["org_chain_hash"] = json!(sha256_hex(b"other")));
    b.remanifest();
    specs.push(bad(
        "org-chain-hash",
        1,
        "org_chain_hash_mismatch",
        "§6.3",
        "The signed org_chain_hash is not the fold of the rows.",
    ));

    let b = new("org-row-count", &org.0);
    b.edit_checkpoint(FIXTURE_SEED, |cp| cp["org_row_count"] = json!(4));
    b.remanifest();
    specs.push(bad(
        "org-row-count",
        1,
        "org_row_count_mismatch",
        "§6.3",
        "The checkpoint claims 4 rows; the bundle covers 3.",
    ));

    let b = new("org-foreign-row", &org.0);
    let mut ev = b.events();
    ev[2]["org_id"] = json!("globex");
    ev[2]["entry_hash"] = json!(row_hash(&ev[2]));
    b.set_events(&ev);
    // The evidence row follows its event, so only the organization scope fails.
    let ulid = ev[2]["ulid"].clone();
    let rows: Vec<Value> = read_jsonl(&b.p("evidence/rows.jsonl"))
        .into_iter()
        .map(|mut r| {
            if r["id"] == ulid {
                r["org_id"] = json!("globex");
            }
            r
        })
        .collect();
    write_jsonl(&b.p("evidence/rows.jsonl"), &rows);
    let fold =
        ev.iter().fold(String::new(), |acc, e| org_chain_fold(&acc, e["entry_hash"].as_str().unwrap()));
    b.edit_checkpoint(FIXTURE_SEED, |cp| cp["org_chain_hash"] = json!(fold));
    b.remanifest();
    specs.push(bad(
        "org-foreign-row",
        1,
        "org_scope_violation",
        "§6.3",
        "An acme org bundle holds a globex row (rehashed, refolded, re-signed).",
    ));

    // --- Receipts. --------------------------------------------------------
    let b = new("receipt-id", &hub.0);
    b.edit_json("approvals/10.json", |r| r["receipt_id"] = json!("0".repeat(64)));
    b.remanifest();
    specs.push(bad(
        "receipt-id",
        1,
        "receipt_id_mismatch",
        "§8.2",
        "receipt_id is not the digest of the receipt.",
    ));

    let b = new("receipt-action-digest", &hub.0);
    b.edit_receipt(10, |r| r["action_digest"] = json!("f".repeat(64)));
    b.remanifest();
    specs.push(bad(
        "receipt-action-digest",
        1,
        "receipt_action_digest_mismatch",
        "§8.3",
        "action_digest disagrees with the resolved event.",
    ));

    let b = new("receipt-ledger-hash", &hub.0);
    b.edit_receipt(10, |r| r["ledger"]["hash"] = json!("0".repeat(64)));
    b.remanifest();
    specs.push(bad(
        "receipt-ledger-hash",
        1,
        "cross_link_hash_mismatch",
        "§8.3",
        "The receipt's ledger hash names no row.",
    ));

    let b = new("receipt-decision", &hub.0);
    b.edit_receipt(10, |r| r["decision"] = json!("denied"));
    b.remanifest();
    specs.push(bad(
        "receipt-decision",
        1,
        "receipt_event_mismatch",
        "§8.3",
        "The receipt says denied; the event says approve.",
    ));

    let b = new("receipt-missing", &hub.0);
    std::fs::remove_dir_all(b.p("approvals")).unwrap();
    b.edit_manifest(|m| {
        m["files"].as_object_mut().unwrap().remove("approvals/10.json");
    });
    b.remanifest();
    specs.push(bad(
        "receipt-missing",
        1,
        "cross_link_missing_receipt",
        "§8.4",
        "A resolved approval in clear with no receipt.",
    ));

    let b = new("receipt-format-mismatch", &hub.0);
    b.edit_manifest(|m| m["format"] = json!("ua.evidence.bundle.v1"));
    b.seal(FIXTURE_SEED);
    specs.push(bad(
        "receipt-format-mismatch",
        1,
        "receipt_format_mismatch",
        "§8.5",
        "A v1 bundle whose receipt carries v2 fields.",
    ));

    let b = new("receipt-pair-source", &hub.0);
    b.edit_receipt(10, |r| r["requester_pair_source"] = json!("ledger"));
    b.remanifest();
    specs.push(bad(
        "receipt-pair-source",
        1,
        "receipt_event_mismatch",
        "§8.5",
        "requester_pair_source says ledger while the requested event is in the bundle.",
    ));

    let b = new("receipt-resolver-is-requester", &hub.0);
    b.edit_receipt(10, |r| r["resolver_is_requester"] = json!(true));
    b.remanifest();
    specs.push(bad(
        "receipt-resolver-is-requester",
        1,
        "receipt_event_mismatch",
        "§8.6",
        "resolver_is_requester is true; the labels differ.",
    ));

    let b = new("sod-self-approval", &hub.0);
    let mut ev = b.events();
    let p = ev[4]["payload"]
        .as_str()
        .unwrap()
        .replace("\"requested_by\":\"builder-1\"", "\"requested_by\":\"operator\"");
    ev[4]["payload"] = json!(p);
    rechain_from(&mut ev, 4);
    b.set_events(&ev);
    b.edit_checkpoint(FIXTURE_SEED, |cp| cp["hash"] = head(&ev));
    let resolved = ev[8]["entry_hash"].clone();
    b.edit_receipt(10, |r| {
        r["ledger"]["hash"] = resolved;
        r["requester"]["label"] = json!("operator");
        r["resolver_is_requester"] = json!(true);
    });
    b.remanifest();
    specs.push(bad(
        "sod-self-approval",
        1,
        "receipt_sod_violation",
        "§8.7",
        "The operator approved its own request; everything else is consistent.",
    ));

    // --- Anchors. ---------------------------------------------------------
    let digest = hub.checkpoint_digest();
    let b = new("anchor-commit-mismatch", &hub.0);
    b.attach_anchor(&sign::commit(GIT_SEED, &digest), Some(&"1".repeat(40)));
    specs.push(bad(
        "anchor-commit-mismatch",
        1,
        "anchor_commit_mismatch",
        "§7.2",
        "manifest.anchor.commit is not the id of anchor/commit.",
    ));

    let b = new("anchor-bad-signature", &hub.0);
    let tampered = String::from_utf8(sign::commit(GIT_SEED, &digest))
        .unwrap()
        .replace("Evidence anchor\n", "Evidence anchor (edited)\n")
        .into_bytes();
    b.attach_anchor(&tampered, None);
    specs.push(bad(
        "anchor-bad-signature",
        1,
        "anchor_signature_invalid",
        "§7.3",
        "The commit message changed after signing.",
    ));

    let b = new("anchor-not-bound", &hub.0);
    b.attach_anchor(&sign::commit(GIT_SEED, &"0".repeat(64)), None);
    specs.push(bad(
        "anchor-not-bound",
        1,
        "anchor_not_bound",
        "§7.4",
        "A well-signed commit naming another checkpoint digest.",
    ));

    let b = new("anchor-key-mismatch", &hub.0);
    b.attach_anchor(&sign::commit(OTHER_GIT_SEED, &digest), None);
    specs.push(bad(
        "anchor-key-mismatch",
        1,
        "anchor_key_mismatch",
        "§7.5",
        "A well-formed anchor signed by a git key nobody pinned.",
    ));

    let b = new("anchor-unknown-class", &hub.0);
    b.edit_manifest(|m| m["anchor"] = json!({ "class": "rfc3161_token", "token_sha256": "0".repeat(64) }));
    b.seal(FIXTURE_SEED);
    specs.push(bad(
        "anchor-unknown-class",
        2,
        "unknown_anchor_class",
        "§7.1",
        "An anchor class this verifier does not know.",
    ));

    let mut s = bad(
        "anchor-key-not-pinned",
        2,
        "anchor_key_not_pinned",
        "§7.5",
        "valid-hub-anchored verified with no git anchor key pinned.",
    );
    s.trust = Some("trust/no-git-key.json");
    copy_dir(&anchored.0, &bundles.join("anchor-key-not-pinned"));
    specs.push(s);

    // --- Review follow-ups: approval rows, defaulted members, parse paths. --
    let b = new("resolved-payload-not-json", &hub.0);
    let mut ev = b.events();
    assert_eq!(ev[8]["channel"], "agent.approval.resolved");
    ev[8]["payload"] = json!("not json");
    rechain_from(&mut ev, 8);
    b.set_events(&ev);
    b.edit_checkpoint(FIXTURE_SEED, |cp| cp["hash"] = head(&ev));
    let resolved = ev[8]["entry_hash"].clone();
    b.edit_receipt(10, |r| r["ledger"]["hash"] = resolved);
    b.remanifest();
    specs.push(bad(
        "resolved-payload-not-json",
        1,
        "invalid_approval_payload",
        "§8.3",
        "A hash-verified agent.approval.resolved row whose payload is not JSON; it must not be skipped.",
    ));

    let b = new("resolved-no-approval-id", &hub.0);
    let mut ev = b.events();
    let p = ev[8]["payload"].as_str().unwrap().replace("\"approval_id\":10,", "");
    ev[8]["payload"] = json!(p);
    rechain_from(&mut ev, 8);
    b.set_events(&ev);
    // The evidence row follows its event, so only the approval rule fails.
    let ulid = ev[8]["ulid"].clone();
    let rows: Vec<Value> = read_jsonl(&b.p("evidence/rows.jsonl"))
        .into_iter()
        .map(|mut r| {
            if r["id"] == ulid {
                r["approval_id"] = Value::Null;
            }
            r
        })
        .collect();
    write_jsonl(&b.p("evidence/rows.jsonl"), &rows);
    b.edit_checkpoint(FIXTURE_SEED, |cp| cp["hash"] = head(&ev));
    let resolved = ev[8]["entry_hash"].clone();
    b.edit_receipt(10, |r| r["ledger"]["hash"] = resolved);
    b.remanifest();
    specs.push(bad(
        "resolved-no-approval-id",
        1,
        "cross_link_missing_receipt",
        "§8.3",
        "A hash-verified agent.approval.resolved row that names no approval_id.",
    ));

    let b = new("valid-hub-redacted-events-absent", &hub.0);
    b.edit_manifest(|m| {
        m["counts"].as_object_mut().unwrap().remove("redacted_events");
    });
    b.seal(FIXTURE_SEED);
    specs.push(ok(
        "valid-hub-redacted-events-absent",
        "valid-hub with counts.redacted_events omitted; the digest still covers it as 0.",
        "§3.3",
    ));

    let b = new("invalid-event-json", &hub.0);
    let text = std::fs::read_to_string(b.p("ledger/events.jsonl")).unwrap();
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    lines[2] = lines[2].replacen(
        "{\"causal_parent_id\":null,",
        "{\"causal_parent_id\":null,\"causal_parent_id\":null,",
        1,
    );
    std::fs::write(b.p("ledger/events.jsonl"), format!("{}\n", lines.join("\n"))).unwrap();
    b.remanifest();
    specs.push(bad(
        "invalid-event-json",
        1,
        "invalid_event_json",
        "§1.4",
        "A ledger row with a duplicate key.",
    ));

    let b = new("invalid-checkpoint", &hub.0);
    b.edit_json("ledger/checkpoint.json", |f| f["extra"] = json!(1));
    b.remanifest();
    specs.push(bad(
        "invalid-checkpoint",
        1,
        "invalid_checkpoint",
        "§2.2",
        "ledger/checkpoint.json carries an unknown member.",
    ));

    let b = new("invalid-policy-revisions", &hub.0);
    b.edit_json("policy/revisions.json", |r| {
        r[0].as_object_mut().unwrap().remove("sod_tools");
    });
    b.remanifest();
    specs.push(bad(
        "invalid-policy-revisions",
        1,
        "invalid_policy_revisions",
        "§2.2",
        "A policy revision without its required sod_tools.",
    ));

    let b = new("invalid-receipt-json", &hub.0);
    b.edit_json("approvals/10.json", |r| r["extra"] = json!(1));
    b.remanifest();
    specs.push(bad(
        "invalid-receipt-json",
        1,
        "invalid_receipt_json",
        "§8.1",
        "A receipt with an unknown member.",
    ));

    let b = new("unhashed-row-after-hashed", &hub.0);
    b.edit_events(|ev| ev[4]["entry_hash"] = Value::Null);
    b.remanifest();
    specs.push(bad(
        "unhashed-row-after-hashed",
        1,
        "unhashed_row_after_hashed",
        "§5.4",
        "seq 5 has no entry_hash after hashed rows.",
    ));

    let b = new("cross-link-missing-event", &hub.0);
    std::fs::copy(b.p("approvals/10.json"), b.p("approvals/11.json")).unwrap();
    b.edit_receipt(11, |r| r["approval_id"] = json!(11));
    b.remanifest();
    specs.push(bad(
        "cross-link-missing-event",
        1,
        "cross_link_missing_event",
        "§8.3",
        "A receipt for approval 11, which no resolved event names.",
    ));

    let b = new("receipt-resolver-not-human", &hub.0);
    b.edit_receipt(10, |r| r["resolver"]["kind"] = json!("agent"));
    b.remanifest();
    specs.push(bad(
        "receipt-resolver-not-human",
        1,
        "receipt_resolver_not_human",
        "§8.3",
        "An approve resolved by an agent.",
    ));

    let b = new("receipt-label-placeholder", &hub.0);
    b.edit_receipt(10, |r| r["resolver"]["label"] = json!("[redacted-label]"));
    b.remanifest();
    specs.push(bad(
        "receipt-label-placeholder",
        1,
        "receipt_label_placeholder",
        "§8.3",
        "A default-organization receipt with a placeholder label.",
    ));

    let b = new("manifest-checkpoint-mismatch", &org.0);
    b.edit_manifest(|m| m["org_id"] = json!("globex"));
    b.seal(FIXTURE_SEED);
    specs.push(bad(
        "manifest-checkpoint-mismatch",
        1,
        "manifest_checkpoint_mismatch",
        "§4.1",
        "The manifest names organization globex; the checkpoint names acme.",
    ));

    let mut s = bad(
        "pinned-checkpoint-mismatch",
        1,
        "pinned_checkpoint_mismatch",
        "§6.1",
        "valid-hub against a pin at seq 5 with another hash.",
    );
    s.trust = Some("trust/pinned-seq5-wrong.json");
    copy_dir(&hub.0, &bundles.join("pinned-checkpoint-mismatch"));
    specs.push(s);

    let b = new("unsigned-checkpoint", &hub.0);
    b.edit_json("ledger/checkpoint.json", |f| f["signature"] = Value::Null);
    b.remanifest();
    specs.push(bad(
        "unsigned-checkpoint",
        2,
        "unsigned_checkpoint",
        "§4.3",
        "The checkpoint carries no signature.",
    ));

    // --- Per-org approval events (Case B & Case C, #3106). ----------------
    let acme_digest = "18fc3872525029ddfcf8d132af046e892da2b6b2d17f676c71bf3be581e34906";
    let acme_policy_digest = "9334343608ff31928fa3ebff381aa17dd9ff1cb857c4b6cd2c1ba1beec08afdf";
    let fold_org = |ev: &[Value]| -> String {
        if ev.is_empty() {
            return ua_verify::canonical::sha256_hex(b"");
        }
        let mut h = String::new();
        for e in ev {
            h = org_chain_fold(&h, e["entry_hash"].as_str().unwrap());
        }
        h
    };
    let make_acme_event =
        |org_seq: i64, prev: &str, ulid: &str, ts: &str, ch: &str, orig: &str, payload: &Value| {
            let mut e = json!({
                "causal_parent_id": Value::Null,
                "channel": ch,
                "created_at": ts,
                "dedupe_key": Value::Null,
                "entry_hash": "",
                "episode_id": Value::Null,
                "hash_v": 2,
                "org_id": "acme",
                "org_seq": org_seq,
                "originator": orig,
                "payload": String::from_utf8(to_canonical_bytes(payload).unwrap()).unwrap(),
                "prev_hash": prev,
                "ulid": ulid,
            });
            e["entry_hash"] = json!(row_hash(&e));
            e
        };
    let make_acme_receipt = |resolved_org_seq: i64, resolved_hash: &str, extra: Value| -> Value {
        let mut r = json!({
            "action_digest": acme_digest,
            "approval_id": 1,
            "attempt": Value::Null,
            "covers": [],
            "decided_at": "2026-11-29T12:29:06Z",
            "decision": "approved",
            "expires_at": Value::Null,
            "ledger": { "hash": resolved_hash, "org_seq": resolved_org_seq },
            "org_id": "acme",
            "policy_digest": acme_policy_digest,
            "policy_revision": 1,
            "receipt_id": "",
            "request_digest": "dbf40f3ec80cccb7936103a13b09f5fd3945596d8f1c9823ca11ad9fda8f0c19",
            "requester": { "kind": "agent", "label": "acme-bot" },
            "resolver": { "kind": "human", "label": "acme-approver", "transport": "ui" },
            "resolver_is_requester": false,
            "resolver_pair": { "id": "usr-acme-1", "kind": "user" },
            "run_id": Value::Null,
            "tool": "task_add",
        });
        for (k, v) in extra.as_object().unwrap() {
            r[k] = v.clone();
        }
        let rec: Receipt = serde_json::from_value(r.clone()).unwrap();
        r["receipt_id"] = json!(rec.compute_receipt_id().unwrap());
        r
    };
    let acme_req_payload = json!({
        "approval_id": 21,
        "payload_sha256": acme_digest,
        "requested_by": "acme-bot",
        "requested_by_id": "ag-acme-1",
        "requested_by_kind": "agent",
        "tool": "task_add",
    });
    let acme_res_payload = json!({
        "approval_id": 21,
        "decision": "approve",
        "payload_sha256": acme_digest,
        "resolved_by": "acme-approver",
        "resolved_by_id": "usr-acme-1",
        "resolved_by_kind": "user",
        "resolver_is_requester": false,
        "tool": "task_add",
        "transport": "ui",
    });

    // Case C: migrated non-default org bundle with full approval receipt.
    let org_approval = new("valid-org-approval", &org.0);
    let mut ev = org_approval.events();
    let prev3 = ev.last().unwrap()["entry_hash"].as_str().unwrap().to_string();
    let req_ev = make_acme_event(
        4,
        &prev3,
        "01M8KMFHD2ACMEAPPROVALREQ1",
        "2026-11-29T12:29:05+00:00",
        "agent.approval.requested",
        "acme-bot",
        &acme_req_payload,
    );
    let prev4 = req_ev["entry_hash"].as_str().unwrap().to_string();
    let res_ev = make_acme_event(
        5,
        &prev4,
        "01M8KMFHD2ACMEAPPROVALRES1",
        "2026-11-29T12:29:06+00:00",
        "agent.approval.resolved",
        "acme-approver",
        &acme_res_payload,
    );
    let res_hash = res_ev["entry_hash"].as_str().unwrap().to_string();
    ev.push(req_ev);
    ev.push(res_ev);
    org_approval.set_events(&ev);
    let chain = fold_org(&ev);
    org_approval.edit_checkpoint(FIXTURE_SEED, |cp| {
        cp["org_row_count"] = json!(ev.len());
        cp["org_chain_hash"] = json!(chain);
        cp["global_head_hash"] = json!(res_hash);
    });
    let mut rows = read_jsonl(&org_approval.p("evidence/rows.jsonl"));
    rows.push(json!({
        "approval_id": 1,
        "attempt": Value::Null,
        "created_at": "2026-11-29T12:29:05Z",
        "id": "01M8KMFHD2ACMEAPPROVALREQ1",
        "kind": "agent.approval.requested",
        "labels": ["agent.approval.requested"],
        "org_id": "acme",
        "policy_revision": 1,
        "run_id": Value::Null,
        "task_id": Value::Null,
    }));
    rows.push(json!({
        "approval_id": 1,
        "attempt": Value::Null,
        "created_at": "2026-11-29T12:29:06Z",
        "id": "01M8KMFHD2ACMEAPPROVALRES1",
        "kind": "agent.approval.resolved",
        "labels": ["agent.approval.resolved"],
        "org_id": "acme",
        "policy_revision": 1,
        "run_id": Value::Null,
        "task_id": Value::Null,
    }));
    write_jsonl(&org_approval.p("evidence/rows.jsonl"), &rows);
    std::fs::create_dir_all(org_approval.p("approvals")).unwrap();
    write_json(
        &org_approval.p("approvals/1.json"),
        &make_acme_receipt(
            5,
            &res_hash,
            json!({
                "requested_id_source": "approval_id",
                "requester_pair": { "id": "ag-acme-1", "kind": "agent" },
                "requester_pair_source": "bundle",
                "resolver_is_requester_source": "pair",
            }),
        ),
    );
    org_approval.remanifest();
    specs.push(ok(
        "valid-org-approval",
        "Case C: non-default org bundle with a migrated approval receipt carrying verified pairs and org_seq.",
        "§8.5",
    ));

    // Case B: split-transition non-default org bundle (requested in default, resolved in acme).
    let org_legacy = new("valid-org-legacy-default", &org.0);
    let mut ev = org_legacy.events();
    let prev3 = ev.last().unwrap()["entry_hash"].as_str().unwrap().to_string();
    let res_ev = make_acme_event(
        4,
        &prev3,
        "01M8KMFHD2ACMEAPPROVALRES2",
        "2026-11-29T12:29:06+00:00",
        "agent.approval.resolved",
        "acme-approver",
        &acme_res_payload,
    );
    let res_hash = res_ev["entry_hash"].as_str().unwrap().to_string();
    ev.push(res_ev);
    org_legacy.set_events(&ev);
    let chain = fold_org(&ev);
    org_legacy.edit_checkpoint(FIXTURE_SEED, |cp| {
        cp["org_row_count"] = json!(ev.len());
        cp["org_chain_hash"] = json!(chain);
        cp["global_head_hash"] = json!(res_hash);
    });
    let mut rows = read_jsonl(&org_legacy.p("evidence/rows.jsonl"));
    rows.push(json!({
        "approval_id": 1,
        "attempt": Value::Null,
        "created_at": "2026-11-29T12:29:06Z",
        "id": "01M8KMFHD2ACMEAPPROVALRES2",
        "kind": "agent.approval.resolved",
        "labels": ["agent.approval.resolved"],
        "org_id": "acme",
        "policy_revision": 1,
        "run_id": Value::Null,
        "task_id": Value::Null,
    }));
    write_jsonl(&org_legacy.p("evidence/rows.jsonl"), &rows);
    org_legacy.edit_json("withheld.json", |w| {
        w["classes"]["approvals_in_default_ledger"] = json!(1);
        w["total"] = json!(w["total"].as_u64().unwrap() + 1);
    });
    org_legacy.edit_manifest(|m| {
        m["counts"]["withheld_total"] = json!(m["counts"]["withheld_total"].as_u64().unwrap() + 1);
    });
    std::fs::create_dir_all(org_legacy.p("approvals")).unwrap();
    write_json(
        &org_legacy.p("approvals/1.json"),
        &make_acme_receipt(
            4,
            &res_hash,
            json!({
                "requester_pair_source": "legacy_default",
                "resolver_is_requester_source": "label",
            }),
        ),
    );
    org_legacy.remanifest();
    specs.push(ok(
        "valid-org-legacy-default",
        "Case B: non-default org bundle with a split-transition legacy_default receipt bounded by approvals_in_default_ledger.",
        "§8.5",
    ));

    // Negative Case B: legacy_default receipt count exceeds approvals_in_default_ledger.
    let b = new("receipt-legacy-default-excess", &org_legacy.0);
    b.edit_json("withheld.json", |w| {
        w["classes"].as_object_mut().unwrap().remove("approvals_in_default_ledger");
        w["total"] = json!(w["total"].as_u64().unwrap() - 1);
    });
    b.edit_manifest(|m| {
        m["counts"]["withheld_total"] = json!(m["counts"]["withheld_total"].as_u64().unwrap() - 1);
    });
    b.remanifest();
    specs.push(bad(
        "receipt-legacy-default-excess",
        1,
        "receipt_event_mismatch",
        "§8.5",
        "A legacy_default receipt exceeds withheld.classes[approvals_in_default_ledger] (0).",
    ));

    // Negative Case B: legacy_default used in a hub bundle.
    let b = new("receipt-legacy-default-in-hub", &hub.0);
    b.edit_receipt(10, |r| {
        let obj = r.as_object_mut().unwrap();
        obj.remove("requester_pair");
        obj.remove("requester_pair_ref");
        obj.remove("requested_id_source");
        obj.insert("requester_pair_source".into(), json!("legacy_default"));
    });
    b.remanifest();
    specs.push(bad(
        "receipt-legacy-default-in-hub",
        1,
        "receipt_event_mismatch",
        "§8.5",
        "requester_pair_source legacy_default is rejected in a hub bundle.",
    ));

    // Negative Case C: non-default org receipt omits requester_pair_source even when approvals_in_default_ledger = 1.
    let b = new("receipt-org-missing-pair-source", &org_legacy.0);
    b.edit_receipt(1, |r| {
        r.as_object_mut().unwrap().remove("requester_pair_source");
    });
    b.remanifest();
    specs.push(bad(
        "receipt-org-missing-pair-source",
        1,
        "receipt_event_mismatch",
        "§8.5",
        "A non-default org receipt omits requester_pair_source even though approvals_in_default_ledger is 1.",
    ));

    // -----------------------------------------------------------------------
    // Format v3 (`ua.evidence.bundle.v3`) and `computations/definitions.json`.
    // -----------------------------------------------------------------------
    let upgrade_to_v3 = |b: &B, defs_bytes: &[u8], count: Option<usize>| {
        std::fs::create_dir_all(b.p("computations")).unwrap();
        std::fs::write(b.p("computations/definitions.json"), defs_bytes).unwrap();
        b.edit_manifest(|m| {
            m["format"] = json!("ua.evidence.bundle.v3");
            m["files"]["computations/definitions.json"] = json!(sha256_hex(defs_bytes));
            match count {
                Some(n) => m["counts"]["computation_definitions"] = json!(n),
                None => {
                    m["counts"].as_object_mut().unwrap().remove("computation_definitions");
                }
            }
        });
        b.seal(FIXTURE_SEED);
    };

    let hub_v3 = new("valid-hub-v3", &hub.0);
    upgrade_to_v3(&hub_v3, b"[]", Some(0));
    specs.push(ok(
        "valid-hub-v3",
        "Valid hub bundle in format ua.evidence.bundle.v3 with an empty computations/definitions.json.",
        "§3.2",
    ));

    let org_v3 = new("valid-org-v3", &org.0);
    upgrade_to_v3(&org_v3, b"[]", Some(0));
    specs.push(ok(
        "valid-org-v3",
        "Valid organization bundle in format ua.evidence.bundle.v3 with an empty computations/definitions.json.",
        "§3.2",
    ));

    let hub_v3_def = new("valid-hub-v3-definition", &hub.0);
    let canon_def = r#"{"dataset":"tasks","measure":{"agg":"count"},"name":"tasks_by_status"}"#;
    let canon_sha = sha256_hex(canon_def.as_bytes());
    let defs_valid = to_canonical_bytes(&json!([
        {
            "semantic_model": "ua_core_ops",
            "semantic_model_version": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
            "metric": "tasks_by_status",
            "computation_sha256": canon_sha,
            "definition_canonical_json": canon_def,
        },
        {
            "org_id": "default",
            "semantic_model": "custom_ops",
            "semantic_model_version": "sha256:0000000000000000000000000000000000000000000000000000000000000002",
            "metric": "filtered_tasks",
            "computation_sha256": "0000000000000000000000000000000000000000000000000000000000000003",
            "unavailable_reason": "withheld_by_egress",
        },
    ]))
    .unwrap();
    upgrade_to_v3(&hub_v3_def, &defs_valid, Some(2));
    specs.push(ok(
        "valid-hub-v3-definition",
        "Valid hub v3 bundle with a canonical definition entry and an unavailable withheld_by_egress entry omitting published_by_pair.",
        "§3.1",
    ));

    let b = new("v3-missing-definitions-file", &hub_v3.0);
    std::fs::remove_file(b.p("computations/definitions.json")).unwrap();
    let _ = std::fs::remove_dir(b.p("computations"));
    b.edit_manifest(|m| {
        m["files"].as_object_mut().unwrap().remove("computations/definitions.json");
    });
    b.seal(FIXTURE_SEED);
    specs.push(bad(
        "v3-missing-definitions-file",
        1,
        "missing_required_file",
        "§2.1",
        "A format v3 bundle omits the required computations/definitions.json file.",
    ));

    let b = new("v3-missing-definitions-count", &hub_v3.0);
    b.edit_manifest(|m| {
        m["counts"].as_object_mut().unwrap().remove("computation_definitions");
    });
    b.seal(FIXTURE_SEED);
    specs.push(bad(
        "v3-missing-definitions-count",
        1,
        "count_mismatch",
        "§3.5",
        "A format v3 manifest omits counts.computation_definitions.",
    ));

    let b = new("v3-definitions-count-mismatch", &hub_v3.0);
    b.edit_manifest(|m| {
        m["counts"]["computation_definitions"] = json!(1);
    });
    b.seal(FIXTURE_SEED);
    specs.push(bad(
        "v3-definitions-count-mismatch",
        1,
        "count_mismatch",
        "§3.5",
        "Manifest counts.computation_definitions (1) disagrees with computations/definitions.json length (0).",
    ));

    let b = new("v2-unexpected-definitions-file", &hub.0);
    std::fs::create_dir_all(b.p("computations")).unwrap();
    std::fs::write(b.p("computations/definitions.json"), b"[]").unwrap();
    b.edit_manifest(|m| {
        m["files"]["computations/definitions.json"] = json!(sha256_hex(b"[]"));
    });
    b.seal(FIXTURE_SEED);
    specs.push(bad(
        "v2-unexpected-definitions-file",
        1,
        "unexpected_bundle_file",
        "§2.1",
        "A format v2 bundle carries computations/definitions.json, which is only allowed in format v3.",
    ));

    let b = new("v2-unexpected-definitions-count", &hub.0);
    b.edit_manifest(|m| {
        m["counts"]["computation_definitions"] = json!(0);
    });
    b.seal(FIXTURE_SEED);
    specs.push(bad(
        "v2-unexpected-definitions-count",
        1,
        "count_mismatch",
        "§3.5",
        "A format v2 manifest carries counts.computation_definitions, which is only valid in format v3.",
    ));

    let b = new("v3-definitions-malformed-json", &hub_v3.0);
    let malformed = b"{not-valid-json";
    std::fs::write(b.p("computations/definitions.json"), malformed).unwrap();
    b.edit_manifest(|m| {
        m["files"]["computations/definitions.json"] = json!(sha256_hex(malformed));
    });
    b.seal(FIXTURE_SEED);
    specs.push(bad(
        "v3-definitions-malformed-json",
        1,
        "invalid_computation_definitions",
        "§9.1",
        "computations/definitions.json in a v3 bundle is not valid strict JSON.",
    ));

    let b = new("v3-unavailable-published-by-pair", &hub_v3.0);
    let bad_defs = to_canonical_bytes(&json!([
        {
            "org_id": "default",
            "semantic_model": "custom_ops",
            "semantic_model_version": "sha256:0000000000000000000000000000000000000000000000000000000000000002",
            "metric": "filtered_tasks",
            "computation_sha256": "0000000000000000000000000000000000000000000000000000000000000003",
            "published_by_pair": { "kind": "user", "id": "usr-fixture-1" },
            "unavailable_reason": "withheld_by_egress",
        },
    ]))
    .unwrap();
    upgrade_to_v3(&b, &bad_defs, Some(1));
    specs.push(bad(
        "v3-unavailable-published-by-pair",
        1,
        "invalid_computation_definitions",
        "§3.1",
        "An unavailable computation definition entry (unavailable_reason set) retains published_by_pair.",
    ));

    let vectors: Vec<Value> = specs
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "description": s.description,
                "rule": s.rule,
                "trust": s.trust,
                "exit": s.exit,
                "reason": s.reason,
            })
        })
        .collect();
    write_json_pretty(
        &root.join("expected.json"),
        &json!({ "spec_version": ua_verify::SPEC_VERSION, "vectors": vectors }),
    );
}

fn write_json_pretty(p: &Path, v: &Value) {
    let mut s = serde_json::to_string_pretty(v).unwrap();
    s.push('\n');
    std::fs::write(p, s).unwrap();
}

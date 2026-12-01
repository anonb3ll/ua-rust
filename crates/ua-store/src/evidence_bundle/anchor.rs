//! S6: the external anchor (`docs/evidence-export.md`, "S6: the git anchor").
//!
//! A bundle may carry one anchor: a git commit, signed with an SSH Ed25519
//! key (git's `gpg.format = ssh`), in a repository the organization controls.
//! The commit binds the checkpoint by a message trailer
//! (`UA-Evidence-Checkpoint: <checkpoint digest>`), and the raw commit object
//! travels in the bundle as `anchor/commit`, so a verifier that has never seen
//! the repository can recompute the commit id, check the signature against a
//! pinned key and read the committer time.
//!
//! What the anchor proves is narrow, and the verdict says so: the holder of
//! the pinned git key signed a commit naming this checkpoint, and asserted the
//! committer time in it. The key holder writes that time, so it is not
//! independent evidence that the bundle existed before it. That comes only
//! from the commit having been published where third parties observed it (a
//! pushed repository), which an offline verifier cannot see, any more than it
//! can see where the recorded ref points.
//!
//! Only class [`ANCHOR_CLASS_GIT_COMMIT_SSH`] with SHA-1 object ids and SSH
//! `ssh-ed25519` signatures is implemented. Any other anchor class, object
//! format, signature kind or key type is "cannot verify" (exit 2), never a
//! pass. RFC 3161 timestamp tokens are not implemented (decided 2026-11-22);
//! the manifest's `anchor.class` keeps room for one.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

use super::egress::find_forbidden_in_text;

/// The one implemented anchor class: an SSH-signed git commit.
pub const ANCHOR_CLASS_GIT_COMMIT_SSH: &str = "git_commit_ssh";
/// The one implemented git object format.
pub const ANCHOR_OBJECT_FORMAT_SHA1: &str = "sha1";
/// Bundle path of the raw commit object.
pub const ANCHOR_COMMIT_FILE: &str = "anchor/commit";
/// Commit message trailer that binds the commit to a checkpoint digest.
pub const ANCHOR_TRAILER: &str = "UA-Evidence-Checkpoint";
/// The SSHSIG namespace git signs commits under.
pub const SSHSIG_NAMESPACE_GIT: &str = "git";
/// Largest anchor commit object accepted (a commit is a few KiB).
pub const MAX_ANCHOR_COMMIT_BYTES: usize = 64 * 1024;
/// Longest ref name accepted.
const MAX_REF_LEN: usize = 255;

const SSHSIG_MAGIC: &[u8] = b"SSHSIG";
const SSH_ED25519: &str = "ssh-ed25519";
const SSH_SIG_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const SSH_SIG_END: &str = "-----END SSH SIGNATURE-----";
/// ssh-keygen wraps SSHSIG armor at 70 columns.
const SSHSIG_LINE_LEN: usize = 70;

/// `manifest.anchor` for class [`ANCHOR_CLASS_GIT_COMMIT_SSH`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitCommitAnchor {
    pub class: String,
    /// Lowercase hex object id of the commit (`git rev-parse <ref>`).
    pub commit: String,
    /// Git object format of the anchor repository; only `sha1`.
    pub object_format: String,
    /// The ref the exporter resolved. Recorded on the exporter's word: an
    /// offline verifier cannot see where a ref points.
    #[serde(rename = "ref")]
    pub ref_name: String,
}

/// Why an anchor did not verify. `Refuse` is exit 1, `CannotVerify` exit 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorFailure {
    Refuse(&'static str, String),
    CannotVerify(&'static str, String),
}

impl AnchorFailure {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Refuse(r, _) | Self::CannotVerify(r, _) => r,
        }
    }

    pub fn detail(&self) -> &str {
        match self {
            Self::Refuse(_, d) | Self::CannotVerify(_, d) => d,
        }
    }
}

fn refuse(reason: &'static str, detail: impl Into<String>) -> AnchorFailure {
    AnchorFailure::Refuse(reason, detail.into())
}

fn cannot(reason: &'static str, detail: impl Into<String>) -> AnchorFailure {
    AnchorFailure::CannotVerify(reason, detail.into())
}

/// The class named by a manifest's `anchor` object. Anything that is not an
/// object with a string `class` is malformed (a refusal, not an unknown class).
pub fn anchor_class(anchor: &Value) -> Result<&str, AnchorFailure> {
    anchor
        .as_object()
        .and_then(|o| o.get("class"))
        .and_then(Value::as_str)
        .ok_or_else(|| refuse("invalid_anchor", "manifest.anchor must be an object with a string class"))
}

/// Parse a manifest's `anchor` object: an unknown class is `CannotVerify`
/// (`unknown_anchor_class`), a known class with any other shape is a refusal.
pub fn parse_manifest_anchor(anchor: &Value) -> Result<GitCommitAnchor, AnchorFailure> {
    let class = anchor_class(anchor)?;
    if class != ANCHOR_CLASS_GIT_COMMIT_SSH {
        return Err(cannot(
            "unknown_anchor_class",
            format!(
                "manifest.anchor.class {class:?} is not one this verifier knows (only \
                 {ANCHOR_CLASS_GIT_COMMIT_SSH:?}); an unknown anchor never verifies"
            ),
        ));
    }
    serde_json::from_value::<GitCommitAnchor>(anchor.clone())
        .map_err(|e| refuse("invalid_anchor", format!("manifest.anchor: {e}")))
}

/// The git object id of a commit object's raw bytes (SHA-1 object format).
pub fn git_commit_id_sha1(commit: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(format!("commit {}\0", commit.len()).as_bytes());
    h.update(commit);
    hex::encode(h.finalize())
}

/// A parsed commit object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCommit {
    /// The commit bytes without the `gpgsig` header: what git signed.
    pub signed_payload: Vec<u8>,
    /// The `gpgsig` header's value, continuation lines joined with `\n`.
    pub signature_armor: Option<String>,
    /// Committer time, seconds since the Unix epoch.
    pub committer_epoch: i64,
    /// Committer time zone as written (`+hhmm` / `-hhmm`).
    pub committer_tz: String,
    /// The commit message (everything after the blank line).
    pub message: String,
}

fn is_hex_id(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parse a raw SHA-1 commit object strictly: `tree`, optional `parent`s,
/// `author`, `committer`, then other headers; at most one `gpgsig`; no
/// `gpgsig-sha256` (a SHA-256 or dual-format signature this verifier does
/// not check); UTF-8 throughout.
pub fn parse_commit(bytes: &[u8]) -> Result<ParsedCommit, AnchorFailure> {
    let bad = |d: &str| refuse("invalid_anchor_commit", d.to_string());
    if bytes.len() > MAX_ANCHOR_COMMIT_BYTES {
        return Err(bad("anchor commit object is larger than 64 KiB"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| bad("anchor commit object is not UTF-8"))?;
    let Some(split) = text.find("\n\n") else {
        return Err(bad("anchor commit object has no message separator"));
    };
    let header_text = &text[..split + 1];
    let message = text[split + 2..].to_string();

    // Headers: (name, value, byte range of the whole header incl. continuations).
    let mut headers: Vec<(String, String, std::ops::Range<usize>)> = Vec::new();
    let mut pos = 0usize;
    for line in header_text.split_inclusive('\n') {
        let start = pos;
        pos += line.len();
        let body = line.strip_suffix('\n').ok_or_else(|| bad("anchor commit header line is unterminated"))?;
        if let Some(cont) = body.strip_prefix(' ') {
            let Some(last) = headers.last_mut() else {
                return Err(bad("anchor commit starts with a continuation line"));
            };
            last.1.push('\n');
            last.1.push_str(cont);
            last.2.end = pos;
            continue;
        }
        let (name, value) = body.split_once(' ').ok_or_else(|| bad("anchor commit header has no value"))?;
        if name.is_empty() {
            return Err(bad("anchor commit header has an empty name"));
        }
        headers.push((name.to_string(), value.to_string(), start..pos));
    }

    let mut it = headers.iter().peekable();
    match it.next() {
        Some((n, v, _)) if n == "tree" && is_hex_id(v, 40) => {}
        _ => return Err(bad("anchor commit must start with a SHA-1 tree header")),
    }
    while let Some((n, v, _)) = it.peek() {
        if n != "parent" {
            break;
        }
        if !is_hex_id(v, 40) {
            return Err(bad("anchor commit parent is not a SHA-1 object id"));
        }
        it.next();
    }
    match it.next() {
        Some((n, _, _)) if n == "author" => {}
        _ => return Err(bad("anchor commit has no author header after tree and parents")),
    }
    let committer = match it.next() {
        Some((n, v, _)) if n == "committer" => v.clone(),
        _ => return Err(bad("anchor commit has no committer header after author")),
    };
    let mut gpgsig: Option<(String, std::ops::Range<usize>)> = None;
    for (n, v, range) in it {
        match n.as_str() {
            "tree" | "parent" | "author" | "committer" => {
                return Err(bad("anchor commit repeats a tree, parent, author or committer header"));
            }
            "gpgsig" => {
                if gpgsig.is_some() {
                    return Err(bad("anchor commit carries more than one gpgsig header"));
                }
                gpgsig = Some((v.clone(), range.clone()));
            }
            "gpgsig-sha256" => {
                return Err(cannot(
                    "unsupported_anchor_object_format",
                    "anchor commit carries a gpgsig-sha256 header (a SHA-256 object-format signature)",
                ));
            }
            // git drops every gpgsig* header from the signed payload; one this
            // verifier does not know is refused rather than signed over.
            other if other.starts_with("gpgsig") => {
                return Err(bad("anchor commit carries an unknown gpgsig* header"));
            }
            _ => {}
        }
    }

    // `Name <email> <epoch> <+hhmm>`: the time follows the last `>`.
    let after = committer.rsplit_once('>').map(|(_, t)| t.trim()).unwrap_or("");
    let mut parts = after.split(' ');
    // Unsigned ASCII digits, as git writes them: no `+`, no negative time.
    let epoch = parts
        .next()
        .filter(|e| !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|e| e.parse::<i64>().ok())
        .ok_or_else(|| bad("anchor commit committer line has no unsigned Unix time"))?;
    let tz = parts.next().unwrap_or("");
    let tz_ok = tz.len() == 5
        && (tz.starts_with('+') || tz.starts_with('-'))
        && tz[1..].bytes().all(|b| b.is_ascii_digit());
    if !tz_ok || parts.next().is_some() {
        return Err(bad("anchor commit committer line has no valid time zone"));
    }

    let (signature_armor, signed_payload) = match gpgsig {
        Some((armor, range)) => {
            let mut payload = Vec::with_capacity(bytes.len());
            payload.extend_from_slice(&bytes[..range.start]);
            payload.extend_from_slice(&bytes[range.end..]);
            (Some(armor), payload)
        }
        None => (None, bytes.to_vec()),
    };
    Ok(ParsedCommit {
        signed_payload,
        signature_armor,
        committer_epoch: epoch,
        committer_tz: tz.to_string(),
        message,
    })
}

/// The checkpoint digest named by the message's `UA-Evidence-Checkpoint`
/// trailer. The line counts only in the trailer block, so a quoted or pasted
/// line in the body never binds a checkpoint. The trailer block is the final
/// paragraph of the message as `git interpret-trailers` reads it (up to a
/// `---` divider line), when that paragraph is not the subject paragraph and
/// every line in it is a `Token: value` trailer (the token is ASCII letters,
/// digits and `-`). That is stricter than git, which also accepts
/// continuation lines and a mixed paragraph that is mostly trailers, so every
/// block accepted here is one git reads as trailers. The line must appear
/// there exactly once, nowhere else, with a 64-character lowercase hex digest.
pub fn trailer_digest(message: &str) -> Result<String, AnchorFailure> {
    let prefix = format!("{ANCHOR_TRAILER}:");
    let lines: Vec<&str> = message.split('\n').collect();
    let block = trailer_block(&lines);
    let is_trailer = |l: &str| l.starts_with(prefix.as_str());
    let in_block: Vec<&str> = block.iter().copied().filter(|l| is_trailer(l)).collect();
    if lines.iter().filter(|l| is_trailer(l)).count() != in_block.len() {
        return Err(refuse(
            "anchor_not_bound",
            format!(
                "anchor commit message has a {ANCHOR_TRAILER}: line outside its trailer block (a final \
                 paragraph after the subject, made only of `Token: value` lines)"
            ),
        ));
    }
    let value = match in_block.as_slice() {
        [one] => one[prefix.len()..].trim_matches(' '),
        [] => {
            return Err(refuse(
                "anchor_not_bound",
                format!("anchor commit message has no {ANCHOR_TRAILER}: trailer naming a checkpoint digest"),
            ));
        }
        _ => {
            return Err(refuse(
                "anchor_not_bound",
                format!("anchor commit message has more than one {ANCHOR_TRAILER}: line"),
            ));
        }
    };
    if !is_hex_id(value, 64) {
        return Err(refuse(
            "anchor_not_bound",
            format!("{ANCHOR_TRAILER}: is not a 64-character lowercase hex digest"),
        ));
    }
    Ok(value.to_string())
}

/// The message's trailer block (see [`trailer_digest`]), or an empty slice
/// when it has none. `lines` is the message split on `\n`.
fn trailer_block<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    // C `isspace`, as git's `is_blank_line` uses.
    let space = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    let blank = |l: &str| l.bytes().all(space);
    // git ends the message at a line that is `---`, or `---` and a
    // whitespace byte (an unterminated last `---` counts too: git adds the
    // missing newline before it looks).
    let divider = lines
        .iter()
        .position(|l| l.strip_prefix("---").is_some_and(|rest| rest.bytes().next().is_none_or(space)))
        .unwrap_or(lines.len());
    let lines = &lines[..divider];
    // The first paragraph is the subject and is never a trailer block.
    let title_end = lines.iter().position(|l| blank(l)).unwrap_or(lines.len());
    let mut end = lines.len();
    while end > 0 && blank(lines[end - 1]) {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && !blank(lines[start - 1]) {
        start -= 1;
    }
    let is_trailer_line = |l: &str| {
        l.split_once(':').is_some_and(|(token, _)| {
            !token.is_empty() && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    };
    if start <= title_end || start == end || !lines[start..end].iter().all(|l| is_trailer_line(l)) {
        return Vec::new();
    }
    lines[start..end].to_vec()
}

/// An SSHSIG signature (`ssh-keygen -Y sign`, PROTOCOL.sshsig).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSig {
    pub public_key: [u8; 32],
    pub namespace: String,
    pub reserved: Vec<u8>,
    pub hash_alg: String,
    pub signature: [u8; 64],
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.buf.len() < n {
            return None;
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Some(head)
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

fn ssh_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

/// The SSH wire blob of an Ed25519 public key.
pub fn ssh_ed25519_public_blob(key: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(51);
    ssh_string(&mut out, SSH_ED25519.as_bytes());
    ssh_string(&mut out, key);
    out
}

fn parse_ed25519_blob(blob: &[u8]) -> Result<[u8; 32], AnchorFailure> {
    let mut r = Reader { buf: blob };
    let kind = r.string().ok_or_else(|| refuse("invalid_anchor_signature", "truncated SSH public key"))?;
    if kind != SSH_ED25519.as_bytes() {
        return Err(cannot(
            "unsupported_anchor_signature",
            format!("anchor signing key type {:?} is not ssh-ed25519", String::from_utf8_lossy(kind)),
        ));
    }
    let key = r.string().ok_or_else(|| refuse("invalid_anchor_signature", "truncated SSH public key"))?;
    if !r.buf.is_empty() {
        return Err(refuse("invalid_anchor_signature", "trailing bytes after the SSH public key"));
    }
    key.try_into().map_err(|_| refuse("invalid_anchor_signature", "ssh-ed25519 key is not 32 bytes"))
}

/// The `SHA256:` fingerprint `ssh-keygen -l` prints for an Ed25519 key.
pub fn ssh_fingerprint(key: &[u8; 32]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(ssh_ed25519_public_blob(key))))
}

/// Parse a pinned OpenSSH public key line (`ssh-ed25519 AAAA... [comment]`).
pub fn parse_ssh_ed25519_public_key(line: &str) -> Result<[u8; 32], String> {
    let mut parts = line.split_whitespace();
    let kind = parts.next().ok_or("empty git anchor key")?;
    if kind != SSH_ED25519 {
        return Err(format!("git anchor key type {kind:?} is not ssh-ed25519"));
    }
    let b64 = parts.next().ok_or("git anchor key has no base64 body")?;
    let blob = STANDARD.decode(b64).map_err(|e| format!("git anchor key is not base64: {e}"))?;
    parse_ed25519_blob(&blob).map_err(|f| f.detail().to_string())
}

/// Parse the armored `gpgsig` value. A PGP or X.509 signature is
/// `unsupported_anchor_signature` (exit 2): this verifier checks SSH only.
pub fn parse_sshsig_armor(armor: &str) -> Result<SshSig, AnchorFailure> {
    // Exact lines: no trimming, so the armor (and with it the commit id)
    // cannot be varied without the key (checked against the canonical
    // wrapping below).
    let lines: Vec<&str> = armor.split('\n').collect();
    let first = lines.first().copied().unwrap_or("");
    if first != SSH_SIG_BEGIN {
        if first.starts_with("-----BEGIN PGP SIGNATURE") || first.starts_with("-----BEGIN SIGNED MESSAGE") {
            return Err(cannot(
                "unsupported_anchor_signature",
                format!(
                    "anchor commit is signed with {first:?}; only SSH (ssh-ed25519) signatures are checked"
                ),
            ));
        }
        return Err(refuse(
            "invalid_anchor_signature",
            "anchor commit signature is not an armored SSH signature",
        ));
    }
    if lines.last().copied() != Some(SSH_SIG_END) || lines.len() < 3 {
        return Err(refuse("invalid_anchor_signature", "anchor SSH signature armor is not terminated"));
    }
    let body: String = lines[1..lines.len() - 1].concat();
    let blob = STANDARD.decode(body.as_bytes()).map_err(|e| {
        refuse("invalid_anchor_signature", format!("anchor SSH signature is not base64: {e}"))
    })?;
    let reencoded = STANDARD.encode(&blob);
    let canonical: Vec<&str> =
        reencoded.as_bytes().chunks(SSHSIG_LINE_LEN).map(|c| std::str::from_utf8(c).unwrap_or("")).collect();
    if canonical != lines[1..lines.len() - 1] {
        return Err(refuse(
            "invalid_anchor_signature",
            "anchor SSH signature armor is not in canonical form (base64 wrapped at 70 columns, as ssh-keygen \
             writes it)",
        ));
    }

    let trunc = || refuse("invalid_anchor_signature", "truncated SSHSIG blob");
    let mut r = Reader { buf: &blob };
    if r.take(SSHSIG_MAGIC.len()) != Some(SSHSIG_MAGIC) {
        return Err(refuse("invalid_anchor_signature", "SSHSIG magic missing"));
    }
    let version = r.u32().ok_or_else(trunc)?;
    if version != 1 {
        return Err(cannot("unsupported_anchor_signature", format!("SSHSIG version {version} is not 1")));
    }
    let public_key = parse_ed25519_blob(r.string().ok_or_else(trunc)?)?;
    let namespace = String::from_utf8(r.string().ok_or_else(trunc)?.to_vec())
        .map_err(|_| refuse("invalid_anchor_signature", "SSHSIG namespace is not UTF-8"))?;
    let reserved = r.string().ok_or_else(trunc)?.to_vec();
    // OpenSSH verifies over an empty reserved field whatever the blob holds;
    // a non-empty one would make this verifier disagree with ssh-keygen.
    if !reserved.is_empty() {
        return Err(refuse("invalid_anchor_signature", "SSHSIG reserved field is not empty"));
    }
    let hash_alg = String::from_utf8(r.string().ok_or_else(trunc)?.to_vec())
        .map_err(|_| refuse("invalid_anchor_signature", "SSHSIG hash algorithm is not UTF-8"))?;
    let sig_blob = r.string().ok_or_else(trunc)?;
    if !r.buf.is_empty() {
        return Err(refuse("invalid_anchor_signature", "trailing bytes after the SSHSIG blob"));
    }
    let mut s = Reader { buf: sig_blob };
    let sig_kind = s.string().ok_or_else(trunc)?;
    if sig_kind != SSH_ED25519.as_bytes() {
        return Err(cannot(
            "unsupported_anchor_signature",
            format!("SSHSIG signature type {:?} is not ssh-ed25519", String::from_utf8_lossy(sig_kind)),
        ));
    }
    let sig: [u8; 64] = s
        .string()
        .ok_or_else(trunc)?
        .try_into()
        .map_err(|_| refuse("invalid_anchor_signature", "ssh-ed25519 signature is not 64 bytes"))?;
    if !s.buf.is_empty() {
        return Err(refuse("invalid_anchor_signature", "trailing bytes after the SSHSIG signature"));
    }
    Ok(SshSig { public_key, namespace, reserved, hash_alg, signature: sig })
}

/// The bytes an SSHSIG signature covers for `message`.
pub fn sshsig_signed_data(
    namespace: &str,
    reserved: &[u8],
    hash_alg: &str,
    message: &[u8],
) -> Option<Vec<u8>> {
    let digest: Vec<u8> = match hash_alg {
        "sha512" => Sha512::digest(message).to_vec(),
        "sha256" => Sha256::digest(message).to_vec(),
        _ => return None,
    };
    let mut out = Vec::new();
    out.extend_from_slice(SSHSIG_MAGIC);
    ssh_string(&mut out, namespace.as_bytes());
    ssh_string(&mut out, reserved);
    ssh_string(&mut out, hash_alg.as_bytes());
    ssh_string(&mut out, &digest);
    Some(out)
}

/// Verify an SSHSIG over `message` against the key it embeds, in the `git`
/// namespace. The caller compares the embedded key with the pinned one.
pub fn verify_sshsig(sig: &SshSig, message: &[u8]) -> Result<(), AnchorFailure> {
    if sig.namespace != SSHSIG_NAMESPACE_GIT {
        return Err(refuse(
            "anchor_signature_invalid",
            format!("anchor SSH signature namespace is {:?}, not \"git\"", sig.namespace),
        ));
    }
    let data =
        sshsig_signed_data(&sig.namespace, &sig.reserved, &sig.hash_alg, message).ok_or_else(|| {
            cannot(
                "unsupported_anchor_signature",
                format!("SSHSIG hash algorithm {:?} is not sha512 or sha256", sig.hash_alg),
            )
        })?;
    let vk = VerifyingKey::from_bytes(&sig.public_key).map_err(|_| {
        refuse("anchor_signature_invalid", "anchor SSH public key is not a valid Ed25519 point")
    })?;
    vk.verify_strict(&data, &Signature::from_bytes(&sig.signature))
        .map_err(|_| refuse("anchor_signature_invalid", "anchor commit signature does not verify"))
}

/// What a key-independent anchor check established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedAnchor {
    /// The Ed25519 key the commit's SSH signature verifies under.
    pub signer_key: [u8; 32],
    /// Committer time, RFC 3339 UTC (`+00:00`): the time the signer asserted.
    pub anchored_at: String,
    /// Committer time zone as written.
    pub committer_tz: String,
}

fn anchored_at(epoch: i64) -> Result<String, AnchorFailure> {
    jiff::Timestamp::from_second(epoch)
        .map(ua_core::time::format_ts)
        .map_err(|_| refuse("invalid_anchor_commit", "anchor commit committer time is out of range"))
}

/// Every anchor check that needs no pinned key: object format, the commit id
/// recomputed from the bytes, a strict parse, the egress backstop over the
/// commit text, a present SSH signature that verifies under the key it
/// embeds, and the trailer naming `checkpoint_digest`. Export runs it before
/// writing a bundle; verify runs it before comparing the signer with the pin.
pub fn check_git_anchor(
    anchor: &GitCommitAnchor,
    commit: &[u8],
    checkpoint_digest: &str,
) -> Result<CheckedAnchor, AnchorFailure> {
    if anchor.object_format != ANCHOR_OBJECT_FORMAT_SHA1 {
        return Err(cannot(
            "unsupported_anchor_object_format",
            format!("anchor object format {:?} is not sha1", anchor.object_format),
        ));
    }
    if !is_hex_id(&anchor.commit, 40) {
        return Err(refuse("invalid_anchor", "manifest.anchor.commit is not a lowercase 40-hex SHA-1 id"));
    }
    let ref_ok = !anchor.ref_name.is_empty()
        && anchor.ref_name.len() <= MAX_REF_LEN
        && anchor.ref_name.bytes().all(|b| b.is_ascii_graphic());
    if !ref_ok {
        return Err(refuse("invalid_anchor", "manifest.anchor.ref must be 1-255 printable ASCII characters"));
    }
    if commit.len() > MAX_ANCHOR_COMMIT_BYTES {
        return Err(refuse("invalid_anchor_commit", "anchor commit object is larger than 64 KiB"));
    }
    let id = git_commit_id_sha1(commit);
    if id != anchor.commit {
        return Err(refuse(
            "anchor_commit_mismatch",
            format!("anchor/commit hashes to commit {id}, but manifest.anchor.commit is {}", anchor.commit),
        ));
    }
    let parsed = parse_commit(commit)?;
    let payload_text = std::str::from_utf8(&parsed.signed_payload).unwrap_or_default();
    if let Some(v) = find_forbidden_in_text(payload_text) {
        return Err(refuse(
            "forbidden_private_content",
            format!("anchor commit text tripped the egress backstop ({})", v.detail),
        ));
    }
    let Some(armor) = parsed.signature_armor.as_deref() else {
        return Err(refuse("anchor_unsigned", "anchor commit carries no signature"));
    };
    let sig = parse_sshsig_armor(armor)?;
    verify_sshsig(&sig, &parsed.signed_payload)?;
    let named = trailer_digest(&parsed.message)?;
    if !named.eq_ignore_ascii_case(checkpoint_digest.trim()) {
        return Err(refuse(
            "anchor_not_bound",
            format!(
                "anchor commit names checkpoint digest {named}, but the bundle's checkpoint digest is {}",
                checkpoint_digest.trim()
            ),
        ));
    }
    Ok(CheckedAnchor {
        signer_key: sig.public_key,
        anchored_at: anchored_at(parsed.committer_epoch)?,
        committer_tz: parsed.committer_tz,
    })
}

/// The `anchor_detail` the verdict carries when an anchor was checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorReport {
    pub class: String,
    pub commit: String,
    /// Recorded by the exporter; not checked offline.
    #[serde(rename = "ref")]
    pub ref_name: String,
    /// The committer time: the time the anchor signer asserted, not
    /// independent evidence of existence before it.
    pub anchored_at: String,
    pub committer_tz: String,
    /// `SHA256:` fingerprint of the key the signature verifies under.
    pub signer_key: String,
    /// Whether that key matched a verifier-pinned git anchor key.
    pub key_pinned: bool,
    /// Whether the git anchor key is the checkpoint signing key, in which
    /// case the anchor adds nothing beyond authorship. Absent when the
    /// checkpoint key was not pinned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_key_as_checkpoint: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn armor(blob: &[u8]) -> String {
        let b64 = STANDARD.encode(blob);
        let mut out = String::from(SSH_SIG_BEGIN);
        for chunk in b64.as_bytes().chunks(70) {
            out.push('\n');
            out.push_str(std::str::from_utf8(chunk).unwrap());
        }
        out.push('\n');
        out.push_str(SSH_SIG_END);
        out
    }

    /// An armored SSHSIG from raw parts, so tests can build signatures no
    /// honest signer makes.
    fn sshsig_raw(public_key: &[u8; 32], sig: &[u8; 64], namespace: &str, reserved: &[u8]) -> String {
        let mut sig_blob = Vec::new();
        ssh_string(&mut sig_blob, SSH_ED25519.as_bytes());
        ssh_string(&mut sig_blob, sig);
        let mut blob = SSHSIG_MAGIC.to_vec();
        blob.extend_from_slice(&1u32.to_be_bytes());
        ssh_string(&mut blob, &ssh_ed25519_public_blob(public_key));
        ssh_string(&mut blob, namespace.as_bytes());
        ssh_string(&mut blob, reserved);
        ssh_string(&mut blob, b"sha512");
        ssh_string(&mut blob, &sig_blob);
        armor(&blob)
    }

    fn sshsig(sk: &SigningKey, namespace: &str, msg: &[u8]) -> String {
        let data = sshsig_signed_data(namespace, b"", "sha512", msg).unwrap();
        let sig = sk.sign(&data).to_bytes();
        sshsig_raw(&sk.verifying_key().to_bytes(), &sig, namespace, b"")
    }

    /// `head` + a gpgsig header holding `armor` + the message, as git lays it out.
    fn with_gpgsig(payload: &str, armor: &str) -> Vec<u8> {
        let (head, msg) = payload.split_once("\n\n").unwrap();
        format!("{head}\ngpgsig {}\n\n{msg}", armor.replace('\n', "\n ")).into_bytes()
    }

    fn anchor_payload(digest: &str) -> String {
        format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Evidence <evidence@example.invalid> \
             1764504000 +0000\ncommitter Evidence <evidence@example.invalid> 1764504000 +0000\n\nAnchor\n\n\
             {ANCHOR_TRAILER}: {digest}\n"
        )
    }

    fn signed_commit(sk: &SigningKey, digest: &str) -> Vec<u8> {
        let payload = format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Evidence <evidence@example.invalid> \
             1764504000 +0000\ncommitter Evidence <evidence@example.invalid> 1764504000 +0100\n\nAnchor\n\n\
             {ANCHOR_TRAILER}: {digest}\n"
        );
        let sig = sshsig(sk, "git", payload.as_bytes());
        let (head, msg) = payload.split_once("\n\n").unwrap();
        let gpgsig = sig.replace('\n', "\n ");
        format!("{head}\ngpgsig {gpgsig}\n\n{msg}").into_bytes()
    }

    fn anchor_for(commit: &[u8]) -> GitCommitAnchor {
        GitCommitAnchor {
            class: ANCHOR_CLASS_GIT_COMMIT_SSH.into(),
            commit: git_commit_id_sha1(commit),
            object_format: ANCHOR_OBJECT_FORMAT_SHA1.into(),
            ref_name: "refs/heads/evidence".into(),
        }
    }

    #[test]
    fn a_signed_commit_naming_the_checkpoint_checks_and_reports_the_committer_time() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let digest = "a".repeat(64);
        let commit = signed_commit(&sk, &digest);
        let checked = check_git_anchor(&anchor_for(&commit), &commit, &digest).unwrap();
        assert_eq!(checked.signer_key, sk.verifying_key().to_bytes());
        assert_eq!(checked.anchored_at, "2025-11-30T12:00:00+00:00");
        assert_eq!(checked.committer_tz, "+0100");
    }

    #[test]
    fn each_broken_binding_is_refused_or_cannot_verify() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let digest = "a".repeat(64);
        let commit = signed_commit(&sk, &digest);
        let anchor = anchor_for(&commit);

        // Another checkpoint's digest.
        let err = check_git_anchor(&anchor, &commit, &"b".repeat(64)).unwrap_err();
        assert_eq!(err.reason(), "anchor_not_bound");

        // The recorded commit id does not hash from the bytes.
        let mut wrong = anchor.clone();
        wrong.commit = "0".repeat(40);
        assert_eq!(
            check_git_anchor(&wrong, &commit, &digest).unwrap_err().reason(),
            "anchor_commit_mismatch"
        );

        // One byte of the message changed, commit id recomputed: the signature fails.
        let tampered =
            String::from_utf8(commit.clone()).unwrap().replace("Anchor\n", "Anchos\n").into_bytes();
        let err = check_git_anchor(&anchor_for(&tampered), &tampered, &digest).unwrap_err();
        assert_eq!(err, refuse("anchor_signature_invalid", "anchor commit signature does not verify"));

        // A SHA-256 object format cannot be verified.
        let mut sha256 = anchor.clone();
        sha256.object_format = "sha256".into();
        let err = check_git_anchor(&sha256, &commit, &digest).unwrap_err();
        assert!(matches!(err, AnchorFailure::CannotVerify("unsupported_anchor_object_format", _)));

        // Unsigned.
        let unsigned = format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@example.invalid> 1 +0000\ncommitter A \
             <a@example.invalid> 1 +0000\n\n{ANCHOR_TRAILER}: {digest}\n"
        )
        .into_bytes();
        assert_eq!(
            check_git_anchor(&anchor_for(&unsigned), &unsigned, &digest).unwrap_err().reason(),
            "anchor_unsigned"
        );

        // A PGP signature is not checked: exit 2, never a pass.
        let pgp = String::from_utf8(unsigned.clone())
            .unwrap()
            .replacen(
                "\n\n",
                "\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n abc\n -----END PGP SIGNATURE-----\n\n",
                1,
            )
            .into_bytes();
        let err = check_git_anchor(&anchor_for(&pgp), &pgp, &digest).unwrap_err();
        assert!(matches!(err, AnchorFailure::CannotVerify("unsupported_anchor_signature", _)), "{err:?}");
    }

    #[test]
    fn a_signature_in_another_namespace_is_refused() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let msg = b"tree x\n";
        let sig = parse_sshsig_armor(&sshsig(&sk, "file", msg)).unwrap();
        assert_eq!(verify_sshsig(&sig, msg).unwrap_err().reason(), "anchor_signature_invalid");
    }

    #[test]
    fn an_unknown_anchor_class_cannot_be_verified() {
        let v = serde_json::json!({ "class": "rfc3161", "token": "00" });
        assert!(matches!(
            parse_manifest_anchor(&v),
            Err(AnchorFailure::CannotVerify("unknown_anchor_class", _))
        ));
        let v = serde_json::json!({ "commit": "00" });
        assert!(matches!(parse_manifest_anchor(&v), Err(AnchorFailure::Refuse("invalid_anchor", _))));
    }

    #[test]
    fn pinned_keys_parse_from_openssh_lines_and_fingerprint_like_ssh_keygen() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let pk = sk.verifying_key().to_bytes();
        let line = format!("ssh-ed25519 {} evidence-anchor", STANDARD.encode(ssh_ed25519_public_blob(&pk)));
        assert_eq!(parse_ssh_ed25519_public_key(&line).unwrap(), pk);
        assert!(parse_ssh_ed25519_public_key("ssh-rsa AAAA").is_err());
        assert!(ssh_fingerprint(&pk).starts_with("SHA256:"));
    }

    /// S1(a): the identity key with R = identity and S = 0 satisfies the
    /// non-strict Ed25519 equation for every message. `verify_strict`
    /// refuses it; a "simplification" to `verify` would accept a forgery
    /// for any commit before the pinned-key comparison.
    #[test]
    fn an_identity_key_signature_is_refused_for_any_commit() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut sig = [0u8; 64];
        sig[0] = 1; // R = identity, S = 0
        let armor = sshsig_raw(&identity, &sig, "git", b"");
        let parsed = parse_sshsig_armor(&armor).unwrap();
        for msg in [&b"any commit"[..], b"another commit"] {
            let err = verify_sshsig(&parsed, msg).unwrap_err();
            assert_eq!(err.reason(), "anchor_signature_invalid", "{err:?}");
        }
        let digest = "a".repeat(64);
        let commit = with_gpgsig(&anchor_payload(&digest), &armor);
        let err = check_git_anchor(&anchor_for(&commit), &commit, &digest).unwrap_err();
        assert_eq!(err.reason(), "anchor_signature_invalid", "{err:?}");
    }

    /// S1(a): a non-canonical S (S + l) of an honest signature is refused.
    #[test]
    fn a_non_canonical_s_is_refused() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let msg = b"tree x\n";
        let data = sshsig_signed_data("git", b"", "sha512", msg).unwrap();
        let mut sig = sk.sign(&data).to_bytes();
        // l = 2^252 + 27742317777372353535851937790883648493, little-endian.
        const L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut carry = 0u16;
        for i in 0..32 {
            let v = sig[32 + i] as u16 + L[i] as u16 + carry;
            sig[32 + i] = v as u8;
            carry = v >> 8;
        }
        assert_eq!(carry, 0);
        let honest = parse_sshsig_armor(&sshsig(&sk, "git", msg)).unwrap();
        assert!(verify_sshsig(&honest, msg).is_ok());
        let parsed =
            parse_sshsig_armor(&sshsig_raw(&sk.verifying_key().to_bytes(), &sig, "git", b"")).unwrap();
        assert_eq!(verify_sshsig(&parsed, msg).unwrap_err().reason(), "anchor_signature_invalid");
    }

    /// S1(b): two gpgsig headers are refused, never one picked.
    #[test]
    fn two_gpgsig_headers_are_refused() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let payload = anchor_payload(&"a".repeat(64));
        let armor = sshsig(&sk, "git", payload.as_bytes());
        let once = String::from_utf8(with_gpgsig(&payload, &armor)).unwrap();
        let (head, msg) = once.split_once("\n\n").unwrap();
        let twice = format!("{head}\ngpgsig {}\n\n{msg}", armor.replace('\n', "\n "));
        let err = parse_commit(twice.as_bytes()).unwrap_err();
        assert_eq!(err, refuse("invalid_anchor_commit", "anchor commit carries more than one gpgsig header"));
    }

    /// S1(c) and N4: gpgsig-sha256 cannot be verified (exit 2); any other
    /// gpgsig* header is refused.
    #[test]
    fn other_signature_headers_cannot_verify_or_are_refused() {
        let payload = anchor_payload(&"a".repeat(64));
        let (head, msg) = payload.split_once("\n\n").unwrap();
        let sha256 = format!("{head}\ngpgsig-sha256 x\n\n{msg}");
        let err = parse_commit(sha256.as_bytes()).unwrap_err();
        assert!(matches!(err, AnchorFailure::CannotVerify("unsupported_anchor_object_format", _)), "{err:?}");
        let other = format!("{head}\ngpgsig-v2 x\n\n{msg}");
        assert_eq!(parse_commit(other.as_bytes()).unwrap_err().reason(), "invalid_anchor_commit");
    }

    /// S3: the trailer counts only in the final paragraph, once, as 64
    /// lowercase hex.
    #[test]
    fn the_trailer_counts_only_in_the_trailer_block() {
        let d = "a".repeat(64);
        assert_eq!(trailer_digest(&format!("Subject\n\n{ANCHOR_TRAILER}: {d}\n")).unwrap(), d);
        assert_eq!(
            trailer_digest(&format!("Subject\n\nBody\n\nOther: x\n{ANCHOR_TRAILER}: {d}\n\n")).unwrap(),
            d
        );
        for bad in [
            format!("Subject\n\n{ANCHOR_TRAILER}: {d}\n\nlater paragraph\n"),
            format!("Subject\n\nquoted {ANCHOR_TRAILER}: {d}\n"),
            format!("Subject\n\n{ANCHOR_TRAILER}: {d}\n\n{ANCHOR_TRAILER}: {d}\n"),
            format!("Subject\n\n{ANCHOR_TRAILER}: {}\n", d.to_ascii_uppercase()),
            format!("Subject\n\n{ANCHOR_TRAILER}: {d}\r\n"),
        ] {
            assert_eq!(trailer_digest(&bad).unwrap_err().reason(), "anchor_not_bound", "{bad:?}");
        }
    }

    /// N-new1 (#2866): the trailer block follows `git interpret-trailers`.
    /// Each case was compared with `git interpret-trailers --parse` (git
    /// 2.56.1): every message accepted here is one git reads the trailer
    /// from, and git reads none from the refused ones, except the
    /// continuation line, which this refuses although git folds it in.
    #[test]
    fn the_trailer_block_follows_git_interpret_trailers() {
        let d = "a".repeat(64);
        let t = format!("{ANCHOR_TRAILER}: {d}");
        for good in [
            format!("Subject\n\n{t}\n"),
            // The message ends at a `---` divider, terminated or not.
            format!("Subject\n\n{t}\n---"),
            format!("Subject\n\nBody\n\n{t}\n--- \nmore text\n"),
            // An empty subject paragraph.
            format!("\n\n{t}\n"),
            format!("Subject\n\n---x\n\n{t}\n"),
        ] {
            assert_eq!(trailer_digest(&good).unwrap(), d, "{good:?}");
        }
        for bad in [
            // A final paragraph mixing ordinary text with the trailer.
            format!("Revert \"x\"\n\nThis reverts a commit whose message quoted:\n{t}\n"),
            format!("Subject\n\n{t}\nnot a trailer\n"),
            // The subject paragraph is never a trailer block.
            format!("{t}\n"),
            format!("Subject\n{t}\n"),
            // After the divider, the line is not in the message git reads.
            format!("Subject\n\nBody\n---\n\n{t}\n"),
            // A continuation line would change the value git reads.
            format!("Subject\n\n{t}\n  continued\n"),
            format!("Subject\n\nNot A Token: x\n{t}\n"),
        ] {
            assert_eq!(trailer_digest(&bad).unwrap_err().reason(), "anchor_not_bound", "{bad:?}");
        }
    }

    /// N1: a non-empty SSHSIG reserved field is refused, as ssh-keygen would.
    #[test]
    fn a_non_empty_reserved_field_is_refused() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let msg = b"tree x\n";
        let data = sshsig_signed_data("git", b"junk", "sha512", msg).unwrap();
        let sig = sk.sign(&data).to_bytes();
        let err = parse_sshsig_armor(&sshsig_raw(&sk.verifying_key().to_bytes(), &sig, "git", b"junk"))
            .unwrap_err();
        assert_eq!(err, refuse("invalid_anchor_signature", "SSHSIG reserved field is not empty"));
    }

    /// N2: armor that is not ssh-keygen's canonical wrapping is refused, so
    /// the commit id cannot be varied without the key.
    #[test]
    fn non_canonical_armor_is_refused() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let armor = sshsig(&sk, "git", b"tree x\n");
        assert!(parse_sshsig_armor(&armor).is_ok());
        let mut lines: Vec<String> = armor.split('\n').map(String::from).collect();
        lines[1].push(' ');
        assert_eq!(parse_sshsig_armor(&lines.join("\n")).unwrap_err().reason(), "invalid_anchor_signature");
        let rewrapped = armor.replacen('\n', "", 2).replacen(SSH_SIG_BEGIN, &format!("{SSH_SIG_BEGIN}\n"), 1);
        assert_eq!(parse_sshsig_armor(&rewrapped).unwrap_err().reason(), "invalid_anchor_signature");
    }

    /// N3: the committer time is unsigned ASCII digits.
    #[test]
    fn a_signed_or_negative_committer_time_is_refused() {
        for t in ["+1764504000", "-1", ""] {
            let c = format!(
                "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@example.invalid> 1 +0000\n\
                 committer A <a@example.invalid> {t} +0000\n\nm\n"
            );
            assert_eq!(parse_commit(c.as_bytes()).unwrap_err().reason(), "invalid_anchor_commit", "{t:?}");
        }
    }
}

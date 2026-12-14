//! `coordination_manage(action="handoff_ground")`: the receiver's check of a
//! typed handoff (the Python hub's task #2390 and #2485 semantics).
//!
//! A `handoff` message may carry typed fields beside its body
//! ([`super::validate_handoff`]). Grounding splits them into claims (the
//! `reviewed_head_sha`, and each `evidence` item) and checks each claim's
//! reference against state this hub can read:
//!
//! - **message**: the message exists between the handoff's parties (its
//!   sender and its recipient, whoever grounds it), and who sent it (T0 when a person's identity sent it as that caller's verified
//!   identity, T2 otherwise: an agent, or an unverified caller using a
//!   person's label). Never its body.
//! - **commit**, **pr**, **ci_run**: read from GitHub with the caller's
//!   organization's token, for a repository bound to one of its projects
//!   (`project_repo_bind`). A commit is T0, PR and CI state T1. No token, no
//!   binding, or no repository named: the claim is `insufficient`, never a
//!   guess. This hub reads no local checkout, so a commit claim needs a repo.
//! - **task**: the task's status (T2).
//! - **doc**: a vault note exists, or `memory:<id>` names a memory note (T2),
//!   when the caller's profile may read the vault or memory.
//!
//! Each claim gets `verified`, `mismatch` (live state contradicts it) or
//! `insufficient` (it could not be checked). An `expect` the resolver does
//! not recognise for its kind (any `expect` at all on a message, commit or doc
//! claim, which check existence only) is `insufficient`, never `verified` on
//! the reference's existence alone. A `next_action` naming a high-risk step
//! needs a verified T0 or T1 claim and no contradicted claim. A handoff that says an approval or
//! authorization was given (in `why`, `done`, `next_action`, or an evidence
//! item) is never `verified`: nothing here reads what a message says, so an
//! approval is never evaluated.
//!
//! Report mode: it grants, refuses and gates nothing, and records nothing
//! (the Python hub's `agent.message.grounding` measurement event is not
//! written; see `docs/parity.md`). The one write: with `session_id`, reading
//! the message is that session's heartbeat, as in `message_list`, so the call
//! goes through a write transaction.

use std::sync::LazyLock;

use regex::Regex;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use ua_core::{UaError, UaResult};

use super::{ListArgs, UNTRUSTED_NOTE, Viewer, is_hex_sha, list_messages, parent, require_org};
use crate::families::agents::clean;
use crate::families::github::client::{BoundRepo, GhError, GitHub};
use crate::registry::ToolCtx;

const VERIFIED: &str = "verified";
const MISMATCH: &str = "mismatch";
const INSUFFICIENT: &str = "insufficient";
const T0: &str = "T0";
const T1: &str = "T1";
const T2: &str = "T2";
/// Resolver calls per handoff, as in the Python hub.
pub(crate) const RESOLVER_BUDGET: usize = 15;

const AUTH_NOT_CLAIMED: &str = "not_claimed";
const AUTH_NOT_CHECKED: &str = "not_checked";
const AUTH_REF_OPERATOR_MESSAGE: &str = "operator_message";

const PR_STATES: [&str; 3] = ["open", "merged", "closed"];
const CI_CONCLUSIONS: [&str; 6] = ["success", "failure", "cancelled", "skipped", "neutral", "timed_out"];

/// A next action that changes shared state irreversibly or ships it.
static HIGH_RISK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(merge|merging|deploy|deploying|ship|shipping|release|releasing|roll|rollout|rollback|delete|deleting|drop|force[- ]push|rotate|revoke|approve|migrate|restart)\b",
    )
    .expect("high-risk pattern")
});

/// Wording that asserts an approval or authorization was given (a heuristic,
/// as in the Python hub): a past-tense verb, "approval was granted",
/// "operator approval". Product nouns ("approval receipts") do not count.
static AUTHORIZATION: LazyLock<Regex> = LazyLock::new(|| {
    let noun = r"(?:approvals?|authori[sz]ations?|permission|sign[- ]?off|go[- ]ahead|consent)";
    Regex::new(&format!(
        r"(?i)\b(?:approved|authori[sz]ed|signed[- ]off|green[- ]?lit|green[- ]?lighted|okayed|ok'd|consented|go[- ]ahead|{noun}\s+(?:(?:was|were|is|has\s+been)\s+)?(?:given|granted|received|obtained|from|by)|(?:operator|owner|human|maintainer|admin|founder|ceo|manager|lead)(?:'s)?\s+{noun})\b"
    ))
    .expect("authorization pattern")
});

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GroundArgs {
    /// The handoff message to ground: one you sent or received (its hub
    /// `message_id`, or the client id you sent it under).
    pub message_id: String,
    /// Read the message as one of your sessions (mail addressed to one
    /// session needs it). Counts as that session's heartbeat.
    pub session_id: Option<String>,
    /// Mailbox to read, for a caller with no verified identity.
    pub to_agent: Option<String>,
}

/// One checkable claim.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Claim {
    kind: String,
    reference: String,
    repo: Option<String>,
    expect: Option<String>,
    claim: Option<String>,
}

/// What a resolver found.
struct Outcome {
    verdict: &'static str,
    tier: Option<&'static str>,
    detail: String,
    observed: Option<Value>,
}

impl Outcome {
    fn new(verdict: &'static str, tier: Option<&'static str>, detail: impl Into<String>) -> Self {
        Outcome { verdict, tier, detail: detail.into(), observed: None }
    }

    fn with(mut self, observed: Value) -> Self {
        self.observed = Some(observed);
        self
    }
}

/// A claim whose `expect` the resolver does not recognise for its kind: it
/// could not be compared, so the reference existing proves nothing about it.
fn unrecognised(kind: &str, expect: &str, known: &str) -> Outcome {
    Outcome::new(
        INSUFFICIENT,
        Some(T1),
        format!("unrecognised expectation {expect:?} for a {kind}: expect {known}"),
    )
}

/// The claim's `expect`, when it says anything. The message, commit and doc
/// resolvers check existence only, so any expectation they are given is one
/// they cannot compare: it is `insufficient`, never `verified` on existence.
fn uncomparable(kind: &str, claim: &Claim) -> Option<Outcome> {
    let e = claim.expect.as_deref().map(str::trim).filter(|e| !e.is_empty())?;
    Some(unrecognised(kind, e, "no expectation (a claim of this kind checks existence only)"))
}

/// What each resolver evaluates: the reference's existence, state or sender,
/// never the sender's own `claim` about it.
fn checked(kind: &str) -> &'static str {
    match kind {
        "message" => "the message exists between the handoff's parties, and who sent it",
        "commit" => "the commit exists",
        "pr" => "the PR's state and head",
        "ci_run" => "the CI run's status, conclusion and head",
        "task" => "the task's status",
        _ => "the note exists",
    }
}

fn text(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::to_string)
}

/// The claims in a typed handoff, in order, without duplicates: the reviewed
/// head (that the commit exists), then each evidence item.
fn claims_of(handoff: &Value) -> Vec<Claim> {
    let default_repo = text(handoff, "repo");
    let mut out: Vec<Claim> = Vec::new();
    if let Some(sha) = text(handoff, "reviewed_head_sha") {
        out.push(Claim {
            kind: "commit".into(),
            reference: sha,
            repo: default_repo.clone(),
            expect: None,
            claim: Some("reviewed head exists".into()),
        });
    }
    for item in handoff["evidence"].as_array().into_iter().flatten() {
        let c = Claim {
            kind: text(item, "kind").unwrap_or_default(),
            reference: text(item, "ref").unwrap_or_default(),
            repo: text(item, "repo").or_else(|| default_repo.clone()),
            expect: text(item, "expect"),
            claim: text(item, "claim"),
        };
        if !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

fn says_authorized<'a>(texts: impl IntoIterator<Item = Option<&'a str>>) -> bool {
    texts.into_iter().flatten().any(|t| AUTHORIZATION.is_match(t))
}

/// Whether the handoff asserts an approval or authorization: read from
/// `why`, `done`, `next_action` and each evidence item's `claim` and
/// `expect`, never from `open_questions`. `next_action` is read because "merge
/// it, operator approved" claims an approval there; a plan that only mentions
/// one ("get it approved") reads as a claim too, which only lowers the
/// verdict.
fn asserts_authorization(handoff: &Value) -> bool {
    let done = handoff["done"].as_array().into_iter().flatten().map(Value::as_str);
    let stated = [handoff["why"].as_str(), handoff["next_action"].as_str()];
    if says_authorized(stated.into_iter().chain(done)) {
        return true;
    }
    handoff["evidence"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|e| says_authorized([e["claim"].as_str(), e["expect"].as_str()]))
}

/// `#123` or `123`.
fn number(raw: &str) -> Option<u64> {
    let digits = raw.strip_prefix('#').unwrap_or(raw);
    ((1..=12).contains(&digits.len()) && digits.chars().all(|c| c.is_ascii_digit()))
        .then(|| digits.parse().ok())
        .flatten()
}

fn same_sha(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => {
            let (a, b) = (a.to_ascii_lowercase(), b.to_ascii_lowercase());
            a.starts_with(&b) || b.starts_with(&a)
        }
        _ => false,
    }
}

/// Who the handoff is between, and the head it says was reviewed.
struct Context {
    sender: String,
    /// The handoff's recipient label: the caller's own label only when the
    /// handoff names none (it was sent to one session). An operator who reads
    /// every mailbox grounds a handoff between two others as those two.
    recipient: Option<String>,
    reviewed_head_sha: Option<String>,
}

/// The resolvers' shared state: the GitHub client, built on first use.
struct Resolvers<'a> {
    ctx: &'a ToolCtx,
    gh: Option<Result<Option<std::sync::Arc<GitHub>>, GhError>>,
}

impl Resolvers<'_> {
    async fn github(&mut self) -> Result<Option<std::sync::Arc<GitHub>>, GhError> {
        if self.gh.is_none() {
            let (cfg, org) = (self.ctx.hub.cfg().clone(), self.ctx.caller.org_id.clone());
            let built = self
                .ctx
                .hub
                .db()
                .read_async(move |c| Ok(GitHub::for_org(c, &cfg, &org).map(|g| g.map(std::sync::Arc::new))))
                .await
                .unwrap_or_else(|e| Err(GhError::NotConfigured(e.to_string())));
            self.gh = Some(built);
        }
        self.gh.clone().expect("set above")
    }

    /// `GET /repos/{repo}/{path}` for a bound repository, or the outcome
    /// that says why it could not be read.
    async fn gh_get(&mut self, repo: &str, path: &str) -> Result<Value, Outcome> {
        let (org, want) = (self.ctx.caller.org_id.clone(), repo.to_string());
        let bound = self.ctx.hub.db().read_async(move |c| BoundRepo::check(c, &org, &want)).await;
        let Ok(bound) = bound else {
            return Err(Outcome::new(
                INSUFFICIENT,
                None,
                format!(
                    "{repo} is not bound to a project (project_repo_bind), so this hub does not look it up"
                ),
            ));
        };
        let gh = match self.github().await {
            Ok(Some(gh)) => gh,
            Ok(None) => {
                let off = GhError::CredentialOff(self.ctx.caller.org_id == ua_core::DEFAULT_ORG);
                return Err(Outcome::new(INSUFFICIENT, None, off.detail()));
            }
            Err(e) => return Err(Outcome::new(INSUFFICIENT, None, e.detail())),
        };
        gh.get_json(&bound, path).await.map_err(|e| match e {
            // 422: GitHub's answer for a SHA it cannot resolve.
            GhError::Status(422) => Outcome::new(MISMATCH, None, "missing"),
            // A 404 is also what a token that cannot see a private
            // repository gets, so it is not evidence of absence.
            GhError::NotFound => Outcome::new(
                INSUFFICIENT,
                None,
                format!("GitHub answered 404 for {path} in {repo}: it does not exist, or this hub's token cannot see it"),
            ),
            e => Outcome::new(INSUFFICIENT, None, e.detail()),
        })
    }

    async fn resolve(&mut self, claim: &Claim, cx: &Context) -> Outcome {
        match claim.kind.as_str() {
            "message" => self.message(claim, cx).await,
            "commit" => self.commit(claim).await,
            "pr" => self.pr(claim, cx).await,
            "ci_run" => self.ci_run(claim, cx).await,
            "task" => self.task(claim).await,
            "doc" => self.doc(claim).await,
            other => Outcome::new(INSUFFICIENT, None, format!("no resolver for {other:?}")),
        }
    }

    async fn message(&mut self, claim: &Claim, cx: &Context) -> Outcome {
        if let Some(o) = uncomparable("message", claim) {
            return o;
        }
        let (org, id) = (self.ctx.caller.org_id.clone(), claim.reference.clone());
        let row = match self.ctx.hub.db().read_async(move |c| parent(c, &org, &id)).await {
            Ok(r) => r,
            Err(e) => return Outcome::new(INSUFFICIENT, None, format!("resolver failed: {}", e.code())),
        };
        let party = |l: &str| l == cx.sender || cx.recipient.as_deref() == Some(l);
        let Some(row) = row.filter(|r| party(&r.sender) || party(&r.recipient)) else {
            return Outcome::new(MISMATCH, None, "no such message between the handoff's parties");
        };
        // A tier label, not an authority: a configured person wrote it, as
        // that caller's verified identity. An unverified caller may send
        // under any label it likes, a person's included.
        let person = ua_org::authz::person_labels(self.ctx.hub.cfg()).any(|p| p == row.sender);
        let (tier, detail) = match (person, row.sender_verified) {
            (true, true) => (T0, "operator's own message"),
            (true, false) => {
                (T2, "sent under a person's label by an unverified caller; read as agent-written")
            }
            (false, _) => (T2, "agent-written message"),
        };
        Outcome::new(VERIFIED, Some(tier), detail)
            .with(json!({ "sender": row.sender, "sender_verified": row.sender_verified }))
    }

    async fn commit(&mut self, claim: &Claim) -> Outcome {
        if let Some(o) = uncomparable("commit", claim) {
            return o;
        }
        if !is_hex_sha(&claim.reference) {
            return Outcome::new(MISMATCH, None, "not a commit SHA");
        }
        let Some(repo) = claim.repo.clone() else {
            return Outcome::new(
                INSUFFICIENT,
                None,
                "this hub reads no local checkout; name the commit's repo (one bound to a project)",
            );
        };
        let sha = claim.reference.to_ascii_lowercase();
        match self.gh_get(&repo, &format!("commits/{sha}")).await {
            Ok(v) => Outcome::new(VERIFIED, Some(T0), "commit exists").with(json!({ "sha": v["sha"] })),
            Err(o) if o.verdict == MISMATCH => {
                Outcome::new(MISMATCH, None, format!("no commit {} in {repo}", claim.reference))
            }
            Err(o) => o,
        }
    }

    async fn pr(&mut self, claim: &Claim, cx: &Context) -> Outcome {
        let (Some(repo), Some(n)) = (claim.repo.clone(), number(&claim.reference)) else {
            return Outcome::new(INSUFFICIENT, None, "a PR claim needs a number and a repo");
        };
        let v = match self.gh_get(&repo, &format!("pulls/{n}")).await {
            Ok(v) => v,
            Err(o) if o.verdict == MISMATCH => {
                return Outcome::new(MISMATCH, None, format!("no PR {n} in {repo}"));
            }
            Err(o) => return o,
        };
        let merged = v["merged"].as_bool() == Some(true) || v["merged_at"].as_str().is_some();
        let state = if merged {
            "merged".to_string()
        } else {
            v["state"].as_str().unwrap_or("").to_ascii_lowercase()
        };
        let head = v["head"]["sha"].as_str().map(str::to_string);
        let observed = json!({ "state": state, "head": head });
        let expect = claim.expect.as_deref().unwrap_or("").trim().to_ascii_lowercase();
        let is_state = PR_STATES.contains(&expect.as_str());
        if is_state && state != expect {
            return Outcome::new(MISMATCH, Some(T1), format!("PR is {state}, not {expect}")).with(observed);
        }
        if !is_state && is_hex_sha(&expect) && !same_sha(head.as_deref(), Some(&expect)) {
            let shown = head.as_deref().unwrap_or("unknown");
            return Outcome::new(MISMATCH, Some(T1), format!("PR head is {shown}, not {expect}"))
                .with(observed);
        }
        if let Some(reviewed) = &cx.reviewed_head_sha
            && !same_sha(head.as_deref(), Some(reviewed))
        {
            let shown = head.as_deref().unwrap_or("unknown");
            return Outcome::new(
                MISMATCH,
                Some(T1),
                format!("PR head {shown} is not the reviewed head {reviewed}"),
            )
            .with(observed);
        }
        if !expect.is_empty() && !is_state && !is_hex_sha(&expect) {
            return unrecognised("PR", &expect, "a state (open, merged, closed) or a head SHA")
                .with(observed);
        }
        Outcome::new(VERIFIED, Some(T1), format!("PR is {state}")).with(observed)
    }

    async fn ci_run(&mut self, claim: &Claim, cx: &Context) -> Outcome {
        let (Some(repo), Some(n)) = (claim.repo.clone(), number(&claim.reference)) else {
            return Outcome::new(INSUFFICIENT, None, "a CI claim needs a run id and a repo");
        };
        let v = match self.gh_get(&repo, &format!("actions/runs/{n}")).await {
            Ok(v) => v,
            Err(o) if o.verdict == MISMATCH => {
                return Outcome::new(MISMATCH, None, format!("no CI run {n} in {repo}"));
            }
            Err(o) => return o,
        };
        let status = v["status"].as_str().unwrap_or("").to_ascii_lowercase();
        let conclusion = v["conclusion"].as_str().unwrap_or("").to_ascii_lowercase();
        let head = v["head_sha"].as_str().map(str::to_string);
        let observed = json!({ "status": status, "conclusion": conclusion, "head": head });
        // Fail closed like the PR resolver: a run whose head is unknown does
        // not cover the reviewed head (the Python hub skipped the check).
        if let Some(reviewed) = &cx.reviewed_head_sha
            && !same_sha(head.as_deref(), Some(reviewed))
        {
            let shown = head.as_deref().unwrap_or("unknown");
            return Outcome::new(
                MISMATCH,
                Some(T1),
                format!("run covers {shown}, not the reviewed head {reviewed}"),
            )
            .with(observed);
        }
        if status != "completed" {
            let shown = if status.is_empty() { "unknown" } else { status.as_str() };
            return Outcome::new(INSUFFICIENT, Some(T1), format!("run is {shown}, not finished"))
                .with(observed);
        }
        let expect = claim.expect.as_deref().map(str::trim).filter(|e| !e.is_empty()).unwrap_or("success");
        let expect = expect.to_ascii_lowercase();
        if !CI_CONCLUSIONS.contains(&expect.as_str()) {
            let known = format!("a conclusion ({})", CI_CONCLUSIONS.join(", "));
            return unrecognised("CI run", &expect, &known).with(observed);
        }
        if conclusion != expect {
            return Outcome::new(MISMATCH, Some(T1), format!("run concluded {conclusion}, not {expect}"))
                .with(observed);
        }
        Outcome::new(VERIFIED, Some(T1), format!("run concluded {conclusion}")).with(observed)
    }

    async fn task(&mut self, claim: &Claim) -> Outcome {
        let Some(id) = number(&claim.reference).and_then(|n| i64::try_from(n).ok()) else {
            return Outcome::new(MISMATCH, None, "not a task id");
        };
        let org = self.ctx.caller.org_id.clone();
        let row = match self
            .ctx
            .hub
            .db()
            .read_async(move |c| crate::families::tasks::task_object(c, &org, id))
            .await
        {
            Ok(r) => r,
            Err(e) => return Outcome::new(INSUFFICIENT, None, format!("resolver failed: {}", e.code())),
        };
        let Some(row) = row else { return Outcome::new(MISMATCH, None, format!("no task {id}")) };
        let status = row.get("status").and_then(Value::as_str).unwrap_or("").to_string();
        let observed = json!({ "status": status, "claimed_by": row.get("claimed_by") });
        let expect = claim.expect.as_deref().unwrap_or("").trim().to_ascii_lowercase();
        if !expect.is_empty() && expect != status.to_ascii_lowercase() {
            return Outcome::new(MISMATCH, Some(T2), format!("task is {status}, not {expect}"))
                .with(observed);
        }
        Outcome::new(VERIFIED, Some(T2), format!("task is {status}")).with(observed)
    }

    /// May the caller's profile use `tool`? A doc claim checks a note only
    /// for a caller that could read it itself.
    fn profile_allows(&self, tool: &str) -> bool {
        !self.ctx.caller.enforce_profile || self.ctx.caller.profile.allows_tool(tool)
    }

    async fn doc(&mut self, claim: &Claim) -> Outcome {
        if let Some(o) = uncomparable("doc", claim) {
            return o;
        }
        if let Some(id) = claim.reference.strip_prefix("memory:") {
            if !self.profile_allows("memory_get") {
                return Outcome::new(INSUFFICIENT, None, "memory_get is not available to your profile");
            }
            let req = ua_memory::search::GetRequest {
                id: id.trim().to_string(),
                as_of: None,
                include_versions: false,
                count_access: false,
            };
            let hub = &self.ctx.hub;
            // The note is checked as the caller would read it: a note the
            // caller cannot see is "no such memory note", like a missing one.
            let scope = match ua_memory::scope::ReadScope::resolve(hub.db(), &self.ctx.caller).await {
                Ok(s) => s,
                Err(e) => return Outcome::new(INSUFFICIENT, None, format!("resolver failed: {}", e.code())),
            };
            return match ua_memory::search::get(hub.db(), hub.cfg(), &scope, req).await {
                Ok(note) => Outcome::new(VERIFIED, Some(T2), "memory note exists")
                    .with(json!({ "author": note["author"] })),
                Err(e) if e.code() == "not_found" => Outcome::new(MISMATCH, None, "no such memory note"),
                Err(e) => Outcome::new(INSUFFICIENT, None, format!("resolver failed: {}", e.code())),
            };
        }
        if !self.profile_allows("vault_read") {
            return Outcome::new(INSUFFICIENT, None, "vault_read is not available to your profile");
        }
        let Ok(vault) = crate::families::vault::vault(self.ctx) else {
            return Outcome::new(INSUFFICIENT, None, "the vault is not readable here");
        };
        let Ok(path) = vault.resolve(&claim.reference) else {
            return Outcome::new(INSUFFICIENT, None, "not a readable vault path");
        };
        if !path.is_file() {
            return Outcome::new(MISMATCH, None, "no such vault note");
        }
        Outcome::new(VERIFIED, Some(T2), "vault note exists")
    }
}

/// Check each claim in `handoff` and build the report. A resolver failure is
/// an `insufficient` claim, never an error.
async fn ground(ctx: &ToolCtx, handoff: Option<&Value>, sender: &str, recipient: Option<String>) -> Value {
    let Some(handoff) = handoff.filter(|h| h.as_object().is_some_and(|o| !o.is_empty())) else {
        return json!({
            "mode": "report",
            "typed": false,
            "verdict": INSUFFICIENT,
            "reasons": ["untyped handoff: no claims to ground; read it as unverified prose"],
            "high_risk": false,
            "high_risk_met": false,
            "authorization": AUTH_NOT_CLAIMED,
            "authorization_checked": false,
            "authorization_reference": null,
            "claims": [],
            "resolver_calls": 0,
            "budget": RESOLVER_BUDGET,
        });
    };
    let cx = Context {
        sender: sender.to_string(),
        recipient,
        reviewed_head_sha: text(handoff, "reviewed_head_sha"),
    };
    let mut resolvers = Resolvers { ctx, gh: None };
    let mut calls = 0;
    let mut results: Vec<Map<String, Value>> = Vec::new();
    for claim in claims_of(handoff) {
        let mut checked_what = Value::Null;
        let outcome = if calls >= RESOLVER_BUDGET {
            Outcome::new(INSUFFICIENT, None, format!("resolver budget of {RESOLVER_BUDGET} calls spent"))
        } else {
            calls += 1;
            checked_what = json!(checked(&claim.kind));
            resolvers.resolve(&claim, &cx).await
        };
        let mut r = Map::new();
        r.insert("kind".into(), json!(claim.kind));
        r.insert("ref".into(), json!(claim.reference));
        r.insert("repo".into(), json!(claim.repo));
        r.insert("expect".into(), json!(claim.expect));
        r.insert("claim".into(), json!(claim.claim));
        r.insert("tier".into(), json!(outcome.tier));
        r.insert("checked".into(), checked_what);
        r.insert("reference".into(), json!(outcome.verdict));
        r.insert("verdict".into(), json!(outcome.verdict));
        r.insert("detail".into(), json!(outcome.detail));
        if let Some(o) = outcome.observed {
            r.insert("observed".into(), o);
        }
        results.push(r);
    }
    // No resolver reads a message body, so a claimed approval is never
    // checked, whatever is cited. The operator's own message is named as the
    // place a person can read it, no more.
    let asserted = asserts_authorization(handoff);
    let authorization = if asserted { AUTH_NOT_CHECKED } else { AUTH_NOT_CLAIMED };
    let s = |r: &Map<String, Value>, k: &str| r.get(k).and_then(Value::as_str).map(str::to_string);
    let cited = asserted
        && results.iter().any(|r| {
            s(r, "kind").as_deref() == Some("message")
                && s(r, "reference").as_deref() == Some(VERIFIED)
                && s(r, "tier").as_deref() == Some(T0)
        });
    for r in results.iter_mut() {
        let (claim, expect) = (s(r, "claim"), s(r, "expect"));
        if !says_authorized([claim.as_deref(), expect.as_deref()]) {
            continue;
        }
        r.insert("authorization".into(), json!(authorization));
        if authorization == AUTH_NOT_CHECKED && s(r, "verdict").as_deref() == Some(VERIFIED) {
            r.insert("verdict".into(), json!(INSUFFICIENT));
            let detail = format!(
                "{}; the approval or authorization it is cited for was not checked",
                s(r, "detail").unwrap_or_default()
            );
            r.insert("detail".into(), json!(detail));
        }
    }
    let high_risk = handoff["next_action"].as_str().is_some_and(|t| HIGH_RISK.is_match(t));
    let strong = results.iter().any(|r| {
        s(r, "verdict").as_deref() == Some(VERIFIED) && matches!(s(r, "tier").as_deref(), Some(T0 | T1))
    });
    let reason = |r: &Map<String, Value>| {
        format!(
            "{} {}: {}",
            s(r, "kind").unwrap_or_default(),
            s(r, "ref").unwrap_or_default(),
            s(r, "detail").unwrap_or_default()
        )
    };
    let mut reasons: Vec<String> = Vec::new();
    let mismatched: Vec<&Map<String, Value>> =
        results.iter().filter(|r| s(r, "verdict").as_deref() == Some(MISMATCH)).collect();
    let mut verdict = if !mismatched.is_empty() {
        reasons.extend(mismatched.iter().map(|r| reason(r)));
        MISMATCH
    } else {
        let mut v = VERIFIED;
        if results.is_empty() {
            v = INSUFFICIENT;
            reasons.push("typed handoff names no evidence and no reviewed head".into());
        }
        let unchecked: Vec<String> =
            results.iter().filter(|r| s(r, "verdict").as_deref() != Some(VERIFIED)).map(reason).collect();
        if !unchecked.is_empty() {
            v = INSUFFICIENT;
            reasons.extend(unchecked);
        }
        v
    };
    if high_risk && !strong {
        if verdict == VERIFIED {
            verdict = INSUFFICIENT;
        }
        reasons.push(
            "next_action is high-risk and no claim is verified at T0 (human or git) or T1 (CI or PR state)"
                .into(),
        );
    }
    if authorization == AUTH_NOT_CHECKED {
        if verdict == VERIFIED {
            verdict = INSUFFICIENT;
        }
        reasons.push(format!(
            "the handoff says an approval or authorization was given and nothing here checks that: a reference \
             that exists is not that approval, and a cited message is not read. {}",
            if cited {
                "The operator's own message is cited: read what it says"
            } else {
                "Cite the operator's own message so a person can read it"
            }
        ));
    }
    json!({
        "mode": "report",
        "typed": true,
        "verdict": verdict,
        "reasons": reasons,
        "high_risk": high_risk,
        // Stricter than the Python hub: a contradicted claim anywhere in the
        // handoff also fails the high-risk rule, so a consumer reading
        // `high_risk_met` alone never proceeds on a `mismatch` report.
        "high_risk_met": strong && authorization != AUTH_NOT_CHECKED && verdict != MISMATCH,
        "authorization": authorization,
        "authorization_checked": false,
        "authorization_reference": if cited { json!(AUTH_REF_OPERATOR_MESSAGE) } else { Value::Null },
        "claims": results,
        "resolver_calls": calls,
        "budget": RESOLVER_BUDGET,
    })
}

/// `coordination_manage(action="handoff_ground")`: ground one handoff
/// message the caller sent or received (`message_list`'s visibility).
pub(super) async fn handoff_ground(ctx: ToolCtx, a: GroundArgs) -> UaResult<Value> {
    let Some(mid) = clean(Some(&a.message_id)) else {
        return Err(UaError::invalid("message_id is required"));
    };
    let v = Viewer::of(&ctx)?;
    let me = v.identity.clone();
    let to_agent = clean(a.to_agent.as_deref());
    let q = ListArgs {
        message_id: Some(mid.clone()),
        session_id: a.session_id,
        to_agent: to_agent.clone(),
        limit: Some(1),
        ..ListArgs::default()
    };
    // A session_id is that session's heartbeat, which needs the writer.
    let listed = if clean(q.session_id.as_deref()).is_some() {
        ctx.hub
            .db()
            .write_async(move |tx| {
                require_org(tx, &v.org)?;
                list_messages(tx, &v, q, false)
            })
            .await?
    } else {
        ctx.hub
            .db()
            .read_async(move |c| {
                require_org(c, &v.org)?;
                list_messages(c, &v, q, false)
            })
            .await?
    };
    let Some(row) = listed["messages"].as_array().and_then(|r| r.first()).cloned() else {
        return Err(UaError::not_found(format!("no message {mid:?} that you sent or received")));
    };
    if row["act"] != "handoff" {
        return Err(UaError::invalid(format!(
            "message {mid:?} is a {} message, not a handoff",
            row["act"].as_str().unwrap_or("?")
        )));
    }
    let sender = row["from_agent"].as_str().unwrap_or_default().to_string();
    let recipient = row["to_agent"]
        .as_str()
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .or_else(|| me.clone().or(to_agent));
    let mut report = ground(&ctx, row.get("handoff"), &sender, recipient).await;
    report["message_id"] = row["message_id"].clone();
    report["from_agent"] = json!(sender);
    report["to_agent"] = row["to_agent"].clone();
    if me.as_deref() != Some(sender.as_str()) {
        report["trust"] = json!({
            "level": "untrusted",
            "source": "agent_message",
            "author": sender,
            "note": UNTRUSTED_NOTE,
        });
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_are_the_reviewed_head_and_each_distinct_evidence_item() {
        let h = json!({
            "repo": "o/r",
            "reviewed_head_sha": "abcdef1",
            "evidence": [
                {"kind": "pr", "ref": "12"},
                {"kind": "pr", "ref": "12"},
                {"kind": "task", "ref": "7", "repo": "o/other", "expect": "done"},
            ],
        });
        let c = claims_of(&h);
        assert_eq!(c.len(), 3);
        assert_eq!((c[0].kind.as_str(), c[0].repo.as_deref()), ("commit", Some("o/r")));
        assert_eq!(c[1].repo.as_deref(), Some("o/r"), "the handoff's repo is the default");
        assert_eq!(c[2].repo.as_deref(), Some("o/other"));
    }

    #[test]
    fn high_risk_and_authorization_wording() {
        for t in ["merge PR 12", "Deploy it", "force-push the branch", "then RESTART"] {
            assert!(HIGH_RISK.is_match(t), "{t}");
        }
        for t in ["review it", "emerge", "redeployment notes"] {
            assert!(!HIGH_RISK.is_match(t), "{t}");
        }
        for t in [
            "operator approved the merge",
            "approval was granted",
            "the owner's sign-off",
            "permission from the lead",
            "green-lit",
        ] {
            assert!(AUTHORIZATION.is_match(t), "{t}");
        }
        for t in ["approval receipts", "Approval Ledger", "unauthorized write refused", "needs approval"] {
            assert!(!AUTHORIZATION.is_match(t), "{t}");
        }
        assert!(asserts_authorization(&json!({"done": ["tests pass", "operator approved"]})));
        assert!(asserts_authorization(
            &json!({"evidence": [{"kind": "message", "ref": "m", "claim": "approved"}]})
        ));
        assert!(asserts_authorization(&json!({"next_action": "merge PR 12, operator approved"})));
        assert!(!asserts_authorization(
            &json!({"next_action": "merge PR 12", "open_questions": ["approved?"]})
        ));
    }

    #[test]
    fn numbers_and_shas() {
        assert_eq!(number("#12"), Some(12));
        assert_eq!(number("12"), Some(12));
        assert_eq!(number("12a"), None);
        assert_eq!(number("1234567890123"), None);
        assert!(same_sha(Some("ABCDEF1234"), Some("abcdef1")));
        assert!(!same_sha(Some("abcdef1"), Some("abcdef2")));
        assert!(!same_sha(None, Some("abcdef1")));
    }
}

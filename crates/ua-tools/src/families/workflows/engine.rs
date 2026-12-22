//! The durable step engine behind `workflow_run`, the `langgraph_*` tools and
//! routines.
//!
//! A run is a row in `workflow_runs`; every step outcome is a row in
//! `workflow_checkpoints`; every state-changing step execution writes a
//! write-ahead row in `workflow_step_attempts` before calling the tool (G4,
//! `docs/workflow-graph.md` §5c). Steps are a dependency graph (`needs`): at
//! each tick the lowest-index step whose needs are all `done` runs, so a
//! linear definition still runs in order. A step either calls a tool through
//! the governed [`Registry::call`] path with the run's caller, or is a local
//! step whose output is its substituted arguments. A step may also carry an
//! approval gate that must pass before it runs.
//!
//! Resuming a run never replays completed steps: outputs of steps already
//! checkpointed as `done` are read back into the scope and the ready set is
//! re-derived from those checkpoints. Unsettled state-changing attempts either
//! replay deterministically with the same idempotency key (Case A) or block
//! with `step_outcome_unknown` until reconciled via `workflow_step_reconcile`
//! (Case B). One executor holds a run at a time (a lease in the run row);
//! every attempt start and checkpoint settle checks the lease, so an executor
//! whose lease was taken over records nothing further (L30).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{LazyLock, OnceLock};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use ua_core::{Caller, Config, UaError, UaResult};
use ua_store::workflows::{
    self as store, AcquireLease, BeginAttempt, CheckpointRow, FinishRun, MarkOutcomeUnknown, NewRun,
    RecordSkip, SettleStep, SkipRow,
};

use crate::approvals::{self, GateOutcome};
use crate::hub::Hub;
use crate::registry::Registry;

pub(crate) use ua_store::workflows::{RunRow, load_run};

/// Tools a reviewed workflow step may name. Excluded on purpose: the
/// workflow, routine, cycle and langgraph tools (no recursion), the approval
/// tools (a workflow must not resolve its own gate), `workflow_step_reconcile`
/// (a workflow must not reconcile itself), destructive deletes and
/// repo-mutating git tools. A curated tool that this build does not register
/// fails the definition at load time; nothing falls back to an ungoverned call.
pub(crate) const STEP_TOOLS: &[&str] = &[
    "agent_activity",
    "audit_triage_tasks",
    "check_anomalies",
    "dash_list",
    "dash_search",
    "dash_view",
    "delegate",
    "delegate_list",
    "export_memory",
    "export_tasks",
    "fs_list",
    "fs_read",
    "fs_search",
    "fs_write",
    "memory_get",
    "memory_list",
    "memory_save",
    "memory_search",
    "metrics_snapshot",
    "notify",
    "plan_checkpoint",
    "plan_create",
    "plan_get",
    "plan_handoff",
    "plan_list",
    "plan_resume",
    "plan_step_claim",
    "plan_step_retry",
    "plan_update",
    "python_lint_and_format",
    "run_cmd",
    "run_cmd_check",
    "security_audit",
    "system_doctor",
    "task_add",
    "task_list",
    "task_update",
    "vault_journal",
    "vault_list",
    "vault_read",
    "vault_search",
    "vault_write",
    "web_fetch",
    "web_search",
];

pub(crate) const MAX_STEP_RETRIES: u32 = 3;
/// A step output larger than this cannot be checkpointed.
pub(crate) const MAX_OUTPUT_BYTES: usize = 1 << 20;
/// Seconds an executor holds a run before another may take it over.
const LEASE_SECONDS: i64 = 600;
const MAX_STEPS: usize = 64;
const MAX_DEFINITION_BYTES: u64 = 256 * 1024;

static NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$").expect("static regex"));
static WHOLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*\{\{\s*([A-Za-z0-9_.-]+)\s*(?:\|\s*([a-z0-9_]+)\s*)?\}\}\s*$").expect("static regex")
});
static EMBEDDED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\{\{\s*([A-Za-z0-9_.-]+)\s*(?:\|\s*([a-z0-9_]+)\s*)?\}\}").expect("static regex")
});

/// The registry steps call through. Built once; it is the same set of tools
/// and the same governed path every adapter uses.
pub(crate) fn registry() -> &'static Registry {
    static REG: OnceLock<Registry> = OnceLock::new();
    REG.get_or_init(crate::builtin_registry)
}

pub(crate) fn sha256_hex(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

pub(crate) fn new_run_id() -> String {
    ulid::Ulid::generate().to_string()
}

pub(crate) fn is_ulid(s: &str) -> bool {
    s.len() == 26 && s.parse::<ulid::Ulid>().is_ok()
}

// ---------------------------------------------------------------------------
// Definitions

/// Structured condition on a direct dependency (`docs/workflow-graph.md` §5).
///
/// The only override of failed-need / skipped-need propagation: when `step`
/// reaches `is` (`done | failed | skipped`) and all other direct needs are
/// `done`, the step runs; otherwise it is persisted as skipped with
/// `reason = 'condition'`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WhenDef {
    pub step: String,
    pub is: String,
}

/// One step of a definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StepDef {
    pub name: String,
    /// The tool to call; `None` makes a local step whose output is its args.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default)]
    pub args: Value,
    #[serde(default)]
    pub retries: u32,
    /// Approval-queue tool name that must pass before the step runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<String>,
    /// Empty means the previous step. Omit it to keep linear resume digests stable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needs: Vec<String>,
    /// `Some("continue")` lets independent branches finish after this step
    /// fails; the default `stop` is `None` and omitted so linear digests stay
    /// stable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_failure: Option<String>,
    /// Optional structured condition on one direct dependency. Omitted when
    /// absent so linear and C3a/C3b resume digests stay stable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<WhenDef>,
}

impl StepDef {
    pub(crate) fn call(name: &str, tool: &str, args: Value) -> Self {
        Self {
            name: name.into(),
            tool: Some(tool.into()),
            args,
            retries: 0,
            gate: None,
            needs: vec![],
            on_failure: None,
            when: None,
        }
    }

    pub(crate) fn local(name: &str, args: Value) -> Self {
        Self {
            name: name.into(),
            tool: None,
            args,
            retries: 0,
            gate: None,
            needs: vec![],
            on_failure: None,
            when: None,
        }
    }

    pub(crate) fn gated(mut self, gate: &str) -> Self {
        self.gate = Some(gate.into());
        self
    }

    /// Whether a failure of this step lets independent branches finish.
    fn continues_on_failure(&self) -> bool {
        self.on_failure.as_deref() == Some("continue")
    }
}

/// A workflow definition: loaded from reviewed YAML or built in.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Definition {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub inputs: Vec<String>,
    pub steps: Vec<StepDef>,
}

impl Definition {
    /// Direct edges, including the implicit edge of a linear step.
    pub(crate) fn needs(&self, i: usize) -> &[String] {
        let explicit = &self.steps[i].needs;
        if explicit.is_empty() && i > 0 { std::slice::from_ref(&self.steps[i - 1].name) } else { explicit }
    }

    /// Direct dependents of `step_name` (steps whose `self.needs(i)` includes
    /// `step_name`).
    pub(crate) fn direct_dependents(&self, step_name: &str) -> Vec<String> {
        self.steps
            .iter()
            .enumerate()
            .filter(|(i, _)| self.needs(*i).iter().any(|n| n == step_name))
            .map(|(_, s)| s.name.clone())
            .collect()
    }

    /// Content digest; a resumed run must find the same definition.
    ///
    /// Struct fields serialize in declaration order; the step arguments are
    /// rebuilt in canonical key order first ([`ua_core::canonical::sorted`]),
    /// so the digest does not depend on serde_json's map order (or on the key
    /// order of the YAML a definition came from once `preserve_order` is on).
    pub(crate) fn digest(&self) -> String {
        let mut canon = self.clone();
        for step in &mut canon.steps {
            step.args = ua_core::canonical::sorted(&step.args);
            // `stop` is the default of `on_failure`; keep it out of the canonical form.
            if step.on_failure.as_deref() == Some("stop") {
                step.on_failure = None;
            }
        }
        sha256_hex(&serde_json::to_string(&canon).unwrap_or_default())
    }

    /// Check names, references and tools. `curated` restricts tools to
    /// [`STEP_TOOLS`]; built-in definitions skip that list but still need
    /// registered tools.
    pub(crate) fn validate(&self, curated: bool) -> UaResult<()> {
        let name = &self.name;
        if self.steps.is_empty() {
            return Err(UaError::invalid(format!("workflow {name:?} must define a non-empty `steps` list")));
        }
        if self.steps.len() > MAX_STEPS {
            return Err(UaError::invalid(format!("workflow {name:?} allows at most {MAX_STEPS} steps")));
        }
        let declared: BTreeSet<&str> = self.inputs.iter().map(String::as_str).collect();
        if declared.len() != self.inputs.len() {
            return Err(UaError::invalid(format!("workflow {name:?} declares an input twice")));
        }
        // Earlier-only edges give us the transitive closure in one pass.
        let mut ancestors: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        let mut continues: BTreeMap<&str, bool> = BTreeMap::new();
        for (i, step) in self.steps.iter().enumerate() {
            if !NAME_RE.is_match(&step.name) {
                return Err(UaError::invalid(format!("workflow {name:?} step {i} needs a valid `name`")));
            }
            if step.retries > MAX_STEP_RETRIES {
                return Err(UaError::invalid(format!(
                    "workflow {name:?} step {:?}: retries is at most {MAX_STEP_RETRIES}",
                    step.name
                )));
            }
            if let Some(on_failure) = &step.on_failure
                && !matches!(on_failure.as_str(), "stop" | "continue")
            {
                return Err(UaError::invalid(format!(
                    "workflow {name:?} step {:?}: on_failure must be \"stop\" or \"continue\", got {on_failure:?}",
                    step.name
                )));
            }
            if !step.args.is_object() {
                return Err(UaError::invalid(format!(
                    "workflow {name:?} step {:?} `args` must be a mapping",
                    step.name
                )));
            }
            if let Some(tool) = &step.tool {
                if curated && !STEP_TOOLS.contains(&tool.as_str()) {
                    return Err(UaError::invalid(format!(
                        "workflow {name:?} step {:?} calls unknown or uncallable tool {tool:?}; workflow steps \
                         may only call the curated tool list",
                        step.name
                    )));
                }
                let Some(def) = registry().get(tool) else {
                    return Err(UaError::invalid(format!(
                        "workflow {name:?} step {:?}: tool {tool:?} is not registered on this build; refusing \
                         an ungoverned fallback",
                        step.name
                    )));
                };
                if step.retries > 0 && !def.read_only {
                    return Err(UaError::invalid(format!(
                        "workflow {name:?} step {:?}: retries are allowed only on read-only tools; {tool:?} \
                         changes state, so a failure is left for an operator instead of being re-run",
                        step.name
                    )));
                }
            }
            let mut reachable = BTreeSet::new();
            let mut direct = BTreeSet::new();
            for need in self.needs(i) {
                let Some(prior) = ancestors.get(need.as_str()) else {
                    return Err(UaError::invalid(format!(
                        "workflow {name:?} step {:?}: needs must name earlier steps, got {need:?}",
                        step.name
                    )));
                };
                if !direct.insert(need.as_str()) {
                    return Err(UaError::invalid(format!(
                        "workflow {name:?} step {:?}: duplicate dependency {need:?}",
                        step.name
                    )));
                }
                reachable.insert(need.as_str());
                reachable.extend(prior.iter().copied());
            }
            if let Some(when) = &step.when {
                if !matches!(when.is.as_str(), "done" | "failed" | "skipped") {
                    return Err(UaError::invalid(format!(
                        "workflow {name:?} step {:?}: when.is must be \"done\", \"failed\", or \"skipped\", got {:?}",
                        step.name, when.is
                    )));
                }
                if !direct.contains(when.step.as_str()) {
                    return Err(UaError::invalid(format!(
                        "workflow {name:?} step {:?}: when.step {:?} must name a direct dependency of this step",
                        step.name, when.step
                    )));
                }
                if when.is == "failed" && !continues.get(when.step.as_str()).copied().unwrap_or(false) {
                    return Err(UaError::invalid(format!(
                        "workflow {name:?} step {:?}: when {{ step: {:?}, is: \"failed\" }} requires step {:?} \
                         to declare on_failure: continue",
                        step.name, when.step, when.step
                    )));
                }
            }
            for path in placeholders(&step.args) {
                let mut parts = path.split('.');
                match (parts.next(), parts.next()) {
                    (Some("inputs"), Some(input)) if declared.contains(input) => {}
                    (Some("steps"), Some(prior)) if reachable.contains(prior) => {}
                    _ => {
                        return Err(UaError::invalid(format!(
                            "workflow {name:?} step {:?} references {{{{ {path} }}}}: only declared inputs and \
                             direct or transitive dependencies can be referenced",
                            step.name
                        )));
                    }
                }
            }
            if ancestors.insert(step.name.as_str(), reachable).is_some() {
                return Err(UaError::invalid(format!(
                    "workflow {name:?} has duplicate step name {:?}",
                    step.name
                )));
            }
            continues.insert(step.name.as_str(), step.continues_on_failure());
        }
        Ok(())
    }
}

fn placeholders(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![v];
    while let Some(v) = stack.pop() {
        match v {
            Value::String(s) => out.extend(EMBEDDED_RE.captures_iter(s).map(|c| c[1].to_string())),
            Value::Array(a) => stack.extend(a.iter()),
            Value::Object(o) => stack.extend(o.values()),
            _ => {}
        }
    }
    out
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDefinition {
    name: Option<String>,
    description: Option<String>,
    #[serde(default)]
    inputs: Option<Vec<String>>,
    steps: Option<Vec<RawStep>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStep {
    name: String,
    tool: String,
    #[serde(default)]
    args: Option<Value>,
    #[serde(default)]
    retries: Option<u32>,
    #[serde(default)]
    needs: Vec<String>,
    #[serde(default)]
    on_failure: Option<String>,
    #[serde(default)]
    when: Option<WhenDef>,
}

pub(crate) fn check_name(name: &str) -> UaResult<()> {
    if NAME_RE.is_match(name) {
        Ok(())
    } else {
        Err(UaError::invalid(format!(
            "workflow name {name:?} is invalid (letters, digits, hyphen and underscore only)"
        )))
    }
}

fn definition_files(cfg: &Config) -> Vec<std::path::PathBuf> {
    let mut files: Vec<_> = std::fs::read_dir(cfg.workflow_dir())
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "yaml") && p.is_file())
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
}

fn parse_definition(name: &str, text: &str) -> UaResult<Definition> {
    let doc: Value = serde_saphyr::from_str(text)
        .map_err(|e| UaError::invalid(format!("workflow {name:?} is not valid YAML: {e}")))?;
    let Some(obj) = doc.as_object() else {
        return Err(UaError::invalid(format!("workflow {name:?} must be a YAML mapping")));
    };
    if obj.contains_key("roles") {
        return Err(UaError::invalid(format!(
            "workflow {name:?} is a role workflow; role workflows are not supported by this hub"
        )));
    }
    let raw: RawDefinition = serde_json::from_value(doc)
        .map_err(|e| UaError::invalid(format!("workflow {name:?} has an invalid shape: {e}")))?;
    if let Some(declared) = &raw.name
        && declared != name
    {
        return Err(UaError::invalid(format!(
            "workflow {name:?} declares name {declared:?}; the name must match the file stem"
        )));
    }
    let steps = raw.steps.unwrap_or_default();
    let def = Definition {
        name: name.to_string(),
        description: raw.description,
        inputs: raw.inputs.unwrap_or_default(),
        steps: steps
            .into_iter()
            .map(|s| StepDef {
                name: s.name,
                tool: Some(s.tool),
                args: s.args.unwrap_or_else(|| json!({})),
                retries: s.retries.unwrap_or(0),
                needs: s.needs,
                gate: None,
                // `stop` is the default and is omitted from the canonical form.
                on_failure: match s.on_failure.as_deref() {
                    Some("stop") | None => None,
                    _ => s.on_failure,
                },
                when: s.when,
            })
            .collect(),
    };
    def.validate(true)?;
    Ok(def)
}

/// Load and validate the reviewed definition `name`.
pub(crate) fn load_definition(cfg: &Config, name: &str) -> UaResult<Definition> {
    check_name(name)?;
    let dir = cfg.workflow_dir();
    let path = dir.join(format!("{name}.yaml"));
    let meta = std::fs::metadata(&path).ok().filter(|m| m.is_file());
    let Some(meta) = meta else {
        let available: Vec<String> = definition_files(cfg)
            .iter()
            .filter_map(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
            .collect();
        return Err(UaError::not_found(format!(
            "no workflow definition {name:?}; available: {}",
            if available.is_empty() { "(none)".to_string() } else { available.join(", ") }
        )));
    };
    if meta.len() > MAX_DEFINITION_BYTES {
        return Err(UaError::invalid(format!(
            "workflow {name:?} is larger than {MAX_DEFINITION_BYTES} bytes"
        )));
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|e| UaError::invalid(format!("cannot read workflow {name:?}: {e}")))?;
    parse_definition(name, &text)
}

/// Every definition in the directory, unparseable ones included.
pub(crate) fn list_definitions(cfg: &Config) -> Vec<Value> {
    definition_files(cfg)
        .into_iter()
        .filter_map(|path| {
            let name = path.file_stem()?.to_string_lossy().into_owned();
            if !NAME_RE.is_match(&name) {
                return None;
            }
            let entry = match load_definition(cfg, &name) {
                Ok(def) => json!({
                    "name": name,
                    "description": def.description,
                    "steps": def.steps.iter().map(|s| s.name.clone()).collect::<Vec<_>>(),
                    "inputs": def.inputs,
                    "needs": def.steps.iter().enumerate()
                        .map(|(i, step)| (&step.name, def.needs(i))).collect::<BTreeMap<_, _>>(),
                }),
                Err(e) => json!({
                    "name": name,
                    "description": "(unparseable definition)",
                    "steps": Value::Null,
                    "inputs": [],
                    "error": e.to_string(),
                }),
            };
            Some(entry)
        })
        .collect()
}

/// Check supplied inputs against the declared list: all present, none extra.
pub(crate) fn check_inputs(def: &Definition, inputs: &Map<String, Value>) -> UaResult<()> {
    let missing: Vec<&str> =
        def.inputs.iter().filter(|k| !inputs.contains_key(k.as_str())).map(String::as_str).collect();
    if !missing.is_empty() {
        return Err(UaError::invalid(format!(
            "workflow {:?} missing required inputs: {}",
            def.name,
            missing.join(", ")
        )));
    }
    let unknown: Vec<&str> =
        inputs.keys().filter(|k| !def.inputs.iter().any(|d| d == *k)).map(String::as_str).collect();
    if !unknown.is_empty() {
        return Err(UaError::invalid(format!(
            "workflow {:?} got undeclared inputs: {} (declare them in the definition's `inputs` list)",
            def.name,
            unknown.join(", ")
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Substitution

fn resolve_path(scope: &Value, dotted: &str) -> UaResult<Value> {
    let mut cur = scope;
    for part in dotted.split('.') {
        cur = cur.get(part).ok_or_else(|| {
            UaError::invalid(format!(
                "cannot resolve {{{{ {dotted} }}}}: {part:?} not found; data passing is explicit, only declared \
                 inputs and earlier step results are available"
            ))
        })?;
    }
    Ok(cur.clone())
}

fn apply_filter(v: Value, filter: Option<&str>) -> UaResult<Value> {
    match filter {
        None => Ok(v),
        Some("sha256") => {
            let text = match &v {
                Value::String(s) => s.clone(),
                other => serde_json::to_string(other).unwrap_or_default(),
            };
            Ok(Value::String(sha256_hex(&text)))
        }
        Some(other) => Err(UaError::invalid(format!("unknown placeholder filter {other:?}"))),
    }
}

/// Substitute `{{ path }}` placeholders. A string that is exactly one
/// placeholder takes the referenced value with its type; placeholders inside
/// a longer string interpolate as text. `{{ path | sha256 }}` gives the
/// SHA-256 of the value's text.
pub(crate) fn substitute(v: &Value, scope: &Value) -> UaResult<Value> {
    match v {
        Value::String(s) => {
            if let Some(c) = WHOLE_RE.captures(s) {
                return apply_filter(resolve_path(scope, &c[1])?, c.get(2).map(|m| m.as_str()));
            }
            let mut out = String::with_capacity(s.len());
            let mut last = 0;
            for c in EMBEDDED_RE.captures_iter(s) {
                let m = c.get(0).expect("whole match");
                out.push_str(&s[last..m.start()]);
                let val = apply_filter(resolve_path(scope, &c[1])?, c.get(2).map(|m| m.as_str()))?;
                match val {
                    Value::String(t) => out.push_str(&t),
                    other => out.push_str(&other.to_string()),
                }
                last = m.end();
            }
            out.push_str(&s[last..]);
            Ok(Value::String(out))
        }
        Value::Array(a) => Ok(Value::Array(a.iter().map(|x| substitute(x, scope)).collect::<UaResult<_>>()?)),
        Value::Object(o) => {
            let mut m = Map::new();
            for (k, x) in o {
                m.insert(k.clone(), substitute(x, scope)?);
            }
            Ok(Value::Object(m))
        }
        other => Ok(other.clone()),
    }
}

// ---------------------------------------------------------------------------
// Runs

/// Store a new run in organization `org` (the caller's, or for a routine's
/// fire the routine's). Nothing executes until [`execute`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn create_run(
    hub: &Hub,
    caller: &Caller,
    org: &str,
    run_id: &str,
    kind: &str,
    def: &Definition,
    inputs: &Map<String, Value>,
    task_id: Option<i64>,
) -> UaResult<()> {
    let (owner, owner_profile) = (caller.label.clone(), caller.profile.as_str().to_string());
    let (run_id, kind, org) = (run_id.to_string(), kind.to_string(), org.to_string());
    let (name, digest) = (def.name.clone(), def.digest());
    let definition = serde_json::to_string(def)?;
    let inputs_text = serde_json::to_string(inputs)?;
    let inputs_sha256 = sha256_hex(&inputs_text);
    hub.db()
        .write_async(move |tx| {
            store::create_run(
                tx,
                &NewRun {
                    org_id: &org,
                    run_id: &run_id,
                    kind: &kind,
                    name: &name,
                    definition_digest: &digest,
                    definition: &definition,
                    inputs_text: &inputs_text,
                    inputs_sha256: &inputs_sha256,
                    task_id,
                    owner: &owner,
                    owner_profile: &owner_profile,
                },
            )
        })
        .await
}

/// What happened to one run of [`execute`].
#[derive(Debug, Clone, Default)]
pub(crate) struct Report {
    pub run_id: String,
    /// `done`, `failed`, `pending-approval`, `denied`, `indeterminate` or `conflict`.
    pub status: String,
    /// Refusal code: `resume_in_flight`, `lease_lost`, `approval_denied`, `step_outcome_unknown`, ...
    pub code: Option<String>,
    pub error: Option<String>,
    /// One entry per step that has a checkpoint, in definition order.
    pub steps: Vec<Value>,
    /// One entry per persisted skipped step, in definition order (omitted from
    /// JSON reports when empty for linear parity).
    pub skips: Vec<Value>,
    /// Outputs of `done` steps by step name.
    pub outputs: Map<String, Value>,
    pub approval_id: Option<i64>,
    pub pending_step: Option<String>,
    /// The run had already finished; nothing was executed.
    pub duplicate: bool,
}

enum Outcome {
    Done(Value),
    Pending { approval_id: i64, error: String },
    Denied { code: String, error: String },
    Failed(String),
    Indeterminate(String),
}

impl Outcome {
    fn status(&self) -> &'static str {
        match self {
            Outcome::Done(_) => "done",
            Outcome::Pending { .. } => "pending-approval",
            Outcome::Denied { .. } => "denied",
            Outcome::Failed(_) => "failed",
            Outcome::Indeterminate(_) => "indeterminate",
        }
    }
}

fn step_reports_from(
    latest: &BTreeMap<String, CheckpointRow>,
    def: &Definition,
) -> (Vec<Value>, Map<String, Value>) {
    let mut steps = Vec::new();
    let mut outputs = Map::new();
    for step in &def.steps {
        let Some(cp) = latest.get(&step.name) else { continue };
        let mut entry = json!({
            "name": cp.step_name,
            "tool": cp.tool,
            "status": cp.status,
            "attempts": cp.attempts,
            "error": cp.error,
        });
        if let Some(id) = cp.approval_id {
            entry["approval_id"] = json!(id);
        }
        if cp.status == "done" {
            let result = cp.output.clone().unwrap_or(Value::Null);
            entry["result"] = result.clone();
            entry["output_digest"] = json!(cp.output_digest);
            outputs.insert(cp.step_name.clone(), result);
        }
        steps.push(entry);
    }
    (steps, outputs)
}

fn skip_reports_from(skips: &BTreeMap<(String, i64), SkipRow>, def: &Definition) -> Vec<Value> {
    let mut out = Vec::new();
    for step in &def.steps {
        if let Some(sk) = skips.get(&(step.name.clone(), 0)) {
            out.push(json!({
                "name": sk.step_name,
                "reason": sk.reason,
                "created_at": sk.created_at,
            }));
        }
    }
    out
}

fn lease_deadline() -> String {
    let ts = jiff::Timestamp::now()
        .checked_add(jiff::SignedDuration::from_secs(LEASE_SECONDS))
        .unwrap_or_else(|_| jiff::Timestamp::now());
    ua_core::time::format_ts(ts)
}

/// Refuse to run a step of a run in organization `run_org` as a caller of
/// another organization. A gated step's approval payload binds the run's
/// organization, but [`approvals::gate`] parks and matches in the caller's,
/// so a mismatch would check one organization and park in another. This
/// fails closed rather than rebuilding the caller in the run's organization:
/// a caller is only ever built by the resolver, and `org_guard` forbids
/// assigning another organization to one here.
pub(crate) fn require_caller_in_run_org(caller: &Caller, run_org: &str) -> UaResult<()> {
    if caller.org_id == run_org {
        return Ok(());
    }
    Err(UaError::internal(format!(
        "workflow run is in organization {run_org:?} but its caller is in {:?}; refusing to run it",
        caller.org_id
    )))
}

/// Inject the deterministic workflow idempotency key (`wf:{run_id}:{step}:{iter}`)
/// when the tool declares `ToolDef::idempotency_arg` and the substituted args
/// do not already carry a non-empty string for that field.
fn prepare_step_args(
    args: Value,
    idempotency_arg: Option<&str>,
    run_id: &str,
    step_name: &str,
    iteration: i64,
) -> (Value, Option<String>) {
    let Some(arg_name) = idempotency_arg else {
        return (args, None);
    };
    let mut out = args;
    let existing = out
        .as_object()
        .and_then(|m| m.get(arg_name))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(key) = existing {
        return (out, Some(key));
    }
    let key = format!("wf:{run_id}:{step_name}:{iteration}");
    if let Some(obj) = out.as_object_mut() {
        obj.insert(arg_name.to_string(), Value::String(key.clone()));
    }
    (out, Some(key))
}

/// Execute (or continue) a run as `caller` until it finishes, fails, is
/// denied or waits on an approval.
pub(crate) async fn execute(hub: &Hub, caller: &Caller, run: &RunRow, def: &Definition) -> UaResult<Report> {
    // Before the lease: a refused run is left exactly as it was.
    require_caller_in_run_org(caller, &run.org_id)?;
    let token = new_run_id();
    let (rid, tok, org, deadline) = (run.run_id.clone(), token.clone(), run.org_id.clone(), lease_deadline());
    let acquired =
        hub.db().write_async(move |tx| store::acquire_lease(tx, &org, &rid, &tok, &deadline)).await?;
    match acquired {
        AcquireLease::Held => {}
        AcquireLease::Finished => return finished_report(hub, run, def, "done", None, true).await,
        AcquireLease::Busy => {
            let mut report = finished_report(hub, run, def, "conflict", None, false).await?;
            report.code = Some("resume_in_flight".into());
            report.error = Some("another executor holds this run; try again shortly".into());
            return Ok(report);
        }
    }
    match run_steps(hub, caller, run, def, &token).await {
        Ok(report) => Ok(report),
        Err(e) => {
            // Best effort: release the lease so a retry is not blocked for the
            // lease period by an internal error.
            let (rid, tok, msg, org) = (run.run_id.clone(), token.clone(), e.to_string(), run.org_id.clone());
            let _ = hub
                .db()
                .write_async(move |tx| store::release_lease_on_error(tx, &org, &rid, &tok, &msg))
                .await;
            Err(e)
        }
    }
}

/// Terminal outcome of a step within the current pass or restored from durable
/// state (`workflow_checkpoints` / `workflow_node_skips` / reconciled failed
/// attempts). `indeterminate` counts as `Failed` for propagation and `when`
/// evaluation (`docs/workflow-graph.md` §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepTerminal {
    Done,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepDecision {
    Waiting,
    Ready,
    Skip(&'static str),
}

/// Decide whether step `idx` (not yet in `terminals`) is waiting on an
/// undecided direct need, ready to execute, or decidably skipped
/// (`docs/workflow-graph.md` §§4-5).
fn decide_step(def: &Definition, idx: usize, terminals: &BTreeMap<String, StepTerminal>) -> StepDecision {
    let step = &def.steps[idx];
    let needs = def.needs(idx);
    if !needs.iter().all(|n| terminals.contains_key(n)) {
        return StepDecision::Waiting;
    }
    match &step.when {
        None => {
            if needs.iter().any(|n| terminals.get(n) == Some(&StepTerminal::Failed)) {
                StepDecision::Skip("need_failed")
            } else if needs.iter().any(|n| terminals.get(n) == Some(&StepTerminal::Skipped)) {
                StepDecision::Skip("need_skipped")
            } else {
                StepDecision::Ready
            }
        }
        Some(when) => {
            // Any *other* direct need (`!= when.step`) that failed or was
            // skipped propagates before `when` is evaluated (§5).
            if needs
                .iter()
                .filter(|n| n.as_str() != when.step.as_str())
                .any(|n| terminals.get(n) == Some(&StepTerminal::Failed))
            {
                return StepDecision::Skip("need_failed");
            }
            if needs
                .iter()
                .filter(|n| n.as_str() != when.step.as_str())
                .any(|n| terminals.get(n) == Some(&StepTerminal::Skipped))
            {
                return StepDecision::Skip("need_skipped");
            }
            let target = terminals.get(&when.step).copied();
            let matched = matches!(
                (when.is.as_str(), target),
                ("done", Some(StepTerminal::Done))
                    | ("failed", Some(StepTerminal::Failed))
                    | ("skipped", Some(StepTerminal::Skipped))
            );
            if matched { StepDecision::Ready } else { StepDecision::Skip("condition") }
        }
    }
}

/// The lowest definition index that is decidably ready to execute and has not
/// yet reached a terminal state. Deterministic ready-set scheduling: one
/// executor, definition order (`docs/workflow-graph.md` §4).
fn next_ready(def: &Definition, terminals: &BTreeMap<String, StepTerminal>) -> Option<usize> {
    def.steps
        .iter()
        .enumerate()
        .find(|(i, step)| {
            !terminals.contains_key(&step.name) && decide_step(def, *i, terminals) == StepDecision::Ready
        })
        .map(|(i, _)| i)
}

/// Persist all decidable skips in definition order to a fixed point before
/// selecting the next runnable step (`docs/workflow-graph.md` §4).
/// Returns `Ok(false)` when the lease was lost without recording the skip.
async fn drain_skips(
    hub: &Hub,
    caller: &Caller,
    run: &RunRow,
    def: &Definition,
    token: &str,
    terminals: &mut BTreeMap<String, StepTerminal>,
) -> UaResult<bool> {
    loop {
        let mut progressed = false;
        for (i, step) in def.steps.iter().enumerate() {
            if terminals.contains_key(&step.name) {
                continue;
            }
            if let StepDecision::Skip(reason) = decide_step(def, i, terminals) {
                let (org, rid, tok, deadline) =
                    (run.org_id.clone(), run.run_id.clone(), token.to_string(), lease_deadline());
                let (sname, label) = (step.name.clone(), caller.label.clone());
                let recorded = hub
                    .db()
                    .write_async(move |tx| {
                        store::record_skip(
                            tx,
                            &RecordSkip {
                                org_id: &org,
                                run_id: &rid,
                                lease_token: &tok,
                                lease_expires_at: &deadline,
                                step_name: &sname,
                                iteration: 0,
                                reason,
                                originator: &label,
                            },
                        )
                    })
                    .await?;
                if !recorded {
                    return Ok(false);
                }
                terminals.insert(step.name.clone(), StepTerminal::Skipped);
                progressed = true;
            }
        }
        if !progressed {
            return Ok(true);
        }
    }
}

async fn finished_report(
    hub: &Hub,
    run: &RunRow,
    def: &Definition,
    status: &str,
    error: Option<String>,
    duplicate: bool,
) -> UaResult<Report> {
    let (rid, d, org) = (run.run_id.clone(), def.clone(), run.org_id.clone());
    let (steps, skips, outputs) = hub
        .db()
        .read_async(move |c| {
            let latest = store::latest_checkpoints(c, &org, &rid)?;
            let skip_rows = store::list_skips(c, &org, &rid)?;
            let (steps, outputs) = step_reports_from(&latest, &d);
            let skips = skip_reports_from(&skip_rows, &d);
            Ok((steps, skips, outputs))
        })
        .await?;
    Ok(Report {
        run_id: run.run_id.clone(),
        status: status.into(),
        error,
        steps,
        skips,
        outputs,
        duplicate,
        ..Report::default()
    })
}

fn classify(err: &UaError) -> Option<Outcome> {
    match err {
        UaError::ApprovalRequired { approval_id, .. } => {
            Some(Outcome::Pending { approval_id: *approval_id, error: err.to_string() })
        }
        UaError::Denied { reason_code, .. } => {
            Some(Outcome::Denied { code: reason_code.clone(), error: err.to_string() })
        }
        UaError::Unauthenticated(_) => {
            Some(Outcome::Denied { code: "unauthenticated".into(), error: err.to_string() })
        }
        _ => None,
    }
}

/// Evaluate `step.gate` (if declared) over the pre-injection substituted `args`
/// so in-flight gated approvals stay valid across idempotency-key injection.
/// Returns `None` when the step may proceed, or `Some(Outcome)` when stopped.
async fn evaluate_step_gate(
    hub: &Hub,
    caller: &Caller,
    run: &RunRow,
    step: &StepDef,
    args: &Value,
) -> Option<Outcome> {
    let gate = step.gate.as_ref()?;
    // `execute` refused a caller outside the run's organization; check
    // again where it matters, so the approval below is parked in the
    // organization its payload binds.
    if let Err(e) = require_caller_in_run_org(caller, &run.org_id) {
        return Some(Outcome::Failed(e.to_string()));
    }
    // The payload binds the run's organization, so a pass is never
    // consumed across organizations.
    let payload = json!({
        "org_id": run.org_id,
        "run_id": run.run_id,
        "step": step.name,
        "tool": step.tool,
        "args_sha256": sha256_hex(&approvals::canonical_payload(args)),
    });
    let (h, c, g) = (hub.clone(), caller.clone(), gate.clone());
    let gated = hub.db().write_async(move |tx| approvals::gate(tx, h.cfg(), &c, &g, &payload)).await;
    match gated {
        Ok(GateOutcome::Pass { .. }) => None,
        Ok(GateOutcome::Pending { approval_id }) => Some(Outcome::Pending {
            approval_id,
            error: format!("waiting on approval {approval_id} for {gate}"),
        }),
        Ok(GateOutcome::Denied { approval_id, reason }) => Some(Outcome::Denied {
            code: "approval_denied".into(),
            error: format!("approval {approval_id} was denied: {}", reason.unwrap_or_default()),
        }),
        Err(e) => Some(Outcome::Failed(e.to_string())),
    }
}

/// Run a local step or read-only tool step (no write-ahead attempt row).
async fn run_non_mutating(
    hub: &Hub,
    caller: &Caller,
    run: &RunRow,
    step: &StepDef,
    args: Value,
) -> (Outcome, i64) {
    if let Some(stopped) = evaluate_step_gate(hub, caller, run, step, &args).await {
        return (stopped, 0);
    }
    let Some(tool) = &step.tool else { return (Outcome::Done(args), 1) };
    let max_attempts = i64::from(step.retries) + 1;
    let mut attempts = 0;
    let mut last_error = String::new();
    while attempts < max_attempts {
        attempts += 1;
        match registry().call(hub, caller, tool, args.clone()).await {
            Ok(v) => {
                let size = serde_json::to_string(&v).map(|s| s.len()).unwrap_or(usize::MAX);
                if size > MAX_OUTPUT_BYTES {
                    return (
                        Outcome::Indeterminate(format!(
                            "{tool} ran but its output ({size} bytes) exceeds the {MAX_OUTPUT_BYTES}-byte \
                             checkpoint limit; verify its effects before resuming"
                        )),
                        attempts,
                    );
                }
                return (Outcome::Done(v), attempts);
            }
            Err(e) => {
                if let Some(outcome) = classify(&e) {
                    return (outcome, attempts);
                }
                last_error = e.to_string();
            }
        }
    }
    (Outcome::Failed(last_error), attempts)
}

/// Run one state-changing tool call (single attempt, never auto-retried).
async fn run_mutating_call(hub: &Hub, caller: &Caller, tool: &str, final_args: Value) -> (Outcome, i64) {
    match registry().call(hub, caller, tool, final_args).await {
        Ok(v) => {
            let size = serde_json::to_string(&v).map(|s| s.len()).unwrap_or(usize::MAX);
            if size > MAX_OUTPUT_BYTES {
                return (
                    Outcome::Indeterminate(format!(
                        "{tool} ran but its output ({size} bytes) exceeds the {MAX_OUTPUT_BYTES}-byte \
                         checkpoint limit; verify its effects before resuming"
                    )),
                    1,
                );
            }
            (Outcome::Done(v), 1)
        }
        Err(e) => {
            if let Some(outcome) = classify(&e) {
                return (outcome, 1);
            }
            (
                Outcome::Indeterminate(format!(
                    "{tool} failed and may have changed state before it did; it is not retried automatically. \
                     Verify its effects, then resume or reconcile the run: {e}"
                )),
                1,
            )
        }
    }
}

/// One step's checkpoint inputs, bundled to keep [`checkpoint`]'s argument
/// list readable. `next_step` is the lowest ready definition index after this
/// outcome (or `steps.len()` when nothing is ready); it is written for
/// compatibility and never read back — resume re-derives the ready set from
/// done checkpoints.
struct StepCheckpoint<'a> {
    token: &'a str,
    idx: usize,
    step: &'a StepDef,
    result: &'a (Outcome, i64),
    next_step: i64,
    attempt_id: Option<i64>,
}

/// Record one step outcome (lease-fenced Tx 2). Returns false when the lease
/// was lost without inserting into `workflow_checkpoints` (L30).
async fn checkpoint(hub: &Hub, caller: &Caller, run: &RunRow, cp: &StepCheckpoint<'_>) -> UaResult<bool> {
    let (outcome, attempts) = (&cp.result.0, cp.result.1);
    let (output, digest) = match outcome {
        Outcome::Done(v) => {
            let text = serde_json::to_string(v)?;
            let digest = sha256_hex(&text);
            (Some(text), Some(digest))
        }
        _ => (None, None),
    };
    let (error, approval_id) = match outcome {
        Outcome::Done(_) => (None, None),
        Outcome::Pending { approval_id, error } => (Some(error.clone()), Some(*approval_id)),
        Outcome::Denied { error, .. } | Outcome::Failed(error) | Outcome::Indeterminate(error) => {
            (Some(error.clone()), None)
        }
    };
    let status = outcome.status();
    let (rid, tok, label) = (run.run_id.clone(), cp.token.to_string(), caller.label.clone());
    let (name, tool, org) = (cp.step.name.clone(), cp.step.tool.clone(), run.org_id.clone());
    let (idx, next_step, attempt_id, deadline) =
        (cp.idx as i64, cp.next_step, cp.attempt_id, lease_deadline());
    hub.db()
        .write_async(move |tx| {
            store::settle_step(
                tx,
                &SettleStep {
                    org_id: &org,
                    run_id: &rid,
                    lease_token: &tok,
                    lease_expires_at: &deadline,
                    next_step,
                    step_index: idx,
                    step_name: &name,
                    iteration: 0,
                    tool: tool.as_deref(),
                    status,
                    attempts,
                    output: output.as_deref(),
                    output_digest: digest.as_deref(),
                    error: error.as_deref(),
                    approval_id,
                    attempt_id,
                    originator: &label,
                },
            )
        })
        .await
}

struct ResumeState {
    latest: BTreeMap<String, CheckpointRow>,
    done: BTreeSet<String>,
    done_outputs: Map<String, Value>,
    /// Persisted skips (`workflow_node_skips` for `iteration = 0`).
    skips: BTreeSet<String>,
    /// Pre-existing terminal failures (`reconciled_outcome = 'failed'`, or an
    /// `on_failure: continue` failure/indeterminate step that already has a
    /// downstream skip or compensating step recorded).
    terminal_failed: BTreeMap<String, (&'static str, String)>,
}

async fn load_resume_state(hub: &Hub, run: &RunRow, def: &Definition) -> UaResult<ResumeState> {
    let (org, rid, def_clone) = (run.org_id.clone(), run.run_id.clone(), def.clone());
    hub.db()
        .read_async(move |c| {
            let latest = store::latest_checkpoints(c, &org, &rid)?;
            let (_, done_outputs) = step_reports_from(&latest, &def_clone);
            let done: BTreeSet<String> = done_outputs.keys().cloned().collect();
            let skip_rows = store::list_skips(c, &org, &rid)?;
            let skips: BTreeSet<String> =
                skip_rows.into_keys().filter(|(_, iter)| *iter == 0).map(|(name, _)| name).collect();
            let reconciled_failed = store::reconciled_failed_steps(c, &org, &rid)?;

            let mut terminal_failed: BTreeMap<String, (&'static str, String)> = BTreeMap::new();
            for step in &def_clone.steps {
                if done.contains(&step.name) || skips.contains(&step.name) {
                    continue;
                }
                if let Some(note) = reconciled_failed.get(&step.name) {
                    let err = latest
                        .get(&step.name)
                        .and_then(|cp| cp.error.clone())
                        .unwrap_or_else(|| note.clone());
                    terminal_failed.insert(step.name.clone(), ("failed", err));
                    continue;
                }
                let cp_status = latest.get(&step.name).map(|cp| cp.status.as_str());
                let open = store::open_attempt(c, &org, &rid, &step.name, 0)?;
                let has_failure = matches!(cp_status, Some("failed" | "indeterminate"))
                    || open
                        .as_ref()
                        .is_some_and(|a| matches!(a.status.as_str(), "indeterminate" | "outcome_unknown"));
                if has_failure && step.continues_on_failure() {
                    let dependents = def_clone.direct_dependents(&step.name);
                    if !dependents.is_empty()
                        && store::has_downstream_skip_or_compensating(c, &org, &rid, &dependents)?
                    {
                        let status = if cp_status == Some("indeterminate")
                            || open.as_ref().is_some_and(|a| a.status != "failed")
                        {
                            "indeterminate"
                        } else {
                            "failed"
                        };
                        let err = latest
                            .get(&step.name)
                            .and_then(|cp| cp.error.clone())
                            .unwrap_or_else(|| format!("step {:?} failed", step.name));
                        terminal_failed.insert(step.name.clone(), (status, err));
                    }
                }
            }

            Ok(ResumeState { latest, done, done_outputs, skips, terminal_failed })
        })
        .await
}

async fn run_steps(
    hub: &Hub,
    caller: &Caller,
    run: &RunRow,
    def: &Definition,
    token: &str,
) -> UaResult<Report> {
    let resume = load_resume_state(hub, run, def).await?;
    let mut terminals: BTreeMap<String, StepTerminal> = BTreeMap::new();
    for name in &resume.done {
        terminals.insert(name.clone(), StepTerminal::Done);
    }
    for name in &resume.skips {
        terminals.entry(name.clone()).or_insert(StepTerminal::Skipped);
    }
    let mut steps_scope = Map::new();
    for (name, out) in &resume.done_outputs {
        steps_scope.insert(name.clone(), as_scope_value(out));
    }
    let mut scope =
        json!({ "inputs": Value::Object(run.inputs.clone()), "steps": Value::Object(steps_scope) });

    let mut final_status = "done";
    let mut code = None;
    let mut error = None;
    let mut approval_id = None;
    let mut pending_step = None;

    // Terminal-failure precedence (§4 & §5c): initialize final_status/error
    // from the earliest pre-existing terminal failure so finishing independent
    // branches or compensating steps can never flip the run back to `done`. If
    // any pre-existing terminal failure has `on_failure: stop`, halt
    // immediately without running further steps.
    let mut stop_immediately = false;
    for step in &def.steps {
        if let Some((st, err)) = resume.terminal_failed.get(&step.name) {
            terminals.insert(step.name.clone(), StepTerminal::Failed);
            if final_status == "done" {
                final_status = *st;
                error = Some(err.clone());
            }
            if !step.continues_on_failure() {
                stop_immediately = true;
            }
        }
    }

    if !stop_immediately {
        loop {
            if !drain_skips(hub, caller, run, def, token, &mut terminals).await? {
                return lease_lost_report(hub, run, def).await;
            }
            let Some(idx) = next_ready(def, &terminals) else { break };
            let step = &def.steps[idx];
            let args = match substitute(&step.args, &scope) {
                Ok(a) => a,
                Err(e) => {
                    let result = (Outcome::Failed(e.to_string()), 0);
                    let cp = StepCheckpoint {
                        token,
                        idx,
                        step,
                        result: &result,
                        next_step: idx as i64,
                        attempt_id: None,
                    };
                    if !checkpoint(hub, caller, run, &cp).await? {
                        return lease_lost_report(hub, run, def).await;
                    }
                    if step.continues_on_failure() {
                        terminals.insert(step.name.clone(), StepTerminal::Failed);
                        if final_status == "done" {
                            final_status = "failed";
                            error = Some(e.to_string());
                        }
                        continue;
                    }
                    final_status = "failed";
                    error = Some(e.to_string());
                    break;
                }
            };

            let tool_meta = step.tool.as_deref().map(|t| {
                let def = registry().get(t);
                let read_only = def.is_some_and(|d| d.read_only);
                let idempotency_arg = def.and_then(|d| d.idempotency_arg);
                (t, read_only, idempotency_arg)
            });

            let (result, attempt_id) = match tool_meta {
                // Local step or read-only tool: no write-ahead attempt row.
                None | Some((_, true, _)) => (run_non_mutating(hub, caller, run, step, args).await, None),
                // State-changing tool: two-transaction lease-fenced G4 protocol.
                Some((tool_name, false, idempotency_arg)) => {
                    let (final_args, idem_key) =
                        prepare_step_args(args.clone(), idempotency_arg, &run.run_id, &step.name, 0);
                    let args_digest = sha256_hex(&ua_core::canonical::to_string(&final_args));
                    let (org, rid, sname) = (run.org_id.clone(), run.run_id.clone(), step.name.clone());
                    let open =
                        hub.db().read_async(move |c| store::open_attempt(c, &org, &rid, &sname, 0)).await?;

                    let supersede_id = match open {
                        None => None,
                        Some(att)
                            if idempotency_arg.is_some()
                                && att.status != "outcome_unknown"
                                && idem_key.is_some()
                                && att.idempotency_key == idem_key
                                && att.args_digest == args_digest =>
                        {
                            // Case A: deterministic replay with identical key & args.
                            Some(att.id)
                        }
                        Some(att) => {
                            // Case B: non-idempotent tool, mismatched args_digest,
                            // or already `outcome_unknown` — fail closed until
                            // explicitly reconciled via `workflow_step_reconcile`.
                            let reason = if att.status == "started" {
                                let msg = if idempotency_arg.is_some() && att.args_digest != args_digest {
                                    format!(
                                        "step_outcome_unknown: prior attempt of {tool_name} did not settle and \
                                     its arguments changed before resume; verify its effects and call \
                                     workflow_step_reconcile before resuming"
                                    )
                                } else {
                                    format!(
                                        "step_outcome_unknown: prior attempt of {tool_name} did not settle \
                                     before crash or lease expiry; verify its effects and call \
                                     workflow_step_reconcile before resuming"
                                    )
                                };
                                let (org, rid, tok, deadline) = (
                                    run.org_id.clone(),
                                    run.run_id.clone(),
                                    token.to_string(),
                                    lease_deadline(),
                                );
                                let (sname, tname, label, err_copy) = (
                                    step.name.clone(),
                                    tool_name.to_string(),
                                    caller.label.clone(),
                                    msg.clone(),
                                );
                                let marked = hub
                                    .db()
                                    .write_async(move |tx| {
                                        store::mark_attempt_outcome_unknown(
                                            tx,
                                            &MarkOutcomeUnknown {
                                                org_id: &org,
                                                run_id: &rid,
                                                lease_token: &tok,
                                                lease_expires_at: &deadline,
                                                next_step: idx as i64,
                                                step_index: idx as i64,
                                                step_name: &sname,
                                                iteration: 0,
                                                tool: &tname,
                                                attempts: att.attempt,
                                                attempt_id: att.id,
                                                error: &err_copy,
                                                originator: &label,
                                            },
                                        )
                                    })
                                    .await?;
                                if !marked {
                                    return lease_lost_report(hub, run, def).await;
                                }
                                msg
                            } else {
                                resume.latest.get(&step.name).and_then(|cp| cp.error.clone()).unwrap_or_else(
                                    || {
                                        format!(
                                            "step_outcome_unknown: step {:?} ({tool_name}) has an unresolved \
                                         {:?} attempt; call workflow_step_reconcile before resuming",
                                            step.name, att.status
                                        )
                                    },
                                )
                            };
                            final_status = "indeterminate";
                            code = Some("step_outcome_unknown".into());
                            error = Some(reason);
                            break;
                        }
                    };

                    // Approval gate runs BEFORE Tx 1 so pending/denied gates never
                    // create an `outcome_unknown` blocker, and Case A replay after
                    // a consumed one-time pass parks a fresh approval.
                    if let Some(stopped) = evaluate_step_gate(hub, caller, run, step, &args).await {
                        let result = (stopped, 0);
                        let cp = StepCheckpoint {
                            token,
                            idx,
                            step,
                            result: &result,
                            next_step: idx as i64,
                            attempt_id: None,
                        };
                        if !checkpoint(hub, caller, run, &cp).await? {
                            return lease_lost_report(hub, run, def).await;
                        }
                        match result.0 {
                            Outcome::Pending { approval_id: id, error: e } => {
                                final_status = "pending-approval";
                                approval_id = Some(id);
                                pending_step = Some(step.name.clone());
                                error = Some(e);
                            }
                            Outcome::Denied { code: c, error: e } => {
                                final_status = "denied";
                                code = Some(c);
                                error = Some(e);
                            }
                            Outcome::Failed(e) | Outcome::Indeterminate(e) => {
                                final_status = "failed";
                                error = Some(e);
                            }
                            Outcome::Done(_) => {}
                        }
                        break;
                    }

                    // Tx 1: write-ahead attempt row (lease-fenced, superseding any
                    // prior Case A attempt atomically).
                    let (org, rid, tok, deadline) =
                        (run.org_id.clone(), run.run_id.clone(), token.to_string(), lease_deadline());
                    let (sname, tname, key_copy, digest_copy) =
                        (step.name.clone(), tool_name.to_string(), idem_key.clone(), args_digest.clone());
                    let began = hub
                        .db()
                        .write_async(move |tx| {
                            store::begin_step_attempt(
                                tx,
                                &BeginAttempt {
                                    org_id: &org,
                                    run_id: &rid,
                                    lease_token: &tok,
                                    lease_expires_at: &deadline,
                                    step_name: &sname,
                                    iteration: 0,
                                    tool: &tname,
                                    idempotency_key: key_copy.as_deref(),
                                    args_digest: &digest_copy,
                                    supersede_attempt_id: supersede_id,
                                },
                            )
                        })
                        .await?;
                    let Some(aid) = began else {
                        return lease_lost_report(hub, run, def).await;
                    };

                    // Execute the tool call, then settle in Tx 2 below.
                    let res = run_mutating_call(hub, caller, tool_name, final_args).await;
                    (res, Some(aid))
                }
            };

            let next_step = if matches!(result.0, Outcome::Done(_)) {
                let mut after = terminals.clone();
                after.insert(step.name.clone(), StepTerminal::Done);
                next_ready(def, &after).map_or(def.steps.len() as i64, |i| i as i64)
            } else {
                idx as i64
            };
            let cp = StepCheckpoint { token, idx, step, result: &result, next_step, attempt_id };
            if !checkpoint(hub, caller, run, &cp).await? {
                return lease_lost_report(hub, run, def).await;
            }
            match result.0 {
                Outcome::Done(v) => {
                    scope["steps"][&step.name] = as_scope_value(&v);
                    terminals.insert(step.name.clone(), StepTerminal::Done);
                }
                Outcome::Pending { approval_id: id, error: e } => {
                    final_status = "pending-approval";
                    approval_id = Some(id);
                    pending_step = Some(step.name.clone());
                    error = Some(e);
                    break;
                }
                Outcome::Denied { code: c, error: e } => {
                    final_status = "denied";
                    code = Some(c);
                    error = Some(e);
                    break;
                }
                Outcome::Failed(e) => {
                    if step.continues_on_failure() {
                        terminals.insert(step.name.clone(), StepTerminal::Failed);
                        if final_status == "done" {
                            final_status = "failed";
                            error = Some(e);
                        }
                    } else {
                        final_status = "failed";
                        error = Some(e);
                        break;
                    }
                }
                Outcome::Indeterminate(e) => {
                    if step.continues_on_failure() {
                        terminals.insert(step.name.clone(), StepTerminal::Failed);
                        if final_status == "done" {
                            final_status = "indeterminate";
                            error = Some(e);
                        }
                    } else {
                        final_status = "indeterminate";
                        error = Some(e);
                        break;
                    }
                }
            }
        }
    }

    let (rid, tok, label, st, err) =
        (run.run_id.clone(), token.to_string(), caller.label.clone(), final_status, error.clone());
    let org = run.org_id.clone();
    let released = hub
        .db()
        .write_async(move |tx| {
            store::finish_run(
                tx,
                &FinishRun {
                    org_id: &org,
                    run_id: &rid,
                    lease_token: &tok,
                    status: st,
                    error: err.as_deref(),
                    originator: &label,
                },
            )
        })
        .await?;
    if !released {
        return lease_lost_report(hub, run, def).await;
    }
    let mut report = finished_report(hub, run, def, final_status, error, false).await?;
    report.code = code;
    report.approval_id = approval_id;
    report.pending_step = pending_step;
    Ok(report)
}

async fn lease_lost_report(hub: &Hub, run: &RunRow, def: &Definition) -> UaResult<Report> {
    let mut report = finished_report(hub, run, def, "conflict", None, false).await?;
    report.code = Some("lease_lost".into());
    report.error = Some("this executor's lease expired and another took the run over".into());
    Ok(report)
}

fn as_scope_value(v: &Value) -> Value {
    if v.is_object() { v.clone() } else { json!({ "value": v }) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_tools_are_all_registered_and_exclude_reconcile() {
        let reg = registry();
        assert!(
            !STEP_TOOLS.contains(&"workflow_step_reconcile"),
            "workflow_step_reconcile must never be callable as a workflow step"
        );
        assert!(!STEP_TOOLS.contains(&"review_and_notify"), "stale review_and_notify must stay removed");
        for tool in STEP_TOOLS {
            assert!(reg.get(tool).is_some(), "curated step tool {tool:?} is not registered");
        }
    }

    #[test]
    fn declared_idempotency_args_exist_in_schemas_and_are_mutating() {
        let reg = registry();
        let mut declared: Vec<&str> = Vec::new();
        for def in reg.all() {
            if let Some(arg) = def.idempotency_arg {
                assert!(!def.read_only, "read-only tool {:?} must not declare idempotency_arg", def.name);
                let props = def
                    .input_schema
                    .get("properties")
                    .and_then(Value::as_object)
                    .unwrap_or_else(|| panic!("tool {:?} schema missing properties", def.name));
                assert!(
                    props.contains_key(arg),
                    "tool {:?} declares idempotency_arg={arg:?} missing from input_schema",
                    def.name
                );
                declared.push(def.name);
            }
        }
        declared.sort();
        assert_eq!(declared, vec!["delegate", "memory_save", "task_add", "task_update"]);
    }

    #[test]
    fn substitution_keeps_types_and_interpolates() {
        let scope = json!({ "inputs": { "n": 3, "s": "hi" }, "steps": { "a": { "out": [1, 2] } } });
        let v =
            substitute(&json!({ "x": "{{ inputs.n }}", "y": "say {{ inputs.s }} {{steps.a.out}}" }), &scope)
                .unwrap();
        assert_eq!(v, json!({ "x": 3, "y": "say hi [1,2]" }));
        let d = substitute(&json!("{{ inputs.s | sha256 }}"), &scope).unwrap();
        assert_eq!(d, json!(sha256_hex("hi")));
        assert!(substitute(&json!("{{ inputs.missing }}"), &scope).is_err());
    }

    #[test]
    fn shipped_linear_digests_stay_resumable() {
        // Captured with the pre-needs serializer at 7f735c30.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/workflows");
        for (name, digest) in [
            ("audit-triage-file-tasks", "9e4a006f297e85c3a554b5d377ffa9cdab78252a5a24fc2dcf9ef1d0e85bcccc"),
            ("post-merge-verify", "1b1ff01b32c1ef5a32b329cb748c1fa4b2ceee3f8318e413982ab90e0336a72c"),
            ("smoke-echo", "e03459ce58246c833b6622df2180a87a6b45aed85f0394e3f6e32885ec0c95dd"),
            ("weekly-export", "267663507e39b16fe9ca9aebd73c9f83700e9ae965fb26dd9f8825623afe22b8"),
        ] {
            let text = std::fs::read_to_string(dir.join(format!("{name}.yaml"))).unwrap();
            assert_eq!(parse_definition(name, &text).unwrap().digest(), digest, "{name}");
        }
    }

    #[test]
    fn needs_constrain_nested_references_and_bind_the_digest() {
        let yaml = r#"
steps:
  - { name: root, tool: task_list }
  - { name: left, tool: task_list }
  - { name: right, tool: task_list, needs: [root] }
  - name: join
    tool: task_list
    needs: [left, right]
    args: { nested: ["{{ steps.root.x }} {{ steps.left.y | sha256 }} {{ steps.right.z }}"] }
"#;
        let parse = |s: &str| parse_definition("branches", s);
        let dag = parse(yaml).unwrap();
        let linear = yaml.replace(", needs: [root]", "");
        assert_ne!(dag.digest(), parse(&linear).unwrap().digest());
        assert_eq!(parse(&linear).unwrap().digest(), parse(&yaml.replace("[root]", "[]")).unwrap().digest());
        let serialized = serde_json::to_string(&dag).unwrap();
        assert_eq!(dag.digest(), parse(&serialized).unwrap().digest());
        for bad in ["[right]", "[join]", "[unknown]", "[root, root]", "root", "null"] {
            assert!(parse(&yaml.replace("[root]", bad)).is_err(), "{bad}");
        }
        // The previous step belongs to a different branch, even through an implicit edge.
        let hidden = yaml.replace("    needs: [left, right]", "");
        assert!(parse(&hidden).unwrap_err().to_string().contains("steps.left.y"));
    }

    #[test]
    fn on_failure_defaults_are_omitted_from_the_digest_and_continue_changes_it() {
        let base = "steps:\n  - { name: a, tool: task_list }\n  - { name: b, tool: task_list }\n";
        let with_stop =
            base.replace("name: b, tool: task_list", "name: b, tool: task_list, on_failure: stop");
        let with_continue =
            base.replace("name: b, tool: task_list", "name: b, tool: task_list, on_failure: continue");
        let d = parse_definition("f", base).unwrap();
        let stop = parse_definition("f", &with_stop).unwrap();
        assert_eq!(d.digest(), stop.digest());
        assert_eq!(serde_json::to_string(&d).unwrap(), serde_json::to_string(&stop).unwrap());
        assert_eq!(d.steps[1].on_failure, None);
        let cont = parse_definition("f", &with_continue).unwrap();
        assert_eq!(cont.steps[1].on_failure.as_deref(), Some("continue"));
        assert_ne!(d.digest(), cont.digest());
        let bad = base.replace("name: b, tool: task_list", "name: b, tool: task_list, on_failure: retry");
        assert!(parse_definition("f", &bad).unwrap_err().to_string().contains("on_failure"));
        // Programmatic `Some("stop")` is still the default in the canonical form.
        let mut manual = d.clone();
        manual.steps[1].on_failure = Some("stop".into());
        assert_eq!(manual.digest(), d.digest());
    }

    #[test]
    fn workflow_step_limit_is_inclusive() {
        let mut yaml = String::from("steps:\n");
        for i in 0..64 {
            yaml.push_str(&format!("  - {{ name: s{i}, tool: task_list }}\n"));
        }
        parse_definition("limit", &yaml).unwrap();
        yaml.push_str("  - { name: overflow, tool: task_list }\n");
        assert!(parse_definition("limit", &yaml).unwrap_err().to_string().contains("at most 64"));
    }

    #[test]
    fn yaml_definitions_validate() {
        let ok = "name: demo\ninputs: [msg]\nsteps:\n  - name: a\n    tool: run_cmd_check\n    args:\n      command: \"echo {{ inputs.msg }}\"\n";
        let def = parse_definition("demo", ok).unwrap();
        assert_eq!(def.steps.len(), 1);
        let bad_ref =
            "steps:\n  - name: a\n    tool: run_cmd_check\n    args: { command: \"{{ steps.b.x }}\" }\n";
        assert!(parse_definition("x", bad_ref).is_err());
        let recursion = "steps:\n  - name: a\n    tool: workflow_run\n    args: {}\n";
        assert!(parse_definition("x", recursion).is_err());
        let roles = "roles: {}\nsteps: []\n";
        assert!(parse_definition("x", roles).unwrap_err().to_string().contains("role workflow"));
        let mismatch = "name: other\nsteps:\n  - name: a\n    tool: task_list\n";
        assert!(parse_definition("x", mismatch).is_err());
    }

    /// Review finding: a gated step bound the run's organization in its
    /// approval payload but parked the approval in the caller's. A run whose
    /// organization differs from its caller's is now refused before any
    /// step runs, so no approval is parked in either queue.
    #[tokio::test]
    async fn a_run_outside_its_callers_organization_never_parks_an_approval() {
        use ua_core::{ActorKind, Profile, identity::Transport};
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workflows")).unwrap();
        std::fs::write(
            dir.path().join("workflows").join("vet.yaml"),
            "steps:\n  - name: vet\n    tool: run_cmd_check\n    args: { command: \"echo hi\" }\n",
        )
        .unwrap();
        let hub = Hub::in_memory(Config::for_home(dir.path())).unwrap();
        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (memory_default_visibility, id, slug, display_name, allowed_profiles, created_at) VALUES \
                     ('org', 'org-b', 'org-b', 'Org B', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        let caller = Caller {
            label: "builder-1".into(),
            kind: ActorKind::Agent,
            profile: Profile::Developer,
            enforce_profile: true,
            session_key: None,
            transport: Transport::Internal,
            org_id: ua_core::DEFAULT_ORG.into(),
            principal_kind: None,
            principal_id: None,
        };
        let count =
            |sql: &'static str| hub.db().read(move |c| Ok(c.query_row(sql, [], |r| r.get::<_, i64>(0))?));

        // A gated run recorded in organization B, executed by a default
        // organization caller: refused, and nothing parked or changed.
        let def = Definition {
            name: "gated".into(),
            description: None,
            inputs: vec![],
            steps: vec![StepDef::local("hold", json!({})).gated("merge")],
        };
        let run_id = new_run_id();
        create_run(&hub, &caller, "org-b", &run_id, "workflow", &def, &Map::new(), None).await.unwrap();
        let rid = run_id.clone();
        let run = hub.db().read(move |c| load_run(c, "org-b", &rid)).unwrap().unwrap();
        let before = hub
            .db()
            .read(|c| Ok(c.query_row("SELECT status FROM workflow_runs", [], |r| r.get::<_, String>(0))?))
            .unwrap();
        let e = execute(&hub, &caller, &run, &def).await.unwrap_err();
        assert!(e.to_string().contains("refusing to run it"), "{e}");
        assert_eq!(count("SELECT COUNT(*) FROM approvals").unwrap(), 0);
        let after = hub
            .db()
            .read(|c| Ok(c.query_row("SELECT status FROM workflow_runs", [], |r| r.get::<_, String>(0))?))
            .unwrap();
        assert_eq!(before, after);

        // The step itself refuses too, should a future path skip `execute`.
        let (outcome, _) = run_non_mutating(&hub, &caller, &run, &def.steps[0], json!({})).await;
        let Outcome::Failed(m) = outcome else { panic!("the step should fail") };
        assert!(m.contains("refusing to run it"), "{m}");
        assert_eq!(count("SELECT COUNT(*) FROM approvals").unwrap(), 0);

        // Starting a run for organization B as a default caller records nothing.
        let e = super::super::run_as(&hub, &caller, "org-b", "vet", Map::new()).await.unwrap_err();
        assert!(e.to_string().contains("refusing to run it"), "{e}");
        assert_eq!(count("SELECT COUNT(*) FROM workflow_runs").unwrap(), 1);
    }

    #[test]
    fn when_validation_and_digest_stability() {
        let base = r#"
steps:
  - { name: root, tool: task_list }
  - { name: check, tool: task_list, needs: [root], on_failure: continue }
  - { name: recover, tool: task_list, needs: [check] }
"#;
        let with_when = base.replace(
            "name: recover, tool: task_list, needs: [check]",
            "name: recover, tool: task_list, needs: [check], when: { step: check, is: failed }",
        );
        let d_base = parse_definition("w", base).unwrap();
        let d_when = parse_definition("w", &with_when).unwrap();
        assert_ne!(d_base.digest(), d_when.digest(), "non-absent when must alter the digest");
        assert_eq!(d_when.steps[2].when, Some(WhenDef { step: "check".into(), is: "failed".into() }));

        // `when.is == "done"` and `"skipped"` do not require `on_failure: continue`.
        let done_ok = r#"
steps:
  - { name: check, tool: task_list }
  - { name: post, tool: task_list, needs: [check], when: { step: check, is: done } }
  - { name: on_skip, tool: task_list, needs: [post], when: { step: post, is: skipped } }
"#;
        parse_definition("w", done_ok).unwrap();

        // Invalid `when.is` refused.
        let bad_is = with_when.replace("is: failed", "is: indeterminate");
        assert!(parse_definition("w", &bad_is).unwrap_err().to_string().contains("when.is"));

        // Transitive-only `when.step` refused (must be a direct dependency).
        let transitive = with_when.replace("step: check, is: failed", "step: root, is: done");
        assert!(parse_definition("w", &transitive).unwrap_err().to_string().contains("direct dependency"));

        // `is: failed` without `on_failure: continue` on `when.step` refused.
        let no_continue = with_when.replace(", on_failure: continue", "");
        assert!(
            parse_definition("w", &no_continue).unwrap_err().to_string().contains("on_failure: continue")
        );

        // Unknown field inside `when` refused (`deny_unknown_fields`).
        let extra = with_when.replace("is: failed", "is: failed, extra: 1");
        assert!(parse_definition("w", &extra).is_err());
    }

    #[test]
    fn decide_step_propagates_and_evaluates_when() {
        let yaml = r#"
steps:
  - { name: a, tool: task_list, on_failure: continue }
  - { name: b, tool: task_list, needs: [a], on_failure: continue }
  - { name: plain, tool: task_list, needs: [b] }
  - { name: on_fail, tool: task_list, needs: [b], when: { step: b, is: failed } }
  - { name: on_done, tool: task_list, needs: [b], when: { step: b, is: done } }
  - { name: on_skip, tool: task_list, needs: [plain], when: { step: plain, is: skipped } }
  - { name: multi, tool: task_list, needs: [a, plain], when: { step: plain, is: skipped } }
"#;
        let def = parse_definition("dec", yaml).unwrap();
        let mut t: BTreeMap<String, StepTerminal> = BTreeMap::new();
        assert_eq!(decide_step(&def, 0, &t), StepDecision::Ready);
        assert_eq!(decide_step(&def, 1, &t), StepDecision::Waiting);

        t.insert("a".into(), StepTerminal::Done);
        t.insert("b".into(), StepTerminal::Failed);
        assert_eq!(decide_step(&def, 2, &t), StepDecision::Skip("need_failed"));
        assert_eq!(decide_step(&def, 3, &t), StepDecision::Ready);
        assert_eq!(decide_step(&def, 4, &t), StepDecision::Skip("condition"));
        assert_eq!(decide_step(&def, 5, &t), StepDecision::Waiting);

        t.insert("plain".into(), StepTerminal::Skipped);
        assert_eq!(decide_step(&def, 5, &t), StepDecision::Ready);
        assert_eq!(decide_step(&def, 6, &t), StepDecision::Ready);

        // If the OTHER direct need (`a != when.step`) failed, propagation wins before `when`.
        t.insert("a".into(), StepTerminal::Failed);
        assert_eq!(decide_step(&def, 6, &t), StepDecision::Skip("need_failed"));
    }
}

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
/// Maximum iterations allowed for a single repeated step (`docs/workflow-graph.md` §5b).
const MAX_REPEAT_ITERATIONS: u32 = 16;
/// Maximum static sum of step executions across a workflow definition (§5b).
const MAX_TOTAL_STEP_EXECUTIONS: usize = 256;
/// Cumulative byte cap across all checkpoint outputs of a single run (8 MiB, §5b).
pub(crate) const MAX_RUN_OUTPUT_BYTES: usize = 8 << 20;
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

/// Convergence predicate for `repeat.until` (`docs/workflow-graph.md` §5b).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UntilDef {
    /// Dotted path into the iteration's JSON output object.
    pub field: String,
    /// Exact JSON scalar equality (`bool`, `string`, `number`, or `null`).
    pub equals: Value,
}

/// Bounded single-step repeat configuration (`docs/workflow-graph.md` §5b).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RepeatDef {
    pub max_iterations: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub over: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<UntilDef>,
    /// `"stop"` (default, normalized to `None`) or `"continue"` (allowed only with `over`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_iteration_failure: Option<String>,
    /// `"fail"` (default, normalized to `None`) or `"done"` (allowed only with `until`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_exhausted: Option<String>,
}

impl RepeatDef {
    fn normalized(mut self) -> Self {
        if self.on_iteration_failure.as_deref() == Some("stop") {
            self.on_iteration_failure = None;
        }
        if self.on_exhausted.as_deref() == Some("fail") {
            self.on_exhausted = None;
        }
        self
    }

    fn continues_on_iteration_failure(&self) -> bool {
        self.on_iteration_failure.as_deref() == Some("continue")
    }

    fn done_on_exhausted(&self) -> bool {
        self.on_exhausted.as_deref() == Some("done")
    }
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
    /// Optional bounded single-step repeat (`over` or `until`). Omitted when
    /// absent so linear and non-repeated resume digests stay stable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat: Option<RepeatDef>,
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
            repeat: None,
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
            repeat: None,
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
            if let Some(repeat) = step.repeat.take() {
                step.repeat = Some(repeat.normalized());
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
        let mut total_executions: usize = 0;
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
            if let Some(repeat) = &step.repeat {
                if repeat.max_iterations == 0 || repeat.max_iterations > MAX_REPEAT_ITERATIONS {
                    return Err(UaError::invalid(format!(
                        "workflow {name:?} step {:?}: repeat.max_iterations must be in 1..={MAX_REPEAT_ITERATIONS}, got {}",
                        step.name, repeat.max_iterations
                    )));
                }
                if repeat.over.is_some() == repeat.until.is_some() {
                    return Err(UaError::invalid(format!(
                        "workflow {name:?} step {:?}: repeat must set exactly one of `over` or `until`",
                        step.name
                    )));
                }
                if let Some(over) = &repeat.over {
                    let Some(c) = WHOLE_RE.captures(over) else {
                        return Err(UaError::invalid(format!(
                            "workflow {name:?} step {:?}: repeat.over must be a single {{{{ ... }}}} placeholder",
                            step.name
                        )));
                    };
                    let mut parts = c[1].split('.');
                    match (parts.next(), parts.next()) {
                        (Some("inputs"), Some(input)) if declared.contains(input) => {}
                        (Some("steps"), Some(prior)) if reachable.contains(prior) => {}
                        _ => {
                            return Err(UaError::invalid(format!(
                                "workflow {name:?} step {:?}: repeat.over references {{{{ {} }}}}: only declared \
                                 inputs and direct or transitive dependencies can be referenced",
                                step.name, &c[1]
                            )));
                        }
                    }
                }
                if let Some(until) = &repeat.until {
                    if until.field.is_empty() || until.field.split('.').any(str::is_empty) {
                        return Err(UaError::invalid(format!(
                            "workflow {name:?} step {:?}: repeat.until.field must be a non-empty dotted path",
                            step.name
                        )));
                    }
                    if matches!(until.equals, Value::Array(_) | Value::Object(_)) {
                        return Err(UaError::invalid(format!(
                            "workflow {name:?} step {:?}: repeat.until.equals must be a JSON scalar \
                             (bool, string, number, or null)",
                            step.name
                        )));
                    }
                }
                if let Some(on_iter) = &repeat.on_iteration_failure {
                    if !matches!(on_iter.as_str(), "stop" | "continue") {
                        return Err(UaError::invalid(format!(
                            "workflow {name:?} step {:?}: repeat.on_iteration_failure must be \"stop\" or \"continue\", got {on_iter:?}",
                            step.name
                        )));
                    }
                    if on_iter == "continue" && repeat.over.is_none() {
                        return Err(UaError::invalid(format!(
                            "workflow {name:?} step {:?}: repeat.on_iteration_failure = \"continue\" is allowed only with repeat.over",
                            step.name
                        )));
                    }
                }
                if let Some(on_ex) = &repeat.on_exhausted {
                    if !matches!(on_ex.as_str(), "fail" | "done") {
                        return Err(UaError::invalid(format!(
                            "workflow {name:?} step {:?}: repeat.on_exhausted must be \"fail\" or \"done\", got {on_ex:?}",
                            step.name
                        )));
                    }
                    if on_ex == "done" && repeat.until.is_none() {
                        return Err(UaError::invalid(format!(
                            "workflow {name:?} step {:?}: repeat.on_exhausted = \"done\" is allowed only with repeat.until",
                            step.name
                        )));
                    }
                }
                if let Some(tool) = &step.tool
                    && let Some(arg_name) = registry().get(tool).and_then(|d| d.idempotency_arg)
                    && let Some(explicit) = step.args.get(arg_name)
                    && !explicit.is_null()
                    && explicit.as_str() != Some("")
                    && !placeholders(explicit).iter().any(|p| p == "loop.index")
                {
                    return Err(UaError::invalid(format!(
                        "workflow {name:?} step {:?}: explicit {arg_name:?} on repeated step calling {tool:?} \
                         must include {{{{ loop.index }}}} (or omit it so the engine injects a per-iteration key)",
                        step.name
                    )));
                }
                total_executions = total_executions.saturating_add(repeat.max_iterations as usize);
            } else {
                total_executions = total_executions.saturating_add(1);
            }
            if total_executions > MAX_TOTAL_STEP_EXECUTIONS {
                return Err(UaError::invalid(format!(
                    "workflow {name:?}: total static step executions ({total_executions}) exceeds the limit of {MAX_TOTAL_STEP_EXECUTIONS}"
                )));
            }
            for path in placeholders(&step.args) {
                let mut parts = path.split('.');
                match (parts.next(), parts.next(), parts.next()) {
                    (Some("inputs"), Some(input), _) if declared.contains(input) => {}
                    (Some("steps"), Some(prior), _) if reachable.contains(prior) => {}
                    (Some("loop"), Some("index"), None) if step.repeat.is_some() => {}
                    (Some("loop"), Some("item"), _)
                        if step.repeat.as_ref().is_some_and(|r| r.over.is_some()) => {}
                    (Some("loop"), Some("prev"), _)
                        if step.repeat.as_ref().is_some_and(|r| r.over.is_none()) => {}
                    _ => {
                        return Err(UaError::invalid(format!(
                            "workflow {name:?} step {:?} references {{{{ {path} }}}}: only declared inputs, \
                             direct or transitive dependencies, and permitted loop.* placeholders can be referenced",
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
    #[serde(default)]
    repeat: Option<RepeatDef>,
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
                repeat: s.repeat.map(RepeatDef::normalized),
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

/// Optional task-local observer notified as soon as a `workflow_runs.run_id`
/// is proposed (before `create_run` submits its write) or resumed, allowing
/// cooperative callers (such as the MCP SEP-2663 task bridge) to persist
/// `backing_id` immediately and cancel the backing `workflow_runs` row even if
/// cancelled mid-create or mid-step before `workflow_run` returns.
#[derive(Clone)]
pub struct RunIdObserver {
    tx: tokio::sync::watch::Sender<Option<String>>,
}

impl RunIdObserver {
    /// Create a fresh observer paired with a receiver notified as soon as the
    /// workflow run ID is proposed or resumed.
    pub fn channel() -> (Self, tokio::sync::watch::Receiver<Option<String>>) {
        let (tx, rx) = tokio::sync::watch::channel(None);
        (Self { tx }, rx)
    }

    /// Create an observer pre-populated with a known resumed `run_id`.
    pub fn with_initial(run_id: String) -> Self {
        let (tx, _rx) = tokio::sync::watch::channel(Some(run_id));
        Self { tx }
    }

    /// Publish `run_id` to any attached listeners.
    pub fn notify(&self, run_id: &str) {
        let _ = self.tx.send(Some(run_id.to_string()));
    }

    /// The latest observed `run_id`, if any.
    pub fn current(&self) -> Option<String> {
        self.tx.borrow().clone()
    }
}

tokio::task_local! {
    static RUN_ID_OBSERVER: Option<RunIdObserver>;
}

/// Run `fut` with `observer` attached so [`create_run`] and [`execute`] record
/// the active `workflow_runs.run_id` as soon as it is known.
pub async fn scope_run_id_observer<F: std::future::Future>(
    observer: Option<RunIdObserver>,
    fut: F,
) -> F::Output {
    RUN_ID_OBSERVER.scope(observer, fut).await
}

/// The workflow run-id observer attached to the current task, if any.
pub fn current_run_id_observer() -> Option<RunIdObserver> {
    RUN_ID_OBSERVER.try_with(Clone::clone).ok().flatten()
}

pub(crate) fn notify_run_id(run_id: &str) {
    let _ = RUN_ID_OBSERVER.try_with(|obs| {
        if let Some(obs) = obs {
            obs.notify(run_id);
        }
    });
}

#[cfg(test)]
tokio::task_local! {
    /// Test-only hook fired immediately after `run_mutating_call` returns in
    /// `execute_step_instance`, inside the gap between nested `finish()` and
    /// `checkpoint()`, so cancellation tests can deterministically trigger a
    /// cancel right after a mutating step succeeds.
    static AFTER_MUTATING_CALL_HOOK: Option<std::sync::Arc<dyn Fn() + Send + Sync>>;
}

fn workflow_cancelled_err() -> UaError {
    UaError::conflict_code("cancelled", "workflow cancelled")
}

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
    if crate::registry::is_cancelled() {
        return Err(workflow_cancelled_err());
    }
    // Pre-publish the proposed `run_id` BEFORE submitting the SQLite insert so
    // an early cancellation always knows the exact run_id to clean up, and
    // check the cancellation token inside the write transaction itself so a
    // dropped/cancelled future can never orphan a newly inserted `running` row.
    notify_run_id(run_id);
    let cancel = crate::registry::current_cancel_token();
    let _coop = crate::registry::enter_cooperative_section();

    let (owner, owner_profile) = (caller.label.clone(), caller.profile.as_str().to_string());
    let (run_id, kind, org) = (run_id.to_string(), kind.to_string(), org.to_string());
    let (name, digest) = (def.name.clone(), def.digest());
    let definition = serde_json::to_string(def)?;
    let inputs_text = serde_json::to_string(inputs)?;
    let inputs_sha256 = sha256_hex(&inputs_text);
    hub.db()
        .write_async(move |tx| {
            if cancel.as_ref().is_some_and(tokio_util::sync::CancellationToken::is_cancelled) {
                return Err(workflow_cancelled_err());
            }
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
        .await?;
    if crate::registry::is_cancelled() {
        return Err(workflow_cancelled_err());
    }
    Ok(())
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

fn empty_repeat_scope() -> Value {
    json!({
        "iterations": [],
        "count": 0,
        "failed_iterations": [],
        "last": Value::Null,
    })
}

fn repeat_scope_value(iterations: &[Value], failed_iterations: &[usize]) -> Value {
    let last = iterations.last().cloned().unwrap_or(Value::Null);
    json!({
        "iterations": iterations,
        "count": iterations.len(),
        "failed_iterations": failed_iterations,
        "last": last,
    })
}

fn until_matches(output: &Value, until: &UntilDef) -> bool {
    let mut cur = output;
    for part in until.field.split('.') {
        let Some(next) = cur.get(part) else {
            return false;
        };
        cur = next;
    }
    cur == &until.equals
}

fn checkpoint_entry(cp: &CheckpointRow, include_iteration: bool) -> Value {
    let mut entry = json!({
        "name": cp.step_name,
        "tool": cp.tool,
        "status": cp.status,
        "attempts": cp.attempts,
        "error": cp.error,
    });
    if include_iteration {
        entry["iteration"] = json!(cp.iteration);
    }
    if let Some(id) = cp.approval_id {
        entry["approval_id"] = json!(id);
    }
    if cp.status == "done" {
        entry["result"] = cp.output.clone().unwrap_or(Value::Null);
        entry["output_digest"] = json!(cp.output_digest);
    }
    entry
}

fn step_reports_from(
    latest: &BTreeMap<(String, i64), CheckpointRow>,
    skips: &BTreeMap<(String, i64), SkipRow>,
    def: &Definition,
) -> (Vec<Value>, Map<String, Value>) {
    let mut steps = Vec::new();
    let mut outputs = Map::new();
    for step in &def.steps {
        if step.repeat.is_none() {
            let Some(cp) = latest.get(&(step.name.clone(), 0)) else { continue };
            if cp.status == "done" {
                outputs.insert(cp.step_name.clone(), cp.output.clone().unwrap_or(Value::Null));
            }
            steps.push(checkpoint_entry(cp, false));
            continue;
        }
        let mut iter_cps: Vec<&CheckpointRow> =
            latest.iter().filter(|((n, _), _)| n == &step.name).map(|(_, cp)| cp).collect();
        iter_cps.sort_by_key(|cp| cp.iteration);
        if iter_cps.is_empty() {
            if skips.get(&(step.name.clone(), 0)).is_some_and(|s| s.reason == "repeat_stop") {
                outputs.insert(step.name.clone(), empty_repeat_scope());
            }
            continue;
        }
        let mut iterations = Vec::new();
        let mut failed_iterations = Vec::new();
        let mut any_done = false;
        for cp in &iter_cps {
            steps.push(checkpoint_entry(cp, true));
            if cp.status == "done" {
                any_done = true;
                iterations.push(cp.output.clone().unwrap_or(Value::Null));
            } else if cp.status == "failed" {
                iterations.push(Value::Null);
                if let Ok(k) = usize::try_from(cp.iteration) {
                    failed_iterations.push(k);
                }
            }
        }
        if any_done {
            outputs.insert(step.name.clone(), repeat_scope_value(&iterations, &failed_iterations));
        }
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
    notify_run_id(&run.run_id);
    if crate::registry::is_cancelled() {
        return Err(workflow_cancelled_err());
    }
    // Before the lease: a refused run is left exactly as it was.
    require_caller_in_run_org(caller, &run.org_id)?;
    let token = new_run_id();
    let (rid, tok, org, deadline) = (run.run_id.clone(), token.clone(), run.org_id.clone(), lease_deadline());
    let cancel = crate::registry::current_cancel_token();
    let acquired = {
        let _coop = crate::registry::enter_cooperative_section();
        hub.db()
            .write_async(move |tx| {
                if cancel.as_ref().is_some_and(tokio_util::sync::CancellationToken::is_cancelled) {
                    return Err(workflow_cancelled_err());
                }
                store::acquire_lease(tx, &org, &rid, &tok, &deadline)
            })
            .await?
    };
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
            // Do not overwrite `workflow_runs.status` to `failed` on cooperative
            // cancellation — the cancelling bridge transitions `workflow_runs`
            // and `mcp_tasks` atomically in one transaction.
            if e.reason_code() != Some("cancelled") {
                // Best effort: release the lease so a retry is not blocked for
                // the lease period by an internal error.
                let (rid, tok, msg, org) =
                    (run.run_id.clone(), token.clone(), e.to_string(), run.org_id.clone());
                let _ = hub
                    .db()
                    .write_async(move |tx| store::release_lease_on_error(tx, &org, &rid, &tok, &msg))
                    .await;
            }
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

/// Pure fixed-point projection of `workflow_runs.next_step` after `step_name`
/// settles to `terminal`: drains newly decidable skips in memory before
/// selecting the lowest-index ready step, so `next_step` does not report
/// `def.steps.len()` while a `when: { is: skipped }` dependent is still due.
fn next_step_after(
    def: &Definition,
    terminals: &BTreeMap<String, StepTerminal>,
    step_name: &str,
    terminal: StepTerminal,
) -> i64 {
    let mut after = terminals.clone();
    after.insert(step_name.to_string(), terminal);
    loop {
        let mut progressed = false;
        for (i, step) in def.steps.iter().enumerate() {
            if after.contains_key(&step.name) {
                continue;
            }
            if matches!(decide_step(def, i, &after), StepDecision::Skip(_)) {
                after.insert(step.name.clone(), StepTerminal::Skipped);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    next_ready(def, &after).map_or(def.steps.len() as i64, |i| i as i64)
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
            let latest = store::latest_checkpoints_by_iter(c, &org, &rid)?;
            let skip_rows = store::list_skips(c, &org, &rid)?;
            let (steps, outputs) = step_reports_from(&latest, &skip_rows, &d);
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
/// For repeated steps (`gate_iteration = Some(k)`), binds `"iteration": k` into
/// the approval payload so an approval for iteration `0` cannot replay on
/// iteration `1` (`docs/workflow-graph.md` §5b).
/// Returns `None` when the step may proceed, or `Some(Outcome)` when stopped.
async fn evaluate_step_gate(
    hub: &Hub,
    caller: &Caller,
    run: &RunRow,
    step: &StepDef,
    gate_iteration: Option<i64>,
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
    let mut payload = json!({
        "org_id": run.org_id,
        "run_id": run.run_id,
        "step": step.name,
        "tool": step.tool,
        "args_sha256": sha256_hex(&approvals::canonical_payload(args)),
    });
    if let Some(k) = gate_iteration {
        payload["iteration"] = json!(k);
    }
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
    gate_iteration: Option<i64>,
    args: Value,
) -> (Outcome, i64) {
    if let Some(stopped) = evaluate_step_gate(hub, caller, run, step, gate_iteration, &args).await {
        return (stopped, 0);
    }
    let Some(tool) = &step.tool else {
        let size = serde_json::to_string(&args).map(|s| s.len()).unwrap_or(usize::MAX);
        if size > MAX_OUTPUT_BYTES {
            return (
                Outcome::Failed(format!(
                    "local step {:?} output ({size} bytes) exceeds the {MAX_OUTPUT_BYTES}-byte checkpoint limit",
                    step.name
                )),
                1,
            );
        }
        return (Outcome::Done(args), 1);
    };
    let max_attempts = i64::from(step.retries) + 1;
    let mut attempts = 0;
    let mut last_error = String::new();
    while attempts < max_attempts {
        if crate::registry::is_cancelled() {
            return (Outcome::Failed("workflow cancelled".into()), attempts);
        }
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
                if crate::registry::is_cancelled() || e.reason_code() == Some("cancelled") {
                    return (Outcome::Failed(e.to_string()), attempts);
                }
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
    iteration: i64,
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
    let (idx, iteration, next_step, attempt_id, deadline) =
        (cp.idx as i64, cp.iteration, cp.next_step, cp.attempt_id, lease_deadline());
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
                    iteration,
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
    latest_by_iter: BTreeMap<(String, i64), CheckpointRow>,
    done: BTreeSet<String>,
    /// Reconstructed `scope["steps"]` entries for terminal steps (including
    /// repeated steps and `repeat_stop` empty scopes).
    steps_scope: Map<String, Value>,
    /// Persisted skips (`workflow_node_skips` for `iteration = 0`).
    skips: BTreeSet<String>,
    /// Explicitly reconciled-as-failed step instances `(step_name, iteration)`.
    reconciled_failed: BTreeMap<(String, i64), String>,
    /// Pre-existing terminal failures (`reconciled_outcome = 'failed'`, or an
    /// `on_failure: continue` failure/indeterminate step that already has a
    /// downstream skip or compensating step recorded).
    terminal_failed: BTreeMap<String, (&'static str, String)>,
    /// Cumulative checkpoint output bytes already persisted in this run.
    output_bytes: usize,
}

async fn load_resume_state(hub: &Hub, run: &RunRow, def: &Definition) -> UaResult<ResumeState> {
    let (org, rid, def_clone, run_inputs) =
        (run.org_id.clone(), run.run_id.clone(), def.clone(), run.inputs.clone());
    hub.db()
        .read_async(move |c| {
            let latest_by_iter = store::latest_checkpoints_by_iter(c, &org, &rid)?;
            let skip_rows = store::list_skips(c, &org, &rid)?;
            let skips: BTreeSet<String> =
                skip_rows.keys().filter(|(_, iter)| *iter == 0).map(|(name, _)| name.clone()).collect();
            let reconciled_failed = store::reconciled_failed_instances(c, &org, &rid)?;
            let output_bytes = store::run_output_bytes(c, &org, &rid)?;

            let mut done = BTreeSet::new();
            let mut steps_scope = Map::new();
            let mut terminal_failed: BTreeMap<String, (&'static str, String)> = BTreeMap::new();

            for step in &def_clone.steps {
                if let Some(sk) = skip_rows.get(&(step.name.clone(), 0)) {
                    if sk.reason == "repeat_stop" && step.repeat.is_some() {
                        steps_scope.insert(step.name.clone(), empty_repeat_scope());
                    }
                    continue;
                }

                let Some(repeat) = &step.repeat else {
                    // Non-repeated step (`iteration = 0`).
                    if let Some(cp) = latest_by_iter.get(&(step.name.clone(), 0))
                        && cp.status == "done"
                    {
                        let out = cp.output.clone().unwrap_or(Value::Null);
                        steps_scope.insert(step.name.clone(), as_scope_value(&out));
                        done.insert(step.name.clone());
                        continue;
                    }
                    if let Some(note) = reconciled_failed.get(&(step.name.clone(), 0)) {
                        let err = latest_by_iter
                            .get(&(step.name.clone(), 0))
                            .and_then(|cp| cp.error.clone())
                            .unwrap_or_else(|| note.clone());
                        terminal_failed.insert(step.name.clone(), ("failed", err));
                        continue;
                    }
                    let cp_status = latest_by_iter.get(&(step.name.clone(), 0)).map(|cp| cp.status.as_str());
                    let open = store::open_attempt(c, &org, &rid, &step.name, 0)?;
                    let has_failure = matches!(cp_status, Some("failed" | "indeterminate"))
                        || open.as_ref().is_some_and(|a| {
                            matches!(a.status.as_str(), "indeterminate" | "outcome_unknown")
                        });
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
                            let err = latest_by_iter
                                .get(&(step.name.clone(), 0))
                                .and_then(|cp| cp.error.clone())
                                .unwrap_or_else(|| format!("step {:?} failed", step.name));
                            terminal_failed.insert(step.name.clone(), (status, err));
                        }
                    }
                    continue;
                };

                // Repeated step (`repeat.over` or `repeat.until`): reconstruct
                // terminal status and downstream scope from per-iteration
                // checkpoints in topological order.
                let dependents = def_clone.direct_dependents(&step.name);
                let has_downstream = !dependents.is_empty()
                    && store::has_downstream_skip_or_compensating(c, &org, &rid, &dependents)?;
                let open_atts = store::open_attempts_for_step(c, &org, &rid, &step.name)?;

                let mut over_resolution_failed = false;
                if let Some(over_expr) = &repeat.over {
                    let cur_scope = json!({
                        "inputs": Value::Object(run_inputs.clone()),
                        "steps": Value::Object(steps_scope.clone()),
                    });
                    match substitute(&Value::String(over_expr.clone()), &cur_scope) {
                        Ok(Value::Array(arr))
                            if !arr.is_empty() && arr.len() <= repeat.max_iterations as usize =>
                        {
                            let mut iterations = Vec::with_capacity(arr.len());
                            let mut failed_iterations = Vec::new();
                            let mut all_settled = true;
                            let mut first_err: Option<String> = None;
                            for k in 0..arr.len() {
                                let key = (step.name.clone(), k as i64);
                                if let Some(cp) = latest_by_iter.get(&key)
                                    && cp.status == "done"
                                {
                                    iterations.push(cp.output.clone().unwrap_or(Value::Null));
                                } else if let Some(note) = reconciled_failed.get(&key) {
                                    iterations.push(Value::Null);
                                    failed_iterations.push(k);
                                    first_err.get_or_insert_with(|| note.clone());
                                } else if repeat.continues_on_iteration_failure()
                                    && let Some(cp) = latest_by_iter.get(&key)
                                    && cp.status == "failed"
                                {
                                    iterations.push(Value::Null);
                                    failed_iterations.push(k);
                                    first_err.get_or_insert_with(|| {
                                        cp.error.clone().unwrap_or_else(|| format!("iteration {k} failed"))
                                    });
                                } else {
                                    all_settled = false;
                                    break;
                                }
                            }
                            if all_settled {
                                steps_scope.insert(
                                    step.name.clone(),
                                    repeat_scope_value(&iterations, &failed_iterations),
                                );
                                if failed_iterations.is_empty() {
                                    done.insert(step.name.clone());
                                } else if step.continues_on_failure() && has_downstream {
                                    terminal_failed.insert(
                                        step.name.clone(),
                                        (
                                            "failed",
                                            first_err
                                                .unwrap_or_else(|| format!("step {:?} failed", step.name)),
                                        ),
                                    );
                                }
                                continue;
                            }
                        }
                        Ok(Value::Array(arr)) if arr.is_empty() => {}
                        _ => {
                            // `repeat.over` failed to resolve to a valid bounded array
                            // (non-array, > max_iterations, or substitution error); the
                            // first pass checkpointed iteration 0 as failed and exposed
                            // `empty_repeat_scope()`.
                            over_resolution_failed = true;
                        }
                    }
                } else if let Some(until) = &repeat.until {
                    let mut iterations = Vec::new();
                    let mut converged = false;
                    let mut all_done = true;
                    for k in 0..repeat.max_iterations as usize {
                        let key = (step.name.clone(), k as i64);
                        if let Some(cp) = latest_by_iter.get(&key)
                            && cp.status == "done"
                        {
                            let v = cp.output.clone().unwrap_or(Value::Null);
                            let matched = until_matches(&v, until);
                            iterations.push(v);
                            if matched {
                                converged = true;
                                break;
                            }
                        } else {
                            all_done = false;
                            break;
                        }
                    }
                    if converged || (all_done && repeat.done_on_exhausted()) {
                        steps_scope.insert(step.name.clone(), repeat_scope_value(&iterations, &[]));
                        done.insert(step.name.clone());
                        continue;
                    }
                    if all_done && !converged && step.continues_on_failure() && has_downstream {
                        steps_scope.insert(step.name.clone(), repeat_scope_value(&iterations, &[]));
                        terminal_failed.insert(
                            step.name.clone(),
                            (
                                "failed",
                                format!(
                                    "step {:?} exhausted max_iterations ({}) without matching until",
                                    step.name, repeat.max_iterations
                                ),
                            ),
                        );
                        continue;
                    }
                }

                // Check terminal-failure precedence on any failed/indeterminate
                // iteration of a repeated step with `on_failure: continue`.
                if step.continues_on_failure() && has_downstream {
                    let any_indet = open_atts
                        .iter()
                        .any(|a| matches!(a.status.as_str(), "indeterminate" | "outcome_unknown"))
                        || latest_by_iter
                            .iter()
                            .any(|((n, _), cp)| n == &step.name && cp.status == "indeterminate");
                    let any_fail = any_indet
                        || latest_by_iter.iter().any(|((n, _), cp)| n == &step.name && cp.status == "failed")
                        || reconciled_failed.keys().any(|(n, _)| n == &step.name);
                    if any_fail {
                        let st = if any_indet { "indeterminate" } else { "failed" };
                        let err = latest_by_iter
                            .iter()
                            .find_map(|((n, _), cp)| (n == &step.name).then(|| cp.error.clone()).flatten())
                            .unwrap_or_else(|| format!("step {:?} failed", step.name));
                        let partial_scope = if over_resolution_failed {
                            empty_repeat_scope()
                        } else {
                            reconstruct_partial_repeat_scope(
                                &step.name,
                                repeat,
                                &latest_by_iter,
                                &reconciled_failed,
                            )
                        };
                        steps_scope.insert(step.name.clone(), partial_scope);
                        terminal_failed.insert(step.name.clone(), (st, err));
                    }
                }
            }

            Ok(ResumeState {
                latest_by_iter,
                done,
                steps_scope,
                skips,
                reconciled_failed,
                terminal_failed,
                output_bytes,
            })
        })
        .await
}

/// Reconstruct `scope["steps"][step_name]` for a repeated step that terminated
/// early on a failed or indeterminate iteration, matching the exact shape
/// exposed by the first pass so downstream compensating steps see identical
/// placeholder values across approval/resume boundaries (`docs/workflow-graph.md`
/// §5b).
fn reconstruct_partial_repeat_scope(
    step_name: &str,
    repeat: &RepeatDef,
    latest_by_iter: &BTreeMap<(String, i64), CheckpointRow>,
    reconciled_failed: &BTreeMap<(String, i64), String>,
) -> Value {
    let mut iterations = Vec::new();
    let mut failed_iterations = Vec::new();
    let continues_iter = repeat.over.is_some() && repeat.continues_on_iteration_failure();
    for k in 0..repeat.max_iterations as usize {
        let key = (step_name.to_string(), k as i64);
        if let Some(cp) = latest_by_iter.get(&key)
            && cp.status == "done"
        {
            iterations.push(cp.output.clone().unwrap_or(Value::Null));
        } else if continues_iter
            && (reconciled_failed.contains_key(&key)
                || latest_by_iter.get(&key).is_some_and(|cp| cp.status == "failed"))
        {
            iterations.push(Value::Null);
            failed_iterations.push(k);
        } else {
            break;
        }
    }
    repeat_scope_value(&iterations, &failed_iterations)
}

enum InstanceHalt {
    Pending { approval_id: i64, step_name: String, error: String },
    Denied { code: String, error: String },
    OutcomeUnknown { error: String },
    LeaseLost,
}

enum InstanceResult {
    Done(Value),
    Failed(String),
    Indeterminate(String),
    Halt(InstanceHalt),
}

struct ExecCtx<'a> {
    hub: &'a Hub,
    caller: &'a Caller,
    run: &'a RunRow,
    token: &'a str,
    latest_by_iter: &'a BTreeMap<(String, i64), CheckpointRow>,
}

/// Execute and checkpoint one logical step instance `(step, iteration)` —
/// shared by non-repeated steps (`iteration = 0, gate_iteration = None`) and
/// repeated step iterations (`iteration = k, gate_iteration = Some(k)`).
#[allow(clippy::too_many_arguments)]
async fn execute_step_instance(
    ctx: &ExecCtx<'_>,
    idx: usize,
    step: &StepDef,
    iteration: i64,
    gate_iteration: Option<i64>,
    scope: &Value,
    next_step_on_done: i64,
    cumulative_output_bytes: &mut usize,
) -> UaResult<InstanceResult> {
    let args = match substitute(&step.args, scope) {
        Ok(a) => a,
        Err(e) => {
            let result = (Outcome::Failed(e.to_string()), 0);
            let cp = StepCheckpoint {
                token: ctx.token,
                idx,
                step,
                iteration,
                result: &result,
                next_step: idx as i64,
                attempt_id: None,
            };
            if !checkpoint(ctx.hub, ctx.caller, ctx.run, &cp).await? {
                return Ok(InstanceResult::Halt(InstanceHalt::LeaseLost));
            }
            return Ok(InstanceResult::Failed(e.to_string()));
        }
    };

    let tool_meta = step.tool.as_deref().map(|t| {
        let def = registry().get(t);
        let read_only = def.is_some_and(|d| d.read_only);
        let idempotency_arg = def.and_then(|d| d.idempotency_arg);
        (t, read_only, idempotency_arg)
    });

    let mut mutating_coop = None;
    let (mut result, attempt_id, is_mutating) = match tool_meta {
        // Local step or read-only tool: no write-ahead attempt row.
        None | Some((_, true, _)) => {
            (run_non_mutating(ctx.hub, ctx.caller, ctx.run, step, gate_iteration, args).await, None, false)
        }
        // State-changing tool: two-transaction lease-fenced G4 protocol.
        Some((tool_name, false, idempotency_arg)) => {
            let (final_args, idem_key) =
                prepare_step_args(args.clone(), idempotency_arg, &ctx.run.run_id, &step.name, iteration);
            let args_digest = sha256_hex(&ua_core::canonical::to_string(&final_args));
            let (org, rid, sname) = (ctx.run.org_id.clone(), ctx.run.run_id.clone(), step.name.clone());
            let open = ctx
                .hub
                .db()
                .read_async(move |c| store::open_attempt(c, &org, &rid, &sname, iteration))
                .await?;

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
                            ctx.run.org_id.clone(),
                            ctx.run.run_id.clone(),
                            ctx.token.to_string(),
                            lease_deadline(),
                        );
                        let (sname, tname, label, err_copy) =
                            (step.name.clone(), tool_name.to_string(), ctx.caller.label.clone(), msg.clone());
                        let marked = ctx
                            .hub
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
                                        iteration,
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
                            return Ok(InstanceResult::Halt(InstanceHalt::LeaseLost));
                        }
                        msg
                    } else {
                        ctx.latest_by_iter
                            .get(&(step.name.clone(), iteration))
                            .and_then(|cp| cp.error.clone())
                            .unwrap_or_else(|| {
                                format!(
                                    "step_outcome_unknown: step {:?} iteration {iteration} ({tool_name}) \
                                     has an unresolved {:?} attempt; call workflow_step_reconcile before resuming",
                                    step.name, att.status
                                )
                            })
                    };
                    return Ok(InstanceResult::Halt(InstanceHalt::OutcomeUnknown { error: reason }));
                }
            };

            // Approval gate runs BEFORE Tx 1 so pending/denied gates never
            // create an `outcome_unknown` blocker, and Case A replay after
            // a consumed one-time pass parks a fresh approval.
            if let Some(stopped) =
                evaluate_step_gate(ctx.hub, ctx.caller, ctx.run, step, gate_iteration, &args).await
            {
                let result = (stopped, 0);
                let cp = StepCheckpoint {
                    token: ctx.token,
                    idx,
                    step,
                    iteration,
                    result: &result,
                    next_step: idx as i64,
                    attempt_id: None,
                };
                if !checkpoint(ctx.hub, ctx.caller, ctx.run, &cp).await? {
                    return Ok(InstanceResult::Halt(InstanceHalt::LeaseLost));
                }
                return Ok(match result.0 {
                    Outcome::Pending { approval_id, error } => InstanceResult::Halt(InstanceHalt::Pending {
                        approval_id,
                        step_name: step.name.clone(),
                        error,
                    }),
                    Outcome::Denied { code, error } => {
                        InstanceResult::Halt(InstanceHalt::Denied { code, error })
                    }
                    Outcome::Failed(e) | Outcome::Indeterminate(e) => InstanceResult::Failed(e),
                    Outcome::Done(v) => InstanceResult::Done(v),
                });
            }

            // Tx 1: write-ahead attempt row (lease-fenced, superseding any
            // prior Case A attempt atomically).
            let (org, rid, tok, deadline) =
                (ctx.run.org_id.clone(), ctx.run.run_id.clone(), ctx.token.to_string(), lease_deadline());
            let (sname, tname, key_copy, digest_copy) =
                (step.name.clone(), tool_name.to_string(), idem_key.clone(), args_digest.clone());
            let began = ctx
                .hub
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
                            iteration,
                            tool: &tname,
                            idempotency_key: key_copy.as_deref(),
                            args_digest: &digest_copy,
                            supersede_attempt_id: supersede_id,
                        },
                    )
                })
                .await?;
            let Some(aid) = began else {
                return Ok(InstanceResult::Halt(InstanceHalt::LeaseLost));
            };

            // Hold ONE cooperative section from before `run_mutating_call`
            // until after the checkpoint commits below: the nested `finish()`
            // drops its own guard on return, so holding this guard prevents a
            // cancellation arriving in that gap from aborting the workflow at
            // depth 0 before a known `Outcome::Done` settles its attempt.
            mutating_coop = crate::registry::enter_cooperative_section();

            // Execute the tool call, then settle in Tx 2 below.
            let res = run_mutating_call(ctx.hub, ctx.caller, tool_name, final_args).await;
            #[cfg(test)]
            let _ = AFTER_MUTATING_CALL_HOOK.try_with(|h| {
                if let Some(f) = h {
                    f();
                }
            });
            (res, Some(aid), true)
        }
    };

    // If cancellation fired and the step did NOT produce a known `Outcome::Done`,
    // honor cancellation immediately without writing a checkpoint (leaving a
    // cancelled or unknown mutating attempt open for G4 reconciliation as
    // designed). If the step DID return `Outcome::Done`, commit its checkpoint
    // under the active lease first, then honor cancellation before any next
    // step or iteration runs.
    if crate::registry::is_cancelled() && !matches!(result.0, Outcome::Done(_)) {
        return Err(workflow_cancelled_err());
    }

    // Enforce cumulative run output cap (`MAX_RUN_OUTPUT_BYTES = 8 MiB`, §5b).
    let mut done_size = 0usize;
    if let Outcome::Done(ref v) = result.0 {
        let size = serde_json::to_string(v).map(|s| s.len()).unwrap_or(usize::MAX);
        if cumulative_output_bytes.saturating_add(size) > MAX_RUN_OUTPUT_BYTES {
            let msg = format!(
                "step {:?} output ({size} bytes) exceeds the {MAX_RUN_OUTPUT_BYTES}-byte cumulative run output limit",
                step.name
            );
            result.0 = if is_mutating { Outcome::Indeterminate(msg) } else { Outcome::Failed(msg) };
        } else {
            done_size = size;
        }
    }

    let next_step = if matches!(result.0, Outcome::Done(_)) { next_step_on_done } else { idx as i64 };
    let cp =
        StepCheckpoint { token: ctx.token, idx, step, iteration, result: &result, next_step, attempt_id };
    let committed = checkpoint(ctx.hub, ctx.caller, ctx.run, &cp).await?;
    drop(mutating_coop);
    if crate::registry::is_cancelled() {
        return Err(workflow_cancelled_err());
    }
    if !committed {
        return Ok(InstanceResult::Halt(InstanceHalt::LeaseLost));
    }

    Ok(match result.0 {
        Outcome::Done(v) => {
            *cumulative_output_bytes = cumulative_output_bytes.saturating_add(done_size);
            InstanceResult::Done(v)
        }
        Outcome::Pending { approval_id, error } => {
            InstanceResult::Halt(InstanceHalt::Pending { approval_id, step_name: step.name.clone(), error })
        }
        Outcome::Denied { code, error } => InstanceResult::Halt(InstanceHalt::Denied { code, error }),
        Outcome::Failed(e) => InstanceResult::Failed(e),
        Outcome::Indeterminate(e) => InstanceResult::Indeterminate(e),
    })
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
    let mut scope =
        json!({ "inputs": Value::Object(run.inputs.clone()), "steps": Value::Object(resume.steps_scope) });
    let mut cumulative_output_bytes = resume.output_bytes;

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

    let exec_ctx = ExecCtx { hub, caller, run, token, latest_by_iter: &resume.latest_by_iter };

    macro_rules! apply_halt {
        ($halt:expr) => {
            match $halt {
                InstanceHalt::LeaseLost => return lease_lost_report(hub, run, def).await,
                InstanceHalt::Pending { approval_id: id, step_name: sname, error: e } => {
                    final_status = "pending-approval";
                    approval_id = Some(id);
                    pending_step = Some(sname);
                    error = Some(e);
                }
                InstanceHalt::Denied { code: c, error: e } => {
                    final_status = "denied";
                    code = Some(c);
                    error = Some(e);
                }
                InstanceHalt::OutcomeUnknown { error: e } => {
                    final_status = "indeterminate";
                    code = Some("step_outcome_unknown".into());
                    error = Some(e);
                }
            }
        };
    }

    if !stop_immediately {
        'run: loop {
            if crate::registry::is_cancelled() {
                return Err(workflow_cancelled_err());
            }
            if !drain_skips(hub, caller, run, def, token, &mut terminals).await? {
                return lease_lost_report(hub, run, def).await;
            }
            let Some(idx) = next_ready(def, &terminals) else { break };
            let step = &def.steps[idx];

            let next_step_on_done = next_step_after(def, &terminals, &step.name, StepTerminal::Done);

            let Some(repeat) = &step.repeat else {
                // Non-repeated step (`iteration = 0`, no iteration field on approval payload).
                match execute_step_instance(
                    &exec_ctx,
                    idx,
                    step,
                    0,
                    None,
                    &scope,
                    next_step_on_done,
                    &mut cumulative_output_bytes,
                )
                .await?
                {
                    InstanceResult::Done(v) => {
                        scope["steps"][&step.name] = as_scope_value(&v);
                        terminals.insert(step.name.clone(), StepTerminal::Done);
                    }
                    InstanceResult::Failed(e) => {
                        if step.continues_on_failure() {
                            terminals.insert(step.name.clone(), StepTerminal::Failed);
                            if final_status == "done" {
                                final_status = "failed";
                                error = Some(e);
                            }
                        } else {
                            final_status = "failed";
                            error = Some(e);
                            break 'run;
                        }
                    }
                    InstanceResult::Indeterminate(e) => {
                        if step.continues_on_failure() {
                            terminals.insert(step.name.clone(), StepTerminal::Failed);
                            if final_status == "done" {
                                final_status = "indeterminate";
                                error = Some(e);
                            }
                        } else {
                            final_status = "indeterminate";
                            error = Some(e);
                            break 'run;
                        }
                    }
                    InstanceResult::Halt(h) => {
                        apply_halt!(h);
                        break 'run;
                    }
                }
                continue;
            };

            // Repeated step (`repeat.over` or `repeat.until`, §5b).
            if let Some(over_expr) = &repeat.over {
                let resolved = substitute(&Value::String(over_expr.clone()), &scope);
                let items = match resolved {
                    Ok(Value::Array(arr)) if arr.len() <= repeat.max_iterations as usize => arr,
                    Ok(Value::Array(arr)) => {
                        let msg = format!(
                            "step {:?}: repeat.over resolved to {} items, exceeding max_iterations ({})",
                            step.name,
                            arr.len(),
                            repeat.max_iterations
                        );
                        let res = (Outcome::Failed(msg.clone()), 0);
                        let cp = StepCheckpoint {
                            token,
                            idx,
                            step,
                            iteration: 0,
                            result: &res,
                            next_step: idx as i64,
                            attempt_id: None,
                        };
                        if !checkpoint(hub, caller, run, &cp).await? {
                            return lease_lost_report(hub, run, def).await;
                        }
                        if step.continues_on_failure() {
                            scope["steps"][&step.name] = empty_repeat_scope();
                            terminals.insert(step.name.clone(), StepTerminal::Failed);
                            if final_status == "done" {
                                final_status = "failed";
                                error = Some(msg);
                            }
                            continue 'run;
                        }
                        final_status = "failed";
                        error = Some(msg);
                        break 'run;
                    }
                    Ok(_) => {
                        let msg = format!("step {:?}: repeat.over must resolve to a JSON array", step.name);
                        let res = (Outcome::Failed(msg.clone()), 0);
                        let cp = StepCheckpoint {
                            token,
                            idx,
                            step,
                            iteration: 0,
                            result: &res,
                            next_step: idx as i64,
                            attempt_id: None,
                        };
                        if !checkpoint(hub, caller, run, &cp).await? {
                            return lease_lost_report(hub, run, def).await;
                        }
                        if step.continues_on_failure() {
                            scope["steps"][&step.name] = empty_repeat_scope();
                            terminals.insert(step.name.clone(), StepTerminal::Failed);
                            if final_status == "done" {
                                final_status = "failed";
                                error = Some(msg);
                            }
                            continue 'run;
                        }
                        final_status = "failed";
                        error = Some(msg);
                        break 'run;
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        let res = (Outcome::Failed(msg.clone()), 0);
                        let cp = StepCheckpoint {
                            token,
                            idx,
                            step,
                            iteration: 0,
                            result: &res,
                            next_step: idx as i64,
                            attempt_id: None,
                        };
                        if !checkpoint(hub, caller, run, &cp).await? {
                            return lease_lost_report(hub, run, def).await;
                        }
                        if step.continues_on_failure() {
                            scope["steps"][&step.name] = empty_repeat_scope();
                            terminals.insert(step.name.clone(), StepTerminal::Failed);
                            if final_status == "done" {
                                final_status = "failed";
                                error = Some(msg);
                            }
                            continue 'run;
                        }
                        final_status = "failed";
                        error = Some(msg);
                        break 'run;
                    }
                };

                if items.is_empty() {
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
                                    reason: "repeat_stop",
                                    originator: &label,
                                },
                            )
                        })
                        .await?;
                    if !recorded {
                        return lease_lost_report(hub, run, def).await;
                    }
                    scope["steps"][&step.name] = empty_repeat_scope();
                    terminals.insert(step.name.clone(), StepTerminal::Skipped);
                    continue 'run;
                }

                let mut iterations = Vec::with_capacity(items.len());
                let mut failed_iterations = Vec::new();
                let mut first_err: Option<String> = None;
                let mut stopped_early = false;

                for (k, item) in items.iter().enumerate() {
                    if crate::registry::is_cancelled() {
                        return Err(workflow_cancelled_err());
                    }
                    let key = (step.name.clone(), k as i64);
                    if let Some(cp) = resume.latest_by_iter.get(&key)
                        && cp.status == "done"
                    {
                        iterations.push(cp.output.clone().unwrap_or(Value::Null));
                        continue;
                    }
                    if let Some(note) = resume.reconciled_failed.get(&key) {
                        if repeat.continues_on_iteration_failure() {
                            iterations.push(Value::Null);
                            failed_iterations.push(k);
                            first_err.get_or_insert_with(|| note.clone());
                            continue;
                        }
                        first_err = Some(note.clone());
                        stopped_early = true;
                        break;
                    }
                    if repeat.continues_on_iteration_failure()
                        && let Some(cp) = resume.latest_by_iter.get(&key)
                        && cp.status == "failed"
                    {
                        iterations.push(Value::Null);
                        failed_iterations.push(k);
                        first_err.get_or_insert_with(|| {
                            cp.error.clone().unwrap_or_else(|| format!("iteration {k} failed"))
                        });
                        continue;
                    }

                    scope["loop"] = json!({ "index": k, "item": item });
                    let iter_res = execute_step_instance(
                        &exec_ctx,
                        idx,
                        step,
                        k as i64,
                        Some(k as i64),
                        &scope,
                        idx as i64,
                        &mut cumulative_output_bytes,
                    )
                    .await?;
                    if let Some(obj) = scope.as_object_mut() {
                        obj.remove("loop");
                    }

                    match iter_res {
                        InstanceResult::Done(v) => iterations.push(v),
                        InstanceResult::Failed(e) => {
                            if repeat.continues_on_iteration_failure() {
                                iterations.push(Value::Null);
                                failed_iterations.push(k);
                                first_err.get_or_insert(e);
                            } else {
                                first_err = Some(e);
                                stopped_early = true;
                                break;
                            }
                        }
                        InstanceResult::Indeterminate(e) => {
                            // `indeterminate` ALWAYS halts the step and run immediately (§5b).
                            final_status = "indeterminate";
                            error = Some(e);
                            break 'run;
                        }
                        InstanceResult::Halt(h) => {
                            apply_halt!(h);
                            break 'run;
                        }
                    }
                }

                scope["steps"][&step.name] = repeat_scope_value(&iterations, &failed_iterations);
                if !stopped_early && failed_iterations.is_empty() {
                    terminals.insert(step.name.clone(), StepTerminal::Done);
                } else {
                    let msg = first_err.unwrap_or_else(|| format!("step {:?} failed", step.name));
                    if step.continues_on_failure() {
                        terminals.insert(step.name.clone(), StepTerminal::Failed);
                        if final_status == "done" {
                            final_status = "failed";
                            error = Some(msg);
                        }
                    } else {
                        final_status = "failed";
                        error = Some(msg);
                        break 'run;
                    }
                }
            } else if let Some(until) = &repeat.until {
                let mut iterations = Vec::new();
                let mut converged = false;
                let mut iter_err: Option<String> = None;

                for k in 0..repeat.max_iterations as usize {
                    if crate::registry::is_cancelled() {
                        return Err(workflow_cancelled_err());
                    }
                    let key = (step.name.clone(), k as i64);
                    if let Some(cp) = resume.latest_by_iter.get(&key)
                        && cp.status == "done"
                    {
                        let v = cp.output.clone().unwrap_or(Value::Null);
                        let matched = until_matches(&v, until);
                        iterations.push(v);
                        if matched {
                            converged = true;
                            break;
                        }
                        continue;
                    }
                    if let Some(note) = resume.reconciled_failed.get(&key) {
                        iter_err = Some(note.clone());
                        break;
                    }

                    let prev_val = iterations.last().cloned().unwrap_or(Value::Null);
                    scope["loop"] = json!({ "index": k, "prev": prev_val });
                    let iter_res = execute_step_instance(
                        &exec_ctx,
                        idx,
                        step,
                        k as i64,
                        Some(k as i64),
                        &scope,
                        idx as i64,
                        &mut cumulative_output_bytes,
                    )
                    .await?;
                    if let Some(obj) = scope.as_object_mut() {
                        obj.remove("loop");
                    }

                    match iter_res {
                        InstanceResult::Done(v) => {
                            let matched = until_matches(&v, until);
                            iterations.push(v);
                            if matched {
                                converged = true;
                                break;
                            }
                        }
                        InstanceResult::Failed(e) => {
                            iter_err = Some(e);
                            break;
                        }
                        InstanceResult::Indeterminate(e) => {
                            // `indeterminate` ALWAYS halts the step and run immediately (§5b).
                            final_status = "indeterminate";
                            error = Some(e);
                            break 'run;
                        }
                        InstanceResult::Halt(h) => {
                            apply_halt!(h);
                            break 'run;
                        }
                    }
                }

                scope["steps"][&step.name] = repeat_scope_value(&iterations, &[]);
                if let Some(msg) = iter_err {
                    if step.continues_on_failure() {
                        terminals.insert(step.name.clone(), StepTerminal::Failed);
                        if final_status == "done" {
                            final_status = "failed";
                            error = Some(msg);
                        }
                    } else {
                        final_status = "failed";
                        error = Some(msg);
                        break 'run;
                    }
                } else if converged || repeat.done_on_exhausted() {
                    terminals.insert(step.name.clone(), StepTerminal::Done);
                } else {
                    let msg = format!(
                        "step {:?} exhausted max_iterations ({}) without matching until ({} == {})",
                        step.name, repeat.max_iterations, until.field, until.equals
                    );
                    if step.continues_on_failure() {
                        terminals.insert(step.name.clone(), StepTerminal::Failed);
                        if final_status == "done" {
                            final_status = "failed";
                            error = Some(msg);
                        }
                    } else {
                        final_status = "failed";
                        error = Some(msg);
                        break 'run;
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
            oauth: None,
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
        let (outcome, _) = run_non_mutating(&hub, &caller, &run, &def.steps[0], None, json!({})).await;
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

    #[test]
    fn next_step_after_accounts_for_newly_decidable_skips() {
        let yaml = r#"
steps:
  - { name: check, tool: task_list, on_failure: continue }
  - { name: on_fail, tool: task_list, needs: [check], when: { step: check, is: failed } }
  - { name: after_skip, tool: task_list, needs: [on_fail], when: { step: on_fail, is: skipped } }
"#;
        let def = parse_definition("ns", yaml).unwrap();
        let terminals = BTreeMap::new();
        // When `check` finishes `done`, `on_fail` becomes decidably skipped (`condition`),
        // which unlocks `after_skip` (index 2) — so `next_step` must be 2, not 3 (done).
        assert_eq!(next_step_after(&def, &terminals, "check", StepTerminal::Done), 2);
    }

    #[test]
    fn repeat_validation_bounds_idempotency_guard_and_digest_stability() {
        let base_over = r#"
inputs: [items]
steps:
  - name: work
    tool: task_add
    repeat:
      max_iterations: 4
      over: "{{ inputs.items }}"
    args:
      title: "item-{{ loop.index }}-{{ loop.item }}"
"#;
        let d_over = parse_definition("rep-over", base_over).unwrap();
        let with_stop = base_over.replace(
            "      over: \"{{ inputs.items }}\"\n",
            "      over: \"{{ inputs.items }}\"\n      on_iteration_failure: stop\n",
        );
        let d_stop = parse_definition("rep-over", &with_stop).unwrap();
        assert_eq!(d_over.digest(), d_stop.digest(), "default on_iteration_failure: stop must normalize out");
        let with_cont = with_stop.replace("on_iteration_failure: stop", "on_iteration_failure: continue");
        let d_cont = parse_definition("rep-over", &with_cont).unwrap();
        assert_ne!(d_over.digest(), d_cont.digest(), "non-default on_iteration_failure must alter digest");

        // `until` default normalization (`on_exhausted: fail` -> None) vs `done`.
        let base_until = r#"
steps:
  - name: poll
    tool: task_list
    repeat:
      max_iterations: 3
      until: { field: "count", equals: 0 }
    args: {}
"#;
        let d_until = parse_definition("rep-until", base_until).unwrap();
        let with_fail = base_until.replace(
            "      until: { field: \"count\", equals: 0 }\n",
            "      until: { field: \"count\", equals: 0 }\n      on_exhausted: fail\n",
        );
        assert_eq!(d_until.digest(), parse_definition("rep-until", &with_fail).unwrap().digest());
        let with_done = with_fail.replace("on_exhausted: fail", "on_exhausted: done");
        assert_ne!(d_until.digest(), parse_definition("rep-until", &with_done).unwrap().digest());

        // Bounds: 0 and 17 refused.
        assert!(parse_definition("r", &base_over.replace("max_iterations: 4", "max_iterations: 0")).is_err());
        assert!(
            parse_definition("r", &base_over.replace("max_iterations: 4", "max_iterations: 17")).is_err()
        );

        // Mutual exclusion: both or neither refused.
        let both = base_over.replace(
            "      over: \"{{ inputs.items }}\"\n",
            "      over: \"{{ inputs.items }}\"\n      until: { field: \"ok\", equals: true }\n",
        );
        assert!(parse_definition("r", &both).is_err());
        let neither = base_over.replace("      over: \"{{ inputs.items }}\"\n", "");
        assert!(parse_definition("r", &neither).is_err());

        // Cross-mode options refused.
        let bad_iter_fail = base_until.replace(
            "      until: { field: \"count\", equals: 0 }\n",
            "      until: { field: \"count\", equals: 0 }\n      on_iteration_failure: continue\n",
        );
        assert!(parse_definition("r", &bad_iter_fail).is_err());
        let bad_exhaust = base_over.replace(
            "      over: \"{{ inputs.items }}\"\n",
            "      over: \"{{ inputs.items }}\"\n      on_exhausted: done\n",
        );
        assert!(parse_definition("r", &bad_exhaust).is_err());

        // Non-scalar `until.equals` refused.
        let non_scalar = base_until.replace("equals: 0", "equals: [1, 2]");
        assert!(parse_definition("r", &non_scalar).is_err());

        // Explicit idempotency_key without `{{ loop.index }}` refused; with `{{ loop.index }}` accepted.
        let fixed_key = base_over.replace(
            "      title: \"item-{{ loop.index }}-{{ loop.item }}\"\n",
            "      title: \"item-{{ loop.item }}\"\n      idempotency_key: \"fixed-key\"\n",
        );
        assert!(parse_definition("r", &fixed_key).unwrap_err().to_string().contains("loop.index"));
        let indexed_key = fixed_key.replace("fixed-key", "key-{{ loop.index }}");
        parse_definition("r", &indexed_key).unwrap();

        // Loop placeholder mode restrictions.
        let prev_in_over = base_over.replace("{{ loop.item }}", "{{ loop.prev }}");
        assert!(parse_definition("r", &prev_in_over).is_err());
        let item_in_until = base_until.replace("args: {}", "args: { status: \"{{ loop.item }}\" }");
        assert!(parse_definition("r", &item_in_until).is_err());
        let loop_without_repeat =
            "steps:\n  - { name: a, tool: task_add, args: { title: \"{{ loop.index }}\" } }\n";
        assert!(parse_definition("r", loop_without_repeat).is_err());

        // Static total executions cap: 16 * 16 = 256 OK, 257 refused.
        let mut cap_yaml = String::from("inputs: [items]\nsteps:\n");
        for i in 0..16 {
            cap_yaml.push_str(&format!(
                "  - name: s{i}\n    tool: task_list\n    repeat: {{ max_iterations: 16, over: \"{{{{ inputs.items }}}}\" }}\n"
            ));
        }
        parse_definition("cap", &cap_yaml).unwrap();
        cap_yaml.push_str("  - { name: extra, tool: task_list }\n");
        assert!(parse_definition("cap", &cap_yaml).unwrap_err().to_string().contains("256"));
    }

    #[tokio::test]
    async fn repeat_per_iteration_approval_never_replays_and_cumulative_output_cap_halts() {
        use ua_core::{ActorKind, Profile, identity::Transport};
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::in_memory(Config::for_home(dir.path())).unwrap();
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
            oauth: None,
        };
        let op = Caller {
            label: "owner".into(),
            kind: ActorKind::Human,
            profile: Profile::Operator,
            enforce_profile: true,
            session_key: None,
            transport: Transport::Http,
            org_id: ua_core::DEFAULT_ORG.into(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        };

        // 1. Per-iteration approval binding: identical substituted args on iter 0 and iter 1
        //    still require a distinct approval for iter 1 (no cross-iteration replay).
        let mut gated_step = StepDef::local("gated_loop", json!({ "fixed": "same-args" })).gated("merge");
        gated_step.repeat = Some(RepeatDef {
            max_iterations: 2,
            over: Some("{{ inputs.items }}".into()),
            until: None,
            on_iteration_failure: None,
            on_exhausted: None,
        });
        let def = Definition {
            name: "gated-repeat".into(),
            description: None,
            inputs: vec!["items".into()],
            steps: vec![gated_step],
        };
        let mut inputs = Map::new();
        inputs.insert("items".into(), json!(["a", "b"]));
        let run_id = new_run_id();
        create_run(&hub, &caller, ua_core::DEFAULT_ORG, &run_id, "workflow", &def, &inputs, None)
            .await
            .unwrap();
        let load = || {
            let rid = run_id.clone();
            hub.db().read(move |c| load_run(c, ua_core::DEFAULT_ORG, &rid)).unwrap().unwrap()
        };

        let r0 = execute(&hub, &caller, &load(), &def).await.unwrap();
        assert_eq!(r0.status, "pending-approval");
        let a0 = r0.approval_id.expect("iter 0 approval id");
        registry()
            .call(&hub, &op, "approval_resolve", json!({ "id": a0, "decision": "approve" }))
            .await
            .unwrap();

        let r1 = execute(&hub, &caller, &load(), &def).await.unwrap();
        assert_eq!(r1.status, "pending-approval", "iter 0 approval must never authorize iter 1");
        let a1 = r1.approval_id.expect("iter 1 approval id");
        assert_ne!(a0, a1, "iter 1 must park its own distinct approval bound to iteration=1");
        registry()
            .call(&hub, &op, "approval_resolve", json!({ "id": a1, "decision": "approve" }))
            .await
            .unwrap();

        let r2 = execute(&hub, &caller, &load(), &def).await.unwrap();
        assert_eq!(r2.status, "done");
        assert_eq!(r2.outputs["gated_loop"]["count"], 2);

        // 2. Cumulative 8 MiB run output cap (`MAX_RUN_OUTPUT_BYTES`): 960 KiB per iteration
        //    passes single-step 1 MiB cap for 8 iterations (~7.5 MiB), then fails on iteration 8.
        let chunk = "x".repeat(960 * 1024);
        let mut big_step = StepDef::local("big", json!({ "blob": "{{ inputs.chunk }}" }));
        big_step.repeat = Some(RepeatDef {
            max_iterations: 10,
            over: Some("{{ inputs.slots }}".into()),
            until: None,
            on_iteration_failure: None,
            on_exhausted: None,
        });
        let big_def = Definition {
            name: "big-repeat".into(),
            description: None,
            inputs: vec!["chunk".into(), "slots".into()],
            steps: vec![big_step],
        };
        let mut big_inputs = Map::new();
        big_inputs.insert("chunk".into(), json!(chunk));
        big_inputs.insert("slots".into(), json!([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]));
        let big_rid = new_run_id();
        create_run(&hub, &caller, ua_core::DEFAULT_ORG, &big_rid, "workflow", &big_def, &big_inputs, None)
            .await
            .unwrap();
        let big_run = hub
            .db()
            .read({
                let rid = big_rid.clone();
                move |c| load_run(c, ua_core::DEFAULT_ORG, &rid)
            })
            .unwrap()
            .unwrap();
        let big_rep = execute(&hub, &caller, &big_run, &big_def).await.unwrap();
        assert_eq!(big_rep.status, "failed");
        assert!(
            big_rep.error.as_deref().unwrap_or_default().contains("cumulative run output limit"),
            "{big_rep:?}"
        );
    }

    #[tokio::test]
    async fn mutating_step_returning_success_during_cancel_checkpoints_done_and_stops_before_next_step() {
        use ua_core::{ActorKind, Config, Profile, identity::Transport};

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let wf_dir = dir.path().join("workflows");
        std::fs::create_dir_all(&wf_dir).unwrap();
        std::fs::write(
            wf_dir.join("cancel-after-write.yaml"),
            r#"steps:
  - name: write_one
    tool: fs_write
    args:
      path: step1.txt
      content: written-by-step-1
  - name: write_two
    needs: [write_one]
    tool: fs_write
    args:
      path: step2.txt
      content: written-by-step-2
"#,
        )
        .unwrap();

        let mut cfg = Config::for_home(dir.path());
        cfg.workspace = Some(ws.clone());
        let hub = Hub::open(cfg).unwrap();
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
            oauth: None,
        };

        let cancel = tokio_util::sync::CancellationToken::new();
        let cancel_hook = cancel.clone();
        let (obs, _obs_rx) = super::super::RunIdObserver::channel();
        let obs_for_read = obs.clone();

        let deferred = registry()
            .start_deferred(&hub, &caller, "workflow_run", json!({ "name": "cancel-after-write" }))
            .await
            .unwrap();

        let hook: std::sync::Arc<dyn Fn() + Send + Sync> = std::sync::Arc::new(move || cancel_hook.cancel());
        let outcome = AFTER_MUTATING_CALL_HOOK
            .scope(
                Some(hook),
                super::super::scope_run_id_observer(Some(obs), deferred.finish_cancellable(cancel)),
            )
            .await;

        assert!(
            outcome.is_none(),
            "workflow should honor cancellation after checkpointing step 1; got {outcome:?}"
        );
        let run_id = obs_for_read.current().expect("workflow run_id should have been recorded");

        // Step 1 wrote its file; step 2 MUST NOT have run.
        assert_eq!(std::fs::read_to_string(ws.join("step1.txt")).unwrap(), "written-by-step-1");
        assert!(!ws.join("step2.txt").exists(), "next step must never run after cancellation");

        // Step 1 MUST have a committed `done` checkpoint and a settled `done`
        // attempt (NOT left `'started'`), and zero checkpoints for step 2.
        let (cps, attempt_statuses) = hub
            .db()
            .read({
                let rid = run_id.clone();
                move |c| {
                    let cps = store::latest_checkpoints(c, ua_core::DEFAULT_ORG, &rid)?;
                    let mut stmt = c.prepare(
                        "SELECT step_name, status FROM workflow_step_attempts \
                         WHERE org_id = ?1 AND run_id = ?2 ORDER BY id",
                    )?;
                    let atts: Vec<(String, String)> = stmt
                        .query_map(rusqlite::params![ua_core::DEFAULT_ORG, rid], |r| {
                            Ok((r.get(0)?, r.get(1)?))
                        })?
                        .collect::<Result<_, _>>()?;
                    Ok((cps, atts))
                }
            })
            .unwrap();
        assert_eq!(cps.len(), 1, "only step 1 should be checkpointed: {cps:?}");
        assert_eq!(cps.get("write_one").map(|c| c.status.as_str()), Some("done"));
        assert!(!cps.contains_key("write_two"), "step 2 must not be checkpointed");
        assert_eq!(
            attempt_statuses,
            vec![("write_one".to_string(), "done".to_string())],
            "step 1 attempt must settle to 'done' rather than staying open"
        );

        // Resuming the workflow later (after clearing the lease) MUST complete
        // cleanly without hitting `step_outcome_unknown` and now execute step 2.
        hub.db()
            .write({
                let rid = run_id.clone();
                move |tx| {
                    tx.execute(
                        "UPDATE workflow_runs SET lease_token = NULL, lease_expires_at = NULL \
                         WHERE org_id = ?1 AND run_id = ?2",
                        rusqlite::params![ua_core::DEFAULT_ORG, rid],
                    )?;
                    Ok(())
                }
            })
            .unwrap();
        let resumed = registry()
            .call(
                &hub,
                &caller,
                "workflow_run",
                json!({ "name": "cancel-after-write", "run_id": run_id, "resume": true }),
            )
            .await
            .unwrap();
        assert_eq!(resumed["status"], "done", "resume must not block on step_outcome_unknown: {resumed}");
        assert_eq!(std::fs::read_to_string(ws.join("step2.txt")).unwrap(), "written-by-step-2");
    }
}

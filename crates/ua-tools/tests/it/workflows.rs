//! Workflows, the langgraph tools and routines, through the governed registry.

use std::path::Path;

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, identity::Transport};
use ua_tools::families::routines;
use ua_tools::{Hub, Registry, builtin_registry};

struct H {
    hub: Hub,
    reg: Registry,
    _dir: tempfile::TempDir,
}

fn write_def(dir: &Path, name: &str, yaml: &str) {
    std::fs::write(dir.join("workflows").join(format!("{name}.yaml")), yaml).unwrap();
}

impl H {
    fn with(tweak: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workflows")).unwrap();
        let mut cfg = Config::for_home(dir.path());
        cfg.human_identities = vec!["operator".into()];
        cfg.profiles.insert("lead-1".into(), "coordinator".into());
        tweak(&mut cfg);
        let hub = Hub::in_memory(cfg).unwrap();
        // The hub-owner bootstrap `ua serve` runs (slice M2): since M2b a
        // routine fired in person runs as a human only while its owner is a
        // hub owner.
        ua_tools::people::bootstrap(&hub).unwrap();
        Self { hub, reg: builtin_registry(), _dir: dir }
    }

    fn new() -> Self {
        Self::with(|_| {})
    }

    fn def(&self, name: &str, yaml: &str) {
        write_def(self._dir.path(), name, yaml);
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        match self.reg.call(&self.hub, who, tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{tool}({args}) failed: {e}"),
        }
    }

    async fn err(&self, who: &Caller, tool: &str, args: Value) -> ua_core::UaError {
        match self.reg.call(&self.hub, who, tool, args.clone()).await {
            Ok(v) => panic!("{tool}({args}) should fail, got {v}"),
            Err(e) => e,
        }
    }

    async fn approve(&self, id: i64) {
        self.ok(&human(), "approval_resolve", json!({ "id": id, "decision": "approve" })).await;
    }

    async fn task_count(&self) -> i64 {
        self.hub.db().read(|c| Ok(c.query_row("SELECT count(*) FROM tasks", [], |r| r.get(0))?)).unwrap()
    }

    async fn notes(&self, id: i64) -> String {
        self.hub
            .db()
            .read(|c| {
                Ok(c.query_row("SELECT COALESCE(notes, '') FROM tasks WHERE id = ?1", [id], |r| r.get(0))?)
            })
            .unwrap()
    }
}

fn agent(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some("s1".into()),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn lead(label: &str) -> Caller {
    Caller { profile: Profile::Coordinator, ..agent(label) }
}

fn human() -> Caller {
    Caller { kind: ActorKind::Human, profile: Profile::Operator, enforce_profile: false, ..agent("operator") }
}

const TWO_STEP: &str = r#"
name: make-and-note
description: Create a task and note on another one.
inputs: [title, target]
steps:
  - name: make
    tool: task_add
    args:
      title: "{{ inputs.title }}"
  - name: note
    tool: task_update
    args:
      id: "{{ inputs.target }}"
      append_note: "made {{ steps.make.id }}"
"#;

#[tokio::test]
async fn list_shows_definitions_and_flags_bad_ones() {
    let h = H::new();
    h.def("make-and-note", TWO_STEP);
    h.def("bad", "steps:\n  - name: a\n    tool: workflow_run\n");
    let out = h.ok(&agent("builder-1"), "workflow_list", json!({})).await;
    let list = out["workflows"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    let good = list.iter().find(|w| w["name"] == "make-and-note").unwrap();
    assert_eq!(good["steps"], json!(["make", "note"]));
    assert_eq!(good["needs"], json!({"make": [], "note": ["make"]}));
    assert_eq!(good["inputs"], json!(["title", "target"]));
    let bad = list.iter().find(|w| w["name"] == "bad").unwrap();
    assert_eq!(bad["description"], "(unparseable definition)");
    assert!(bad["error"].as_str().unwrap().contains("curated"));
}

#[tokio::test]
async fn unrelated_branch_reference_is_rejected_before_any_step_runs() {
    let h = H::new();
    let builder = agent("builder-1");
    let yaml = r#"
steps:
  - { name: start, tool: task_add, args: { title: start } }
  - { name: left, tool: task_add, args: { title: left } }
  - { name: right, tool: task_add, needs: [start], args: { title: right } }
  - name: join
    needs: [left, right]
    tool: task_add
    args: { title: "join {{ steps.left.id }} {{ steps.right.id }}" }
"#;
    h.def("branches", yaml);
    let out = h.ok(&builder, "workflow_list", json!({})).await;
    assert_eq!(
        out["workflows"][0]["needs"],
        json!({"start": [], "left": ["start"], "right": ["start"], "join": ["left", "right"]})
    );
    h.def("branches", &yaml.replace("[left, right]", "[right]"));
    let error = h.err(&builder, "workflow_run", json!({"name": "branches"})).await;
    assert!(error.to_string().contains("steps.left.id"), "{error}");
    assert_eq!(h.task_count().await, 0);
}

#[tokio::test]
async fn data_passes_between_steps_and_inputs_are_explicit() {
    let h = H::new();
    let b = agent("builder-1");
    h.def("make-and-note", TWO_STEP);
    let target = h.ok(&b, "task_add", json!({ "title": "Target" })).await["id"].as_i64().unwrap();

    let e = h.err(&b, "workflow_run", json!({ "name": "make-and-note", "inputs": { "title": "x" } })).await;
    assert!(e.to_string().contains("missing required inputs"), "{e}");
    let e = h
        .err(
            &b,
            "workflow_run",
            json!({ "name": "make-and-note", "inputs": { "title": "x", "target": 1, "extra": 1 } }),
        )
        .await;
    assert!(e.to_string().contains("undeclared"), "{e}");
    let e = h.err(&b, "workflow_run", json!({ "name": "make-and-note", "author": "someone-else" })).await;
    assert_eq!(e.code(), "denied", "{e}");

    let out = h
        .ok(
            &b,
            "workflow_run",
            json!({ "name": "make-and-note", "inputs": { "title": "New", "target": target } }),
        )
        .await;
    assert_eq!(out["status"], "done", "{out}");
    let made = out["outputs"]["make"]["id"].as_i64().unwrap();
    assert!(h.notes(target).await.contains(&format!("made {made}")));
    assert_eq!(out["steps"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn a_step_calling_a_profile_denied_tool_is_refused() {
    let h = H::new();
    h.def(
        "make-then-notify",
        r#"
steps:
  - name: make
    tool: task_add
    args: { title: "before" }
  - name: tell
    tool: notify
    args: { message: "hello" }
"#,
    );
    // Developer profiles do not see `notify`; the workflow must not either.
    let out = h.ok(&agent("builder-1"), "workflow_run", json!({ "name": "make-then-notify" })).await;
    assert_eq!(out["status"], "denied", "{out}");
    assert_eq!(out["code"], "profile_denied");
    let tell = &out["steps"][1];
    assert_eq!(tell["status"], "denied");
    assert_eq!(tell["attempts"], 1);
    assert_eq!(out["steps"][0]["status"], "done");
}

#[tokio::test]
async fn only_read_only_steps_are_retried() {
    let vault = tempfile::tempdir().unwrap();
    let path = vault.path().to_path_buf();
    let h = H::with(|c| c.vault_path = Some(path));
    let b = agent("builder-1");
    // A definition may not ask to retry a mutating tool.
    h.def(
        "retry-write",
        "steps:\n  - name: make\n    tool: task_add\n    args: { title: x }\n    retries: 2\n",
    );
    let e = h.err(&b, "workflow_run", json!({ "name": "retry-write" })).await;
    assert!(e.to_string().contains("read-only"), "{e}");
    assert_eq!(h.task_count().await, 0);

    // A failing read-only step is retried up to `retries`, then fails.
    h.def(
        "retry-read",
        "steps:\n  - name: look\n    tool: vault_read\n    args: { path: missing.md }\n    retries: 2\n",
    );
    let out = h.ok(&b, "workflow_run", json!({ "name": "retry-read" })).await;
    assert_eq!(out["status"], "failed", "{out}");
    assert_eq!(out["steps"][0]["attempts"], 3, "{out}");

    // A failing mutating step runs once and is left for an operator.
    h.def(
        "write-once",
        "steps:\n  - name: note\n    tool: task_update\n    args: { id: 999, append_note: x }\n",
    );
    let out = h.ok(&b, "workflow_run", json!({ "name": "write-once" })).await;
    assert_eq!(out["status"], "indeterminate", "{out}");
    assert_eq!(out["steps"][0]["status"], "indeterminate", "{out}");
    assert_eq!(out["steps"][0]["attempts"], 1, "{out}");
}

#[tokio::test]
async fn resume_continues_after_a_failed_step_without_replaying() {
    let h = H::new();
    let b = agent("builder-1");
    h.def("make-and-note", TWO_STEP);
    // The note step targets a task that does not exist yet.
    let out = h
        .ok(
            &b,
            "workflow_run",
            json!({ "name": "make-and-note", "inputs": { "title": "First", "target": 2 } }),
        )
        .await;
    // task_update changes state, so its failure needs an operator: never
    // retried, the run stops as indeterminate.
    assert_eq!(out["status"], "indeterminate", "{out}");
    assert_eq!(out["steps"][1]["attempts"], 1, "{out}");
    let run_id = out["run_id"].as_str().unwrap().to_string();
    assert_eq!(h.task_count().await, 1);

    // Another agent may not resume it; run_id without resume is refused.
    let e = h
        .err(
            &agent("builder-2"),
            "workflow_run",
            json!({ "name": "make-and-note", "run_id": run_id, "resume": true }),
        )
        .await;
    assert!(e.to_string().contains("only its owner"), "{e}");
    let e = h.err(&b, "workflow_run", json!({ "name": "make-and-note", "run_id": run_id })).await;
    assert!(e.to_string().contains("resume=true"), "{e}");

    h.ok(&b, "task_add", json!({ "title": "Now task 2 exists" })).await;
    let out =
        h.ok(&b, "workflow_run", json!({ "name": "make-and-note", "run_id": run_id, "resume": true })).await;
    assert_eq!(out["status"], "done", "{out}");
    assert_eq!(out["resumed"], true);
    assert_eq!(h.task_count().await, 2, "the completed `make` step was not run again");
    assert!(h.notes(2).await.contains("made 1"));

    // A finished run resumes as a duplicate and executes nothing.
    let again =
        h.ok(&b, "workflow_run", json!({ "name": "make-and-note", "run_id": run_id, "resume": true })).await;
    assert_eq!(again["duplicate"], true);
    assert_eq!(h.task_count().await, 2);

    // A changed definition refuses the resume of an older run.
    let out = h
        .ok(
            &b,
            "workflow_run",
            json!({ "name": "make-and-note", "inputs": { "title": "Third", "target": 99 } }),
        )
        .await;
    let stale = out["run_id"].as_str().unwrap().to_string();
    h.def("make-and-note", &TWO_STEP.replace("Create a task", "Create one task"));
    let e =
        h.err(&b, "workflow_run", json!({ "name": "make-and-note", "run_id": stale, "resume": true })).await;
    assert_eq!(e.code(), "conflict");
}

const FAN_OUT: &str = r#"
name: fan-out
inputs: [seed]
steps:
  - name: start
    tool: task_add
    args: { title: "start {{ inputs.seed }}" }
  - name: left
    tool: task_add
    args: { title: "left {{ steps.start.id }}" }
  - name: right
    tool: task_add
    needs: [start]
    args: { title: "right {{ steps.start.id }}" }
  - name: join
    tool: task_update
    needs: [left, right]
    args:
      id: "{{ steps.right.id }}"
      append_note: "left={{ steps.left.id }} right={{ steps.right.id }}"
"#;

#[tokio::test]
async fn fan_out_and_fan_in_run_in_definition_order_and_the_join_sees_both_outputs() {
    let h = H::new();
    let b = agent("builder-1");
    h.def("fan-out", FAN_OUT);
    let out = h.ok(&b, "workflow_run", json!({ "name": "fan-out", "inputs": { "seed": "s1" } })).await;
    assert_eq!(out["status"], "done", "{out}");
    let names: Vec<&str> =
        out["steps"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["start", "left", "right", "join"], "{out}");
    for s in out["steps"].as_array().unwrap() {
        assert_eq!(s["status"], "done", "{out}");
    }
    let start = out["outputs"]["start"]["id"].as_i64().unwrap();
    let left = out["outputs"]["left"]["id"].as_i64().unwrap();
    let right = out["outputs"]["right"]["id"].as_i64().unwrap();
    assert_eq!(h.task_count().await, 3);
    // The join read both branch outputs through its transitive needs.
    assert!(h.notes(right).await.contains(&format!("left={left} right={right}")));
    // Checkpoints were recorded in deterministic definition order (lowest ready index first).
    let cps = h.ok(&b, "langgraph_checkpoints", json!({ "run_id": out["run_id"] })).await;
    let seen: Vec<&str> =
        cps["records"].as_array().unwrap().iter().map(|r| r["node"].as_str().unwrap()).collect();
    assert_eq!(seen, vec!["join", "right", "left", "start"], "newest first: {cps}");
    assert!(start > 0);
}

#[tokio::test]
async fn resume_mid_dag_does_not_replay_a_completed_branch_or_reorder_checkpoints() {
    let h = H::with(|c| c.approval_tools = vec!["task_add".into()]);
    let b = agent("builder-1");
    h.def(
        "resume-dag",
        r#"
name: resume-dag
steps:
  - { name: start, tool: task_list }
  - { name: left, tool: task_list, needs: [start] }
  - { name: right, tool: task_add, needs: [start], args: { title: branch } }
  - { name: join, tool: task_list, needs: [left, right] }
"#,
    );
    let out = h.ok(&b, "workflow_run", json!({ "name": "resume-dag" })).await;
    assert_eq!(out["status"], "pending-approval", "{out}");
    assert_eq!(out["pending_step"], "right", "{out}");
    let approval = out["approval_id"].as_i64().unwrap();
    assert_eq!(h.task_count().await, 0);
    h.approve(approval).await;
    let run_id = out["run_id"].as_str().unwrap();
    let out =
        h.ok(&b, "workflow_run", json!({ "name": "resume-dag", "run_id": run_id, "resume": true })).await;
    assert_eq!(out["status"], "done", "{out}");
    assert_eq!(h.task_count().await, 1, "the approved branch ran once");
    let names: Vec<&str> =
        out["steps"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["start", "left", "right", "join"]);
    let cps = h.ok(&b, "langgraph_checkpoints", json!({ "run_id": run_id })).await;
    let records = cps["records"].as_array().unwrap();
    let pairs: Vec<(&str, &str)> =
        records.iter().map(|r| (r["node"].as_str().unwrap(), r["status"].as_str().unwrap())).collect();
    assert_eq!(
        pairs,
        vec![
            ("join", "done"),
            ("right", "done"),
            ("right", "pending-approval"),
            ("left", "done"),
            ("start", "done"),
        ],
        "newest first; the completed left branch was not re-run: {cps}"
    );
}

const BRANCHY_FAILURE: &str = r#"
name: branchy-failure
steps:
  - { name: start, tool: task_add, args: { title: start } }
  - name: bad
    tool: task_list
    needs: [start]
    args: { not_a_field: true }
  - { name: independent, tool: task_add, needs: [start], args: { title: independent } }
  - { name: dependent, tool: task_add, needs: [bad], args: { title: dependent } }
"#;

#[tokio::test]
async fn failed_step_with_on_failure_continue_lets_an_independent_branch_finish_and_run_still_fails() {
    let h = H::new();
    let b = agent("builder-1");
    let yaml =
        BRANCHY_FAILURE.replacen("    needs: [start]\n", "    needs: [start]\n    on_failure: continue\n", 1);
    h.def("branchy-failure", &yaml);
    let out = h.ok(&b, "workflow_run", json!({ "name": "branchy-failure" })).await;
    assert_eq!(out["status"], "failed", "{out}");
    assert!(out["error"].as_str().unwrap().contains("not_a_field"), "{out}");
    let steps: Vec<(&str, &str)> = out["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["name"].as_str().unwrap(), s["status"].as_str().unwrap()))
        .collect();
    assert_eq!(steps, vec![("start", "done"), ("bad", "failed"), ("independent", "done")], "{out}");
    assert_eq!(h.task_count().await, 2, "the independent branch ran; the dependent did not");
}

#[tokio::test]
async fn failed_step_with_the_default_stop_never_starts_an_independent_branch() {
    let h = H::new();
    let b = agent("builder-1");
    h.def("branchy-failure", BRANCHY_FAILURE);
    let out = h.ok(&b, "workflow_run", json!({ "name": "branchy-failure" })).await;
    assert_eq!(out["status"], "failed", "{out}");
    let names: Vec<&str> =
        out["steps"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["start", "bad"], "{out}");
    assert_eq!(h.task_count().await, 1, "default on_failure stops the run at the failed step");
}

#[tokio::test]
async fn approval_held_step_resumes_after_the_decision() {
    let h = H::with(|c| c.approval_tools = vec!["task_add".into()]);
    let b = agent("builder-1");
    h.def("make-and-note", TWO_STEP);
    let out = h
        .ok(
            &b,
            "workflow_run",
            json!({ "name": "make-and-note", "inputs": { "title": "Gated", "target": 1 } }),
        )
        .await;
    assert_eq!(out["status"], "pending-approval", "{out}");
    assert_eq!(out["pending_step"], "make");
    let approval = out["approval_id"].as_i64().unwrap();
    h.approve(approval).await;
    let run_id = out["run_id"].as_str().unwrap();
    let out =
        h.ok(&b, "workflow_run", json!({ "name": "make-and-note", "run_id": run_id, "resume": true })).await;
    assert_eq!(out["status"], "done", "{out}");
    assert!(h.notes(1).await.contains("made 1"));

    let cps = h.ok(&b, "langgraph_checkpoints", json!({ "run_id": run_id })).await;
    let statuses: Vec<&str> =
        cps["records"].as_array().unwrap().iter().map(|r| r["status"].as_str().unwrap()).collect();
    assert_eq!(statuses, vec!["done", "done", "pending-approval"], "newest first");
}

#[tokio::test]
async fn role_workflows_and_their_arguments_are_refused() {
    let h = H::new();
    h.def("roles", "roles: { builder: { team: x } }\nsteps:\n  - name: a\n    tool: task_list\n");
    let b = agent("builder-1");
    let e = h.err(&b, "workflow_run", json!({ "name": "roles" })).await;
    assert!(e.to_string().contains("role workflow"), "{e}");
    let e = h.err(&b, "workflow_run", json!({ "name": "roles", "instance_id": "x" })).await;
    assert!(e.to_string().contains("not supported"), "{e}");
}

async fn claimed_task(h: &H, who: &Caller) -> i64 {
    let id = h.ok(who, "task_add", json!({ "title": "Graph work" })).await["id"].as_i64().unwrap();
    h.ok(who, "task_claim", json!({ "id": id })).await;
    id
}

#[tokio::test]
async fn langgraph_progress_note_waits_for_approval_then_records_once() {
    let h = H::new();
    let b = agent("builder-1");
    let task = claimed_task(&h, &b).await;
    let digest = "a".repeat(64);
    let e = h.err(&b, "langgraph_progress_note", json!({ "task_id": task, "output_digest": "ABC" })).await;
    assert_eq!(e.code(), "invalid_argument");
    let e = h
        .err(
            &agent("builder-2"),
            "langgraph_progress_note",
            json!({ "task_id": task, "output_digest": digest }),
        )
        .await;
    assert_eq!(e.code(), "denied");

    let first =
        h.ok(&b, "langgraph_progress_note", json!({ "task_id": task, "output_digest": digest })).await;
    assert_eq!(first["status"], "interrupted", "{first}");
    assert_eq!(first["outcome"], "approval_interrupted");
    let run_id = first["run_id"].as_str().unwrap().to_string();
    assert!(!h.notes(task).await.contains("[langgraph progress]"));
    h.approve(first["interrupted_by"]["approval_id"].as_i64().unwrap()).await;

    let done = h
        .ok(
            &b,
            "langgraph_progress_note",
            json!({ "task_id": task, "output_digest": digest, "run_id": run_id }),
        )
        .await;
    assert_eq!(done["status"], "completed", "{done}");
    assert_eq!(done["outcome"], "run_completed");
    assert!(done["output"]["note"].as_str().unwrap().contains(&digest));
    let notes = h.notes(task).await;
    assert_eq!(notes.matches("[langgraph progress]").count(), 1);

    let dup = h
        .ok(
            &b,
            "langgraph_progress_note",
            json!({ "task_id": task, "output_digest": digest, "run_id": run_id }),
        )
        .await;
    assert_eq!(dup["duplicate"], true);
    assert_eq!(h.notes(task).await.matches("[langgraph progress]").count(), 1);
}

#[tokio::test]
async fn langgraph_workflow_run_stops_at_build_and_merge_gates() {
    let h = H::new();
    let b = agent("builder-1");
    let task = claimed_task(&h, &b).await;
    let args = json!({ "task_id": task, "query": "ship it" });
    let first = h.ok(&b, "langgraph_workflow_run", args.clone()).await;
    assert_eq!(first["status"], "interrupted", "{first}");
    assert_eq!(first["pending_hop"], "build");
    let run_id = first["run_id"].as_str().unwrap().to_string();
    h.approve(first["interrupted_by"]["approval_id"].as_i64().unwrap()).await;

    let mut again = args.clone();
    again["run_id"] = json!(run_id);
    let second = h.ok(&b, "langgraph_workflow_run", again.clone()).await;
    assert_eq!(second["pending_hop"], "merge", "{second}");
    assert!(h.notes(task).await.contains("[langgraph build]"));
    h.approve(second["interrupted_by"]["approval_id"].as_i64().unwrap()).await;

    let third = h.ok(&b, "langgraph_workflow_run", again.clone()).await;
    assert_eq!(third["status"], "completed", "{third}");
    assert!(third["output"]["receipts"]["merge"].is_string());
    assert!(h.notes(task).await.contains("[langgraph merge]"));

    // A different query is refused; a released claim denies further resumes.
    let mut wrong = again.clone();
    wrong["query"] = json!("something else");
    assert_eq!(h.err(&b, "langgraph_workflow_run", wrong).await.code(), "invalid_argument");
}

#[tokio::test]
async fn langgraph_run_is_gated_and_refuses_stale_authority() {
    let h = H::new();
    let b = agent("builder-1");
    let task = claimed_task(&h, &b).await;
    let e = h.err(&b, "langgraph_run", json!({ "task_id": task })).await;
    assert!(e.to_string().contains("query"), "{e}");
    let first = h.ok(&b, "langgraph_run", json!({ "task_id": task, "query": "rust cron crates" })).await;
    assert_eq!(first["outcome"], "approval_interrupted", "{first}");
    assert!(first["budget_revision"].as_str().unwrap().len() == 64);
    let run_id = first["run_id"].as_str().unwrap().to_string();

    // The task leaves `doing`: the resume is refused as stale authority.
    h.ok(&b, "task_update", json!({ "id": task, "status": "blocked" })).await;
    let out = h.ok(&b, "langgraph_run", json!({ "run_id": run_id, "resume": true })).await;
    assert_eq!(out["outcome"], "run_denied", "{out}");
    assert_eq!(out["code"], "stale_authority");

    let missing =
        h.ok(&b, "langgraph_run", json!({ "run_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "resume": true })).await;
    assert_eq!(missing["code"], "checkpoint_missing");
}

// ---------------------------------------------------------------------------
// Routines

fn ts(s: &str) -> jiff::Timestamp {
    s.parse().unwrap()
}

async fn routine_rows(h: &H) -> Vec<Value> {
    let out = h.ok(&lead("lead-1"), "routine_list", json!({ "recent_runs": 20 })).await;
    out["routines"][0]["recent_runs"].as_array().unwrap().clone()
}

#[tokio::test]
async fn cron_tick_is_deterministic_and_idempotent() {
    let h = H::new();
    let l = lead("lead-1");
    // Developers cannot manage routines.
    assert_eq!(
        h.err(&agent("builder-1"), "routine_add", json!({ "title": "x", "schedule": "* * * * *" }))
            .await
            .code(),
        "denied"
    );
    let e = h.err(&l, "routine_add", json!({ "title": "x", "schedule": "* * * * * *" })).await;
    assert!(e.to_string().contains("five"), "{e}");
    let id = h
        .ok(
            &l,
            "routine_add",
            json!({ "title": "Quarter-hourly sweep", "schedule": "*/15 * * * *", "start_at": "2026-01-01T10:00:00+00:00" }),
        )
        .await["id"]
        .as_i64()
        .unwrap();

    // Disabled hubs do nothing unless forced.
    let off = routines::tick(&h.hub, ts("2026-01-01T10:20:00Z"), false).await.unwrap();
    assert_eq!(off["status"], "disabled");

    let first = routines::tick(&h.hub, ts("2026-01-01T10:20:10Z"), true).await.unwrap();
    assert_eq!(first["created"], 1, "{first}");
    let again = routines::tick(&h.hub, ts("2026-01-01T10:20:40Z"), true).await.unwrap();
    assert_eq!(again["created"], 0, "a repeated tick in the same minute fires nothing: {again}");
    let runs = routine_rows(&h).await;
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["fire_key"], "cron:2026-01-01T10:15:00+00:00");
    let task = runs[0]["task_id"].as_i64().unwrap();
    assert!(h.notes(task).await.contains(&format!("[routine: {id}]")));

    // Two slots later the first task is still open: concurrency=skip skips.
    let skipped = routines::tick(&h.hub, ts("2026-01-01T10:50:00Z"), true).await.unwrap();
    assert_eq!(skipped["skipped"], 1, "{skipped}");
    assert_eq!(skipped["skip_reasons"]["overlap"], 1);
    assert_eq!(
        routine_rows(&h).await[0]["fire_key"],
        "cron:2026-01-01T10:45:00+00:00",
        "catch_up=last fires the latest slot only"
    );

    // Paused routines do not fire; cron routines cannot be fired by hand.
    h.ok(&l, "routine_pause", json!({ "routine_id": id })).await;
    let paused = routines::tick(&h.hub, ts("2026-01-01T12:00:00Z"), true).await.unwrap();
    assert_eq!(paused["created"], 0);
    assert_eq!(paused["skipped"], 0);
}

#[tokio::test]
async fn catch_up_all_queues_behind_open_work() {
    let h = H::new();
    let l = lead("lead-1");
    h.ok(
        &l,
        "routine_add",
        json!({
            "title": "Hourly",
            "schedule": "0 * * * *",
            "start_at": "2026-01-01T00:30:00+00:00",
            "catch_up": "all",
            "concurrency": "queue",
        }),
    )
    .await;
    let out = routines::tick(&h.hub, ts("2026-01-01T03:10:00Z"), true).await.unwrap();
    assert_eq!(out["created"], 1, "{out}");
    assert_eq!(out["queued"], 2);
    let runs = routine_rows(&h).await;
    let first_task = runs.last().unwrap()["task_id"].as_i64().unwrap();
    h.ok(&l, "task_update", json!({ "id": first_task, "status": "done" })).await;
    let out = routines::tick(&h.hub, ts("2026-01-01T03:11:00Z"), true).await.unwrap();
    assert_eq!(out["released"], 1, "{out}");
}

/// Task #3225: a fire creates its task with the same helper as every other
/// task. A stored title the task rules refuse is fitted, so the fire works.
#[tokio::test]
async fn a_fires_task_is_redacted_and_keeps_its_status_and_event_fields() {
    let h = H::with(|c| c.routines_enabled = true);
    let l = lead("lead-1");
    let secret = format!("ghp_{}", "A1b2".repeat(9));
    let id = h
        .ok(
            &l,
            "routine_add",
            json!({
                "title": "# Nightly check", "notes": format!("Use {secret} here"), "trigger": "api",
                "concurrency": "queue", "project": "web", "domain": "ops", "lane": "tracking",
            }),
        )
        .await["id"]
        .as_i64()
        .unwrap();
    for (key, fire, status) in [("evt-1", "created", "open"), ("evt-2", "queued", "blocked")] {
        let fired = h.ok(&l, "routine_fire", json!({ "routine_id": id, "idempotency_key": key })).await;
        assert_eq!(fired["status"], fire, "{fired}");
        let task = fired["task_id"].as_i64().unwrap();
        let (row, events) = h
            .hub
            .db()
            .read(|c| {
                let row: Vec<String> = c.query_row(
                    "SELECT title, notes, status, priority, project, domain, lane FROM tasks WHERE id = ?1",
                    [task],
                    |r| (0..7).map(|i| r.get(i)).collect(),
                )?;
                let events: Vec<(String, String)> = c
                    .prepare(
                        "SELECT payload, originator FROM event_log WHERE channel = 'agent.task.created' \
                         AND json_extract(payload, '$.task_id') = ?1",
                    )?
                    .query_map([task], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<Result<_, _>>()?;
                Ok((row, events))
            })
            .unwrap();
        assert!(row[1].starts_with("Use [REDACTED_SECRET] here\n[routine: "), "{row:?}");
        assert_eq!(row[0], "Nightly check");
        assert_eq!(row[2..], [status, "med", "web", "ops", "tracking"]);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].1, "lead-1");
        assert_eq!(
            serde_json::from_str::<Value>(&events[0].0).unwrap(),
            json!({
                "task_id": task, "routine_id": id, "status": status, "title": "Nightly check",
                "priority": "med", "parent_id": null,
            })
        );
    }
}

#[tokio::test]
async fn api_routines_fire_once_per_key_and_run_their_workflow_as_owner() {
    let h = H::with(|c| c.routines_enabled = true);
    h.def(
        "list-tasks",
        "inputs: [status]\nsteps:\n  - name: list\n    tool: task_list\n    args: { status: \"{{ inputs.status }}\" }\n",
    );
    h.def("say", "steps:\n  - name: tell\n    tool: notify\n    args: { message: hi }\n");
    let l = lead("lead-1");
    let e =
        h.err(&l, "routine_add", json!({ "title": "x", "trigger": "api", "workflow": "list-tasks" })).await;
    assert!(e.to_string().contains("missing required inputs"), "{e}");
    let id = h
        .ok(
            &l,
            "routine_add",
            json!({ "title": "On event", "trigger": "api", "workflow": "list-tasks", "inputs": { "status": "open" } }),
        )
        .await["id"]
        .as_i64()
        .unwrap();
    let fired = h.ok(&l, "routine_fire", json!({ "routine_id": id, "idempotency_key": "evt-1" })).await;
    assert_eq!(fired["status"], "created", "{fired}");
    assert_eq!(fired["workflow"]["status"], "done", "{fired}");
    let replay = h.ok(&l, "routine_fire", json!({ "routine_id": id, "idempotency_key": "evt-1" })).await;
    assert_eq!(replay["task_id"], fired["task_id"]);
    assert_eq!(replay["replayed"], true);

    // The owner `lead-2` holds coordinator in this session, but its
    // configured default is developer: the routine's workflow runs with the
    // default, so a step the developer profile cannot see is refused.
    let l2 = lead("lead-2");
    let id2 = h
        .ok(&l2, "routine_add", json!({ "title": "Tell", "trigger": "webhook", "workflow": "say" }))
        .await["id"]
        .as_i64()
        .unwrap();
    let fired = h.ok(&l2, "routine_fire", json!({ "routine_id": id2, "idempotency_key": "evt-9" })).await;
    assert_eq!(fired["workflow"]["status"], "denied", "{fired}");

    // Cron routines are fired by the scheduler only.
    let cron = h.ok(&l, "routine_add", json!({ "title": "c", "schedule": "0 0 * * *" })).await["id"]
        .as_i64()
        .unwrap();
    let e = h.err(&l, "routine_fire", json!({ "routine_id": cron, "idempotency_key": "k" })).await;
    assert!(e.to_string().contains("scheduler"), "{e}");
}

fn paused_events(h: &H) -> Vec<Value> {
    h.hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT payload FROM event_log WHERE channel = 'agent.routine.paused' ORDER BY seq",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            Ok(rows.map(|r| serde_json::from_str(&r.unwrap()).unwrap()).collect())
        })
        .unwrap()
}

#[tokio::test]
async fn only_the_owner_or_a_human_fires_or_pauses_a_routine() {
    let h = H::with(|c| c.routines_enabled = true);
    h.def("list-open", "steps:\n  - name: list\n    tool: task_list\n    args: { status: open }\n");
    let owner = lead("lead-1");
    let other = lead("lead-3");
    let id = h
        .ok(&owner, "routine_add", json!({ "title": "On event", "trigger": "api", "workflow": "list-open" }))
        .await["id"]
        .as_i64()
        .unwrap();

    // Another agent, even one allowed the tool, may not fire or pause it.
    let e = h.err(&other, "routine_fire", json!({ "routine_id": id, "idempotency_key": "evt-1" })).await;
    assert_eq!(e.code(), "denied", "{e}");
    assert!(e.to_string().contains("owner"), "{e}");
    assert_eq!(h.task_count().await, 0, "a refused fire creates nothing");
    let e = h.err(&other, "routine_pause", json!({ "routine_id": id })).await;
    assert_eq!(e.code(), "denied", "{e}");
    assert!(paused_events(&h).is_empty());

    // A verified human may fire it; the workflow still runs as the agent owner.
    let fired = h.ok(&human(), "routine_fire", json!({ "routine_id": id, "idempotency_key": "evt-2" })).await;
    assert_eq!(fired["status"], "created", "{fired}");
    assert_eq!(fired["workflow"]["actor_kind"], "agent", "{fired}");

    // Pause and resume record the previous state.
    let out = h.ok(&owner, "routine_pause", json!({ "routine_id": id })).await;
    assert_eq!(out["previous_paused"], 0);
    let out = h.ok(&human(), "routine_pause", json!({ "routine_id": id, "paused": false })).await;
    assert_eq!(out["previous_paused"], 1);
    let events = paused_events(&h);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["paused"], true);
    assert_eq!(events[0]["previous_paused"], false);
    assert_eq!(events[1]["paused"], false);
    assert_eq!(events[1]["previous_paused"], true);
}

#[tokio::test]
async fn a_humans_routine_never_runs_unattended_with_human_authority() {
    let h = H::with(|c| c.routines_enabled = true);
    h.def("list-open", "steps:\n  - name: list\n    tool: task_list\n    args: { status: open }\n");
    let op = human();
    h.ok(
        &op,
        "routine_add",
        json!({ "title": "Hourly", "schedule": "0 * * * *", "start_at": "2026-01-01T00:30:00+00:00", "workflow": "list-open" }),
    )
    .await;
    let out = routines::tick(&h.hub, ts("2026-01-01T01:00:30Z"), true).await.unwrap();
    assert_eq!(out["created"], 1, "{out}");
    let run = &out["workflows"][0];
    assert_eq!(run["status"], "done", "{out}");
    assert_eq!(run["actor_kind"], "agent", "a scheduled fire is never human: {out}");

    // The human owner firing in person keeps human authority.
    let api = h
        .ok(&op, "routine_add", json!({ "title": "Now", "trigger": "api", "workflow": "list-open" }))
        .await["id"]
        .as_i64()
        .unwrap();
    let fired = h.ok(&op, "routine_fire", json!({ "routine_id": api, "idempotency_key": "evt-1" })).await;
    assert_eq!(fired["workflow"]["actor_kind"], "human", "{fired}");
}

/// Routine fires a stopped hub left behind are reconciled at the next start:
/// a workflow that was running is marked interrupted (never repeated), an
/// unstarted fire runs its workflow, and an old unstarted one is marked
/// not_run. Each mark is ledgered.
#[tokio::test]
async fn routine_fires_left_by_a_stopped_hub_are_reconciled_at_startup() {
    let h = H::with(|c| c.routines_enabled = true);
    h.def(
        "list-tasks",
        "inputs: [status]\nsteps:\n  - name: list\n    tool: task_list\n    args: { status: \"{{ inputs.status }}\" }\n",
    );
    let l = lead("lead-1");
    let id = h
        .ok(
            &l,
            "routine_add",
            json!({ "title": "On event", "trigger": "api", "workflow": "list-tasks", "inputs": { "status": "open" } }),
        )
        .await["id"]
        .as_i64()
        .unwrap();
    // What a stopped hub leaves: one fire mid-workflow, two never started
    // (one of them old).
    h.hub
        .db()
        .write(move |tx| {
            for (key, wf, created) in [
                ("api:running", Some("running"), "2099-01-01T00:00:00Z"),
                ("api:unstarted", None, "2099-01-01T00:00:00Z"),
                ("api:old", None, "2000-01-01T00:00:00Z"),
            ] {
                tx.execute(
                    "INSERT INTO routine_runs (routine_id, fire_key, scheduled_for, status, created_at, workflow_status) \
                     VALUES (?1, ?2, ?3, 'created', ?3, ?4)",
                    rusqlite::params![id, key, created, wf],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let status = |key: &str| -> Option<String> {
        let key = format!("api:{key}");
        h.hub
            .db()
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT workflow_status FROM routine_runs WHERE fire_key = ?1",
                    [&key],
                    |r| r.get(0),
                )?)
            })
            .unwrap()
    };
    assert_eq!(status("unstarted"), None, "fire keys: the fixture must match the stored keys");

    let out = routines::reconcile_fires(&h.hub).await.unwrap();
    assert_eq!(out["interrupted"].as_array().unwrap().len(), 1, "{out}");
    assert_eq!(out["not_run"].as_array().unwrap().len(), 1, "{out}");
    assert_eq!(out["rerun"].as_array().unwrap().len(), 1, "{out}");
    assert_eq!(status("running").as_deref(), Some("interrupted"));
    assert_eq!(status("unstarted").as_deref(), Some("done"), "the unstarted fire ran its workflow");
    assert_eq!(status("old").as_deref(), Some("not_run"));
    let events: i64 = h
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.routine.fire_reconciled'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(events, 2);
    // A second start finds nothing left.
    let again = routines::reconcile_fires(&h.hub).await.unwrap();
    assert_eq!(again["rerun"], json!([]), "{again}");
    assert_eq!(again["interrupted"], json!([]), "{again}");
}

/// A fire whose start could not be recorded does not run its workflow; the
/// next start runs it, once.
#[tokio::test]
async fn a_fire_whose_start_was_not_recorded_runs_once_at_the_next_start() {
    let h = H::with(|c| c.routines_enabled = true);
    h.def("list-tasks", "steps:\n  - name: list\n    tool: task_list\n    args: {}\n");
    let l = lead("lead-1");
    let id = h
        .ok(&l, "routine_add", json!({ "title": "On event", "trigger": "api", "workflow": "list-tasks" }))
        .await["id"]
        .as_i64()
        .unwrap();
    let sql = |stmt: &'static str| h.hub.db().write(move |tx| Ok(tx.execute_batch(stmt)?)).unwrap();
    let runs = || -> i64 {
        h.hub.db().read(|c| Ok(c.query_row("SELECT COUNT(*) FROM workflow_runs", [], |r| r.get(0))?)).unwrap()
    };
    sql("CREATE TRIGGER no_start BEFORE UPDATE OF workflow_status ON routine_runs \
         WHEN NEW.workflow_status = 'running' BEGIN SELECT RAISE(ABORT, 'disk trouble'); END");
    let fired = h.ok(&l, "routine_fire", json!({ "routine_id": id, "idempotency_key": "evt-1" })).await;
    assert_eq!(fired["workflow"]["status"], "not_started", "{fired}");
    assert_eq!(runs(), 0, "nothing ran without the mark");

    sql("DROP TRIGGER no_start");
    let out = routines::reconcile_fires(&h.hub).await.unwrap();
    assert_eq!(out["workflows"][0]["status"], "done", "{out}");
    assert_eq!(runs(), 1);
    let again = routines::reconcile_fires(&h.hub).await.unwrap();
    assert_eq!(again["rerun"], json!([]), "{again}");
    assert_eq!(runs(), 1);
}

/// Regression tests for task #2952 / #3224:
/// 1. Non-default org workflow ledger writes land in the run's own
///    organization partition (`org_id = 'org-b'`, zero rows in `DEFAULT_ORG`)
///    with unredacted `originator`, `inputs_sha256`, and `output_digest`.
/// 2. `langgraph_run` refuses to start when the task's claim lease has expired
///    (`stale_authority`) without creating a `workflow_runs` row.
#[tokio::test]
async fn non_default_org_workflow_events_are_redacted_and_expired_claim_refuses_langgraph_start() {
    let h = H::new();
    h.def(
        "list-open",
        "inputs: [status]\nsteps:\n  - name: list\n    tool: task_list\n    args: { status: \"{{ inputs.status }}\" }\n",
    );
    h.hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
                 VALUES ('org-b', 'org-b', 'Org B', '[\"developer\",\"coordinator\"]', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .unwrap();

    // 1. Run workflow as a non-default org caller: ledger events land strictly
    //    in `org-b`'s partition with zero leakage into `DEFAULT_ORG`.
    let mut org_b_caller = agent("orgb-secret-worker");
    org_b_caller.org_id = "org-b".into();
    let run = h
        .ok(&org_b_caller, "workflow_run", json!({ "name": "list-open", "inputs": { "status": "open" } }))
        .await;
    assert_eq!(run["status"], "done", "{run}");
    let run_id = run["run_id"].as_str().unwrap().to_string();

    let rows: Vec<(String, String, Option<String>, Value)> = h
        .hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT org_id, channel, originator, payload FROM event_log \
                 WHERE channel IN ('agent.workflow.started', 'agent.workflow.step', 'agent.workflow.finished') \
                 ORDER BY seq ASC",
            )?;
            let out = stmt
                .query_map([], |r| {
                    let org: String = r.get(0)?;
                    let ch: String = r.get(1)?;
                    let orig: Option<String> = r.get(2)?;
                    let payload: String = r.get(3)?;
                    Ok((org, ch, orig, serde_json::from_str::<Value>(&payload).unwrap()))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(out)
        })
        .unwrap();
    let org_b_events: Vec<_> = rows.iter().filter(|(_, _, _, p)| p["run_id"] == run_id).collect();
    assert_eq!(org_b_events.len(), 3, "expected started/step/finished: {org_b_events:?}");
    for (event_org, ch, orig, payload) in &org_b_events {
        assert_eq!(event_org, "org-b", "{ch} leaked into wrong org partition: {event_org}");
        assert_eq!(
            orig.as_deref(),
            Some("orgb-secret-worker"),
            "{ch} should attribute acting caller inside org-b: {orig:?}"
        );
        if ch == "agent.workflow.started" {
            assert!(payload["inputs_sha256"].is_string(), "{ch} missing inputs_sha256: {payload}");
        }
        if ch == "agent.workflow.step" {
            assert!(payload["output_digest"].is_string(), "{ch} missing output_digest: {payload}");
        }
    }

    // 2. Expired claim lease must be refused at `langgraph_run` start with `stale_authority`
    //    and must not insert a `workflow_runs` row.
    let b = agent("builder-1");
    let task = claimed_task(&h, &b).await;
    h.hub
        .db()
        .write(move |tx| {
            tx.execute(
                "UPDATE tasks SET lock_expires_at = '2000-01-01T00:00:00+00:00' WHERE id = ?1",
                [task],
            )?;
            Ok(())
        })
        .unwrap();
    let runs_before: i64 = h
        .hub
        .db()
        .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM workflow_runs", [], |r| r.get(0))?))
        .unwrap();
    let err = h.err(&b, "langgraph_run", json!({ "task_id": task, "query": "rust cron crates" })).await;
    assert_eq!(err.reason_code(), Some("stale_authority"), "{err:?}");
    let runs_after: i64 = h
        .hub
        .db()
        .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM workflow_runs", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(runs_after, runs_before, "expired claim must not create a workflow_runs row");
}

#[tokio::test]
async fn langgraph_authority_binds_principal_id_on_start_and_resume_refuses_unverified_and_parses_lease_offsets()
 {
    let h = H::new();
    let bot_a = agent("bot-a");
    h.ok(&bot_a, "agent_heartbeat", json!({})).await;
    let old_id: String = h
        .hub
        .db()
        .read(|c| Ok(c.query_row("SELECT agent_id FROM agents WHERE label = 'bot-a'", [], |r| r.get(0))?))
        .unwrap();
    let bot_a_pair = Caller {
        principal_kind: Some(ua_core::PrincipalKind::Agent),
        principal_id: Some(old_id.clone()),
        ..bot_a.clone()
    };
    let task = claimed_task(&h, &bot_a_pair).await;

    // Start two paused runs before the rename so we can test both resume
    // ownership (`check_resume_authority`) and origin-claim lapse
    // (`origin_lapse`) after label reuse.
    let digest = "a".repeat(64);
    let paused = h
        .ok(&bot_a_pair, "langgraph_progress_note", json!({ "task_id": task, "output_digest": digest }))
        .await;
    assert_eq!(paused["outcome"], "approval_interrupted", "{paused}");
    let run_id = paused["run_id"].as_str().unwrap().to_string();
    let approval_id = paused["interrupted_by"]["approval_id"].as_i64().unwrap();
    h.approve(approval_id).await;

    let digest_b = "b".repeat(64);
    let paused_for_lapse = h
        .ok(&bot_a_pair, "langgraph_progress_note", json!({ "task_id": task, "output_digest": digest_b }))
        .await;
    assert_eq!(paused_for_lapse["outcome"], "approval_interrupted", "{paused_for_lapse}");
    let lapse_run_id = paused_for_lapse["run_id"].as_str().unwrap().to_string();

    // 1. Unverified (Anonymous) caller is refused with `identity_required` on
    //    both start and resume, before looking up the task or run.
    let anon = Caller {
        label: "bot-a".into(),
        kind: ActorKind::Anonymous,
        profile: Profile::Developer,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let e_anon_start = h.err(&anon, "langgraph_run", json!({ "task_id": task, "query": "x" })).await;
    assert_eq!(e_anon_start.reason_code(), Some("identity_required"), "{e_anon_start:?}");
    let e_anon_resume = h
        .err(
            &anon,
            "langgraph_progress_note",
            json!({ "task_id": task, "output_digest": digest, "run_id": run_id }),
        )
        .await;
    assert_eq!(e_anon_resume.reason_code(), Some("identity_required"), "{e_anon_resume:?}");

    // 2. Rename bot-a -> bot-a-renamed (same agent_id), then register a fresh bot-a (new agent_id).
    h.hub
        .db()
        .write({
            let old_id = old_id.clone();
            move |tx| {
                tx.execute("UPDATE agents SET label = 'bot-a-renamed' WHERE agent_id = ?1", [old_id])?;
                Ok(())
            }
        })
        .unwrap();
    let fresh_bot_a = Caller { session_key: Some("fresh-session".into()), ..agent("bot-a") };
    h.ok(&fresh_bot_a, "agent_heartbeat", json!({})).await;
    let new_id: String = h
        .hub
        .db()
        .read(|c| Ok(c.query_row("SELECT agent_id FROM agents WHERE label = 'bot-a'", [], |r| r.get(0))?))
        .unwrap();
    assert_ne!(old_id, new_id);

    // New holder of label "bot-a" must be refused `not_claimant` on start, both
    // with explicit principal_id and with label-only caller resolved via agents::holder_id.
    let e_reused_label = h.err(&fresh_bot_a, "langgraph_run", json!({ "task_id": task, "query": "x" })).await;
    assert_eq!(e_reused_label.reason_code(), Some("not_claimant"), "{e_reused_label:?}");
    let fresh_with_pair = Caller {
        principal_kind: Some(ua_core::PrincipalKind::Agent),
        principal_id: Some(new_id.clone()),
        ..fresh_bot_a.clone()
    };
    let e_reused_pair =
        h.err(&fresh_with_pair, "langgraph_run", json!({ "task_id": task, "query": "x" })).await;
    assert_eq!(e_reused_pair.reason_code(), Some("not_claimant"), "{e_reused_pair:?}");

    // New holder of label "bot-a" must ALSO be refused `not_run_owner` when
    // trying to resume the previous holder's paused run (both label-only and
    // principal-carrying).
    let r_reused_label = h
        .ok(
            &fresh_bot_a,
            "langgraph_progress_note",
            json!({ "task_id": task, "output_digest": digest, "run_id": run_id }),
        )
        .await;
    assert_eq!(r_reused_label["outcome"], "run_denied", "{r_reused_label}");
    assert_eq!(r_reused_label["code"], "not_run_owner", "{r_reused_label}");
    let r_reused_pair = h
        .ok(
            &fresh_with_pair,
            "langgraph_progress_note",
            json!({ "task_id": task, "output_digest": digest, "run_id": run_id }),
        )
        .await;
    assert_eq!(r_reused_pair["outcome"], "run_denied", "{r_reused_pair}");
    assert_eq!(r_reused_pair["code"], "not_run_owner", "{r_reused_pair}");

    // Renamed original holder (`bot-a-renamed`, same agent_id) retains authority
    // over both starting new runs on its claim and resuming its paused run.
    let renamed_a = Caller {
        label: "bot-a-renamed".into(),
        principal_kind: Some(ua_core::PrincipalKind::Agent),
        principal_id: Some(old_id),
        ..agent("bot-a-renamed")
    };
    let resumed = h
        .ok(
            &renamed_a,
            "langgraph_progress_note",
            json!({ "task_id": task, "output_digest": digest, "run_id": run_id }),
        )
        .await;
    assert_eq!(resumed["outcome"], "run_completed", "{resumed}");
    assert_eq!(resumed["resumed"], true, "{resumed}");

    let started = h.ok(&renamed_a, "langgraph_run", json!({ "task_id": task, "query": "ok" })).await;
    assert_eq!(started["outcome"], "approval_interrupted", "{started}");

    // 3. Lease comparison uses timestamp parsing (`tasks::ts_le`), not string ordering:
    //    formatting `now + 90m` in UTC (`+00:00`) and replacing the offset with `+02:00`
    //    moves the represented instant 2 hours earlier (`(now + 90m) - 120m = now - 30m`)
    //    while keeping a lexicographically larger local wall-clock timestamp than `now` in
    //    UTC; `start_authority` MUST reject it as `stale_authority`.
    let past_offset = ua_core::time::format_ts(
        jiff::Timestamp::now().checked_add(jiff::SignedDuration::from_mins(90)).unwrap(),
    )
    .replacen("+00:00", "+02:00", 1);
    h.hub
        .db()
        .write(move |tx| {
            tx.execute(
                "UPDATE tasks SET lock_expires_at = ?2 WHERE id = ?1",
                rusqlite::params![task, past_offset],
            )?;
            Ok(())
        })
        .unwrap();
    let e_offset = h.err(&renamed_a, "langgraph_run", json!({ "task_id": task, "query": "ok" })).await;
    assert_eq!(e_offset.reason_code(), Some("stale_authority"), "{e_offset:?}");

    // 4. `origin_lapse` compares `claimed_by_id`, not just the `claimed_by` label:
    //    if the task's claim moves to the fresh `bot-a` (`new_id`, same label string
    //    `"bot-a"` that was recorded when `lapse_run_id` started) with a live lease,
    //    `renamed_a` still owns the run (`check_resume_authority` passes) but
    //    `origin_lapse` MUST reject the resume as `stale_authority`.
    let future = ua_core::time::format_ts(
        jiff::Timestamp::now().checked_add(jiff::SignedDuration::from_hours(1)).unwrap(),
    );
    h.hub
        .db()
        .write(move |tx| {
            tx.execute(
                "UPDATE tasks SET claimed_by = 'bot-a', claimed_by_id = ?2, lock_expires_at = ?3 WHERE id = ?1",
                rusqlite::params![task, new_id, future],
            )?;
            Ok(())
        })
        .unwrap();
    let r_lapse = h
        .ok(
            &renamed_a,
            "langgraph_progress_note",
            json!({ "task_id": task, "output_digest": digest_b, "run_id": lapse_run_id }),
        )
        .await;
    assert_eq!(r_lapse["outcome"], "run_denied", "{r_lapse}");
    assert_eq!(r_lapse["code"], "stale_authority", "{r_lapse}");
    assert!(
        r_lapse["reason"].as_str().unwrap_or_default().contains("owner changed"),
        "expected owner-changed lapse, got {r_lapse}"
    );
}

/// C3c Slice 2: persisted `workflow_node_skips` (`need_failed`, `need_skipped`,
/// `condition`), `when` override (`is: failed`, `is: skipped`, `is: done`),
/// report `skips` in definition order (omitted when empty for linear parity),
/// and stored-vs-derived consistency check (`docs/workflow-graph.md` §§4-5, 9).
#[tokio::test]
async fn c3c_when_override_persisted_skips_and_consistency_check() {
    let h = H::new();
    let b = agent("builder-1");

    // 1. Linear workflow with no skips omits `skips` from JSON report (byte-for-byte parity).
    h.def("linear-no-skips", "steps:\n  - { name: list, tool: task_list }\n");
    let lin = h.ok(&b, "workflow_run", json!({ "name": "linear-no-skips" })).await;
    assert_eq!(lin["status"], "done", "{lin}");
    assert!(lin.get("skips").is_none(), "linear report with no skips must omit `skips`: {lin}");

    // 2. Branching graph exercising `need_failed`, `need_skipped`, `condition`,
    //    `when: { is: failed }` compensating step, and `when: { is: skipped }` override.
    h.def(
        "c3c-when-graph",
        r#"
steps:
  - { name: start, tool: task_add, args: { title: start } }
  - name: bad
    tool: task_list
    needs: [start]
    on_failure: continue
    args: { not_a_field: true }
  - { name: indep, tool: task_add, needs: [start], args: { title: indep } }
  - { name: dep, tool: task_add, needs: [bad], args: { title: dep-never } }
  - { name: dep_chain, tool: task_add, needs: [dep], args: { title: chain-never } }
  - name: cond_done
    tool: task_add
    needs: [bad]
    when: { step: bad, is: done }
    args: { title: cond-done-never }
  - name: rollback
    tool: task_add
    needs: [bad]
    on_failure: continue
    when: { step: bad, is: failed }
    args: { title: rollback-ran }
  - name: after_skip
    tool: task_add
    needs: [dep]
    when: { step: dep, is: skipped }
    args: { title: after-skip-ran }
  - name: after_rollback_fail
    tool: task_add
    needs: [rollback]
    when: { step: rollback, is: failed }
    args: { title: after-rollback-fail-never }
"#,
    );

    let out = h.ok(&b, "workflow_run", json!({ "name": "c3c-when-graph" })).await;
    assert_eq!(out["status"], "failed", "{out}");
    let run_id = out["run_id"].as_str().unwrap().to_string();

    let steps: Vec<(&str, &str)> = out["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["name"].as_str().unwrap(), s["status"].as_str().unwrap()))
        .collect();
    assert_eq!(
        steps,
        vec![
            ("start", "done"),
            ("bad", "failed"),
            ("indep", "done"),
            ("rollback", "done"),
            ("after_skip", "done"),
        ],
        "{out}"
    );
    assert_eq!(h.task_count().await, 4, "start, indep, rollback, and after_skip must run");

    let skips: Vec<(&str, &str)> = out["skips"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["name"].as_str().unwrap(), s["reason"].as_str().unwrap()))
        .collect();
    let expected_skips = vec![
        ("dep", "need_failed"),
        ("dep_chain", "need_skipped"),
        ("cond_done", "condition"),
        ("after_rollback_fail", "condition"),
    ];
    assert_eq!(skips, expected_skips, "{out}");

    // Stored `workflow_node_skips` agrees with expected derivation from `(definition, checkpoints)`.
    let stored: Vec<(String, String)> = h
        .hub
        .db()
        .read({
            let rid = run_id.clone();
            move |c| {
                let mut stmt = c.prepare(
                    "SELECT step_name, reason FROM workflow_node_skips \
                     WHERE org_id = 'default' AND run_id = ?1 ORDER BY step_name",
                )?;
                let rows =
                    stmt.query_map([&rid], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
                Ok(rows.collect::<Result<Vec<_>, _>>()?)
            }
        })
        .unwrap();
    let mut expected_sorted: Vec<(String, String)> =
        expected_skips.iter().map(|(s, r)| ((*s).to_string(), (*r).to_string())).collect();
    expected_sorted.sort();
    assert_eq!(stored, expected_sorted);

    // Exactly 4 `agent.workflow.step_skipped` ledger events, one per skip.
    let skip_events = || -> i64 {
        h.hub
            .db()
            .read(|c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM event_log WHERE org_id = 'default' AND channel = 'agent.workflow.step_skipped'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .unwrap()
    };
    assert_eq!(skip_events(), 4);

    // Resuming the already-settled failed run does NOT retry `bad` (terminal due
    // to downstream skips/compensating steps) and emits zero duplicate skip events.
    let resumed =
        h.ok(&b, "workflow_run", json!({ "name": "c3c-when-graph", "run_id": run_id, "resume": true })).await;
    assert_eq!(resumed["status"], "failed", "{resumed}");
    assert_eq!(h.task_count().await, 4);
    assert_eq!(skip_events(), 4, "resume must not duplicate agent.workflow.step_skipped events");
    let bad_checkpoints: i64 = h
        .hub
        .db()
        .read({
            let rid = run_id.clone();
            move |c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM workflow_checkpoints WHERE run_id = ?1 AND step_name = 'bad'",
                    [&rid],
                    |r| r.get(0),
                )?)
            }
        })
        .unwrap();
    assert_eq!(bad_checkpoints, 1, "terminally failed step must never be retried on resume");
}

/// C3c Slice 2 resume-after-failure consistency: an `on_failure: continue`
/// step fails and causes a downstream skip before an independent branch parks
/// on approval. After approval and resume, the failed step is NOT retried, the
/// independent branch completes, and the run still ends `failed` (never `done`).
#[tokio::test]
async fn c3c_resume_after_continue_failure_with_persisted_skip_preserves_failed_status() {
    let h = H::with(|c| c.approval_tools = vec!["task_add".into()]);
    let b = agent("builder-1");
    let op = human();
    h.def(
        "c3c-resume-consistency",
        r#"
steps:
  - { name: start, tool: task_list }
  - name: bad
    tool: task_list
    needs: [start]
    on_failure: continue
    args: { not_a_field: true }
  - { name: dep, tool: task_list, needs: [bad] }
  - { name: gated_indep, tool: task_add, needs: [start], args: { title: indep-after-approval } }
"#,
    );

    let first = h.ok(&b, "workflow_run", json!({ "name": "c3c-resume-consistency" })).await;
    assert_eq!(first["status"], "pending-approval", "{first}");
    let run_id = first["run_id"].as_str().unwrap().to_string();
    let approval_id = first["approval_id"].as_i64().unwrap();
    assert_eq!(
        first["skips"].as_array().unwrap().len(),
        1,
        "dep skip must be persisted before gated_indep parks: {first}"
    );
    assert_eq!(first["skips"][0]["name"], "dep");
    assert_eq!(first["skips"][0]["reason"], "need_failed");

    h.ok(&op, "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
    let second = h
        .ok(&b, "workflow_run", json!({ "name": "c3c-resume-consistency", "run_id": run_id, "resume": true }))
        .await;
    assert_eq!(
        second["status"], "failed",
        "finishing independent branch must not flip run to done: {second}"
    );
    assert_eq!(h.task_count().await, 1, "gated_indep must complete on resume");
    let bad_cps: i64 = h
        .hub
        .db()
        .read({
            let rid = run_id.clone();
            move |c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM workflow_checkpoints WHERE run_id = ?1 AND step_name = 'bad'",
                    [&rid],
                    |r| r.get(0),
                )?)
            }
        })
        .unwrap();
    assert_eq!(bad_cps, 1, "bad must not be retried once dep persisted a skip");
}

/// C3c Slice 2: when another direct need (`!= when.step`) fails, propagation
/// skips the step with `need_failed` before `when` is evaluated; and in a
/// non-default organization, `workflow_node_skips` and
/// `agent.workflow.step_skipped` stay isolated inside that organization.
#[tokio::test]
async fn c3c_other_need_propagation_and_two_org_skip_isolation() {
    let h = H::new();
    h.hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
                 VALUES ('org-b', 'org-b', 'Org B', '[\"developer\",\"operator\"]', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let org_b = Caller { org_id: "org-b".into(), ..agent("builder-b") };

    h.def(
        "c3c-multi-need-org-b",
        r#"
steps:
  - { name: start, tool: task_list }
  - name: bad_a
    tool: task_list
    needs: [start]
    on_failure: continue
    args: { not_a_field: true }
  - { name: skipped_b, tool: task_list, needs: [bad_a] }
  - name: join_override_blocked
    tool: task_list
    needs: [bad_a, skipped_b]
    when: { step: skipped_b, is: skipped }
"#,
    );

    let out = h.ok(&org_b, "workflow_run", json!({ "name": "c3c-multi-need-org-b" })).await;
    assert_eq!(out["status"], "failed", "{out}");
    let skips: Vec<(&str, &str)> = out["skips"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["name"].as_str().unwrap(), s["reason"].as_str().unwrap()))
        .collect();
    assert_eq!(
        skips,
        vec![("skipped_b", "need_failed"), ("join_override_blocked", "need_failed")],
        "failed other direct need `bad_a` must propagate `need_failed` before `when` evaluates: {out}"
    );

    let (org_b_skips, default_skips, org_b_events, default_events): (i64, i64, i64, i64) = h
        .hub
        .db()
        .read(|c| {
            Ok((
                c.query_row("SELECT COUNT(*) FROM workflow_node_skips WHERE org_id = 'org-b'", [], |r| {
                    r.get(0)
                })?,
                c.query_row("SELECT COUNT(*) FROM workflow_node_skips WHERE org_id = 'default'", [], |r| {
                    r.get(0)
                })?,
                c.query_row(
                    "SELECT COUNT(*) FROM event_log WHERE org_id = 'org-b' AND channel = 'agent.workflow.step_skipped'",
                    [],
                    |r| r.get(0),
                )?,
                c.query_row(
                    "SELECT COUNT(*) FROM event_log WHERE org_id = 'default' AND channel LIKE 'agent.workflow.%'",
                    [],
                    |r| r.get(0),
                )?,
            ))
        })
        .unwrap();
    assert_eq!(org_b_skips, 2);
    assert_eq!(default_skips, 0);
    assert_eq!(org_b_events, 2);
    assert_eq!(default_events, 0, "zero org-b workflow events may leak into default org");
}

/// C3c Slice 3: `repeat.over` normal fan-out, empty array (`repeat_stop` skip +
/// empty downstream scope reconstruction), non-array / >max_iterations failures,
/// and `on_iteration_failure: continue` with a compensating `when: failed` step.
#[tokio::test]
async fn c3c_slice3_repeat_over_normal_empty_errors_and_continue_failure() {
    let h = H::new();
    let b = agent("builder-1");

    // 1. Normal `repeat.over` + downstream scope `{ iterations, count, failed_iterations, last }`.
    h.def(
        "rep-over-ok",
        r#"
inputs: [titles]
steps:
  - name: make
    tool: task_add
    repeat:
      max_iterations: 4
      over: "{{ inputs.titles }}"
    args:
      title: "task-{{ loop.index }}-{{ loop.item }}"
  - name: summary
    tool: task_add
    needs: [make]
    args:
      title: "made-{{ steps.make.count }}"
"#,
    );
    let ok = h
        .ok(&b, "workflow_run", json!({ "name": "rep-over-ok", "inputs": { "titles": ["a", "b", "c"] } }))
        .await;
    assert_eq!(ok["status"], "done", "{ok}");
    assert_eq!(ok["outputs"]["make"]["count"], 3, "{ok}");
    assert_eq!(ok["outputs"]["make"]["failed_iterations"], json!([]), "{ok}");
    assert_eq!(ok["outputs"]["make"]["iterations"].as_array().unwrap().len(), 3, "{ok}");
    assert!(ok["outputs"]["make"]["last"].is_object(), "{ok}");
    assert_eq!(h.task_count().await, 4, "3 repeated tasks + 1 summary task");

    // 2. Empty `repeat.over` -> `repeat_stop` skip, plain dep skipped (`need_skipped`),
    //    `when: skipped` dependent runs and reads empty scope `{ iterations: [], count: 0, ... }`.
    h.def(
        "rep-over-empty",
        r#"
inputs: [titles]
steps:
  - name: make
    tool: task_add
    repeat:
      max_iterations: 4
      over: "{{ inputs.titles }}"
    args:
      title: "{{ loop.item }}"
  - { name: plain_dep, tool: task_add, needs: [make], args: { title: "never" } }
  - name: on_empty
    tool: task_add
    needs: [make]
    when: { step: make, is: skipped }
    args: { title: "empty-count-{{ steps.make.count }}" }
"#,
    );
    let emp = h.ok(&b, "workflow_run", json!({ "name": "rep-over-empty", "inputs": { "titles": [] } })).await;
    assert_eq!(emp["status"], "done", "{emp}");
    let skips: Vec<(&str, &str)> = emp["skips"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["name"].as_str().unwrap(), s["reason"].as_str().unwrap()))
        .collect();
    assert_eq!(skips, vec![("make", "repeat_stop"), ("plain_dep", "need_skipped")], "{emp}");
    assert_eq!(emp["outputs"]["make"]["count"], 0, "{emp}");
    assert_eq!(emp["outputs"]["make"]["iterations"], json!([]), "{emp}");
    assert_eq!(h.task_count().await, 5, "only on_empty added 1 task");

    // 3. Non-array and > max_iterations fail deterministically before iteration 0.
    let non_arr = h
        .ok(&b, "workflow_run", json!({ "name": "rep-over-ok", "inputs": { "titles": "not-an-array" } }))
        .await;
    assert_eq!(non_arr["status"], "failed", "{non_arr}");
    assert!(non_arr["error"].as_str().unwrap().contains("JSON array"), "{non_arr}");
    let too_many = h
        .ok(
            &b,
            "workflow_run",
            json!({ "name": "rep-over-ok", "inputs": { "titles": ["1", "2", "3", "4", "5"] } }),
        )
        .await;
    assert_eq!(too_many["status"], "failed", "{too_many}");
    assert!(too_many["error"].as_str().unwrap().contains("exceeding max_iterations"), "{too_many}");
    assert_eq!(h.task_count().await, 5, "neither error ran any iteration");

    // 4. `on_iteration_failure: continue` records `null` + failed index, finishes
    //    remaining items, and lets `when: { step: ..., is: failed }` inspect `failed_iterations`.
    h.def(
        "rep-over-iter-continue",
        r#"
inputs: [statuses]
steps:
  - name: check
    tool: task_list
    on_failure: continue
    repeat:
      max_iterations: 4
      over: "{{ inputs.statuses }}"
      on_iteration_failure: continue
    args:
      status: "{{ loop.item }}"
  - name: compensate
    tool: task_add
    needs: [check]
    when: { step: check, is: failed }
    args:
      title: "failed-iters-{{ steps.check.failed_iterations }}"
"#,
    );
    let cont = h
        .ok(
            &b,
            "workflow_run",
            json!({ "name": "rep-over-iter-continue", "inputs": { "statuses": ["open", "bogus_status", "done"] } }),
        )
        .await;
    assert_eq!(cont["status"], "failed", "{cont}");
    assert_eq!(cont["outputs"]["check"]["count"], 3, "{cont}");
    assert_eq!(cont["outputs"]["check"]["failed_iterations"], json!([1]), "{cont}");
    assert!(cont["outputs"]["check"]["iterations"][1].is_null(), "{cont}");
    assert_eq!(h.task_count().await, 6, "compensate ran and inspected failed_iterations");
}

/// C3c Slice 3: `repeat.until` convergence, `loop.prev` passing, `on_exhausted: fail`
/// (default) vs `on_exhausted: done`.
#[tokio::test]
async fn c3c_slice3_repeat_until_converge_and_exhausted_modes() {
    let h = H::new();
    let b = agent("builder-1");

    // Converges on iteration 2 (`id == 3`) using `task_add` + `loop.prev`.
    h.def(
        "rep-until-conv",
        r#"
steps:
  - name: step_loop
    tool: task_add
    repeat:
      max_iterations: 5
      until: { field: "id", equals: 3 }
    args:
      title: "iter-{{ loop.index }}-prev-{{ loop.prev }}"
  - name: after
    tool: task_add
    needs: [step_loop]
    args:
      title: "converged-in-{{ steps.step_loop.count }}"
"#,
    );
    let conv = h.ok(&b, "workflow_run", json!({ "name": "rep-until-conv" })).await;
    assert_eq!(conv["status"], "done", "{conv}");
    assert_eq!(conv["outputs"]["step_loop"]["count"], 3, "{conv}");
    assert_eq!(conv["outputs"]["step_loop"]["last"]["id"], 3, "{conv}");
    assert_eq!(h.task_count().await, 4, "3 loop tasks + 1 after task");

    // Verify `loop.prev` was `null` on iteration 0 and carried iter 0's output on iteration 1.
    let titles: Vec<String> = h
        .hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare("SELECT title FROM tasks ORDER BY id")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })
        .unwrap();
    assert_eq!(titles[0], "iter-0-prev-null");
    assert!(titles[1].starts_with("iter-1-prev-{"), "got {:?}", titles[1]);
    assert!(titles[1].contains("\"id\":1"), "got {:?}", titles[1]);

    // Exhausted with default `on_exhausted: fail` -> failed.
    h.def(
        "rep-until-fail",
        r#"
steps:
  - name: step_loop
    tool: task_list
    repeat:
      max_iterations: 2
      until: { field: "count", equals: 999 }
    args: {}
"#,
    );
    let ex_fail = h.ok(&b, "workflow_run", json!({ "name": "rep-until-fail" })).await;
    assert_eq!(ex_fail["status"], "failed", "{ex_fail}");
    assert!(ex_fail["error"].as_str().unwrap().contains("exhausted max_iterations"), "{ex_fail}");

    // Exhausted with `on_exhausted: done` -> done, downstream sees `steps.step_loop.last`.
    h.def(
        "rep-until-done",
        r#"
steps:
  - name: step_loop
    tool: task_list
    repeat:
      max_iterations: 2
      until: { field: "count", equals: 999 }
      on_exhausted: done
    args: {}
  - name: after
    tool: task_add
    needs: [step_loop]
    args:
      title: "exhausted-{{ steps.step_loop.count }}"
"#,
    );
    let ex_done = h.ok(&b, "workflow_run", json!({ "name": "rep-until-done" })).await;
    assert_eq!(ex_done["status"], "done", "{ex_done}");
    assert_eq!(ex_done["outputs"]["step_loop"]["count"], 2, "{ex_done}");
    assert!(ex_done["outputs"]["step_loop"]["last"].is_object(), "{ex_done}");
    assert_eq!(h.task_count().await, 5);
}

/// C3c Slice 3: mid-repeat resume skips completed iterations without replaying
/// them, and per-iteration G4 keys (`wf:{run_id}:{step}:{k}`) replay an
/// interrupted iteration safely with zero duplicate side effects.
#[tokio::test]
async fn c3c_slice3_mid_repeat_resume_and_per_iteration_g4_replay() {
    // 1. Mid-repeat resume across approval pauses (3 iterations -> 3 distinct approvals, 3 tasks).
    let h = H::with(|c| c.approval_tools = vec!["task_add".into()]);
    let b = agent("builder-1");
    let op = human();
    h.def(
        "rep-mid-resume",
        r#"
inputs: [items]
steps:
  - name: make
    tool: task_add
    repeat:
      max_iterations: 4
      over: "{{ inputs.items }}"
    args:
      title: "mid-{{ loop.item }}"
"#,
    );
    let mut run_id = String::new();
    let mut approval_ids = Vec::new();
    for step_idx in 0..3 {
        let out = if step_idx == 0 {
            h.ok(
                &b,
                "workflow_run",
                json!({ "name": "rep-mid-resume", "inputs": { "items": ["x", "y", "z"] } }),
            )
            .await
        } else {
            h.ok(&b, "workflow_run", json!({ "name": "rep-mid-resume", "run_id": run_id, "resume": true }))
                .await
        };
        assert_eq!(out["status"], "pending-approval", "iter {step_idx}: {out}");
        run_id = out["run_id"].as_str().unwrap().to_string();
        let aid = out["approval_id"].as_i64().unwrap();
        assert!(!approval_ids.contains(&aid), "each iteration must park a fresh approval");
        approval_ids.push(aid);
        h.ok(&op, "approval_resolve", json!({ "id": aid, "decision": "approve" })).await;
    }
    let done =
        h.ok(&b, "workflow_run", json!({ "name": "rep-mid-resume", "run_id": run_id, "resume": true })).await;
    assert_eq!(done["status"], "done", "{done}");
    assert_eq!(done["outputs"]["make"]["count"], 3, "{done}");
    assert_eq!(h.task_count().await, 3, "completed iterations must never replay on mid-repeat resume");

    // 2. Per-iteration G4 Case A replay: lose lease after iteration 1 inserts its task,
    //    then resume -> iteration 0 skipped, iteration 1 replayed idempotently (0 duplicates!),
    //    iteration 2 executes -> exact 3 tasks total.
    let h2 = H::new();
    let b2 = agent("builder-1");
    h2.def(
        "rep-g4-replay",
        r#"
inputs: [items]
steps:
  - name: make
    tool: task_add
    repeat:
      max_iterations: 4
      over: "{{ inputs.items }}"
    args:
      title: "g4-{{ loop.item }}"
"#,
    );
    h2.hub
        .db()
        .write(|tx| {
            tx.execute_batch(
                "CREATE TRIGGER lose_on_second AFTER INSERT ON tasks \
                 WHEN NEW.title = 'g4-two' BEGIN \
                 UPDATE workflow_runs SET lease_token = 'other', lease_expires_at = '2000-01-01T00:00:00+00:00'; \
                 END",
            )?;
            Ok(())
        })
        .unwrap();
    let g1 = h2
        .ok(
            &b2,
            "workflow_run",
            json!({ "name": "rep-g4-replay", "inputs": { "items": ["one", "two", "three"] } }),
        )
        .await;
    assert_eq!(g1["code"], "lease_lost", "{g1}");
    let g_rid = g1["run_id"].as_str().unwrap().to_string();
    h2.hub.db().write(|tx| Ok(tx.execute_batch("DROP TRIGGER lose_on_second")?)).unwrap();

    let g2 =
        h2.ok(&b2, "workflow_run", json!({ "name": "rep-g4-replay", "run_id": g_rid, "resume": true })).await;
    assert_eq!(g2["status"], "done", "{g2}");
    assert_eq!(g2["outputs"]["make"]["count"], 3, "{g2}");
    assert_eq!(h2.task_count().await, 3, "Case A per-iteration key must prevent duplicate task on iter 1");
    let superseded: i64 = h2
        .hub
        .db()
        .read({
            let rid = g_rid.clone();
            move |c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM workflow_step_attempts \
                     WHERE run_id = ?1 AND step_name = 'make' AND iteration = 1 AND status = 'superseded'",
                    [&rid],
                    |r| r.get(0),
                )?)
            }
        })
        .unwrap();
    assert_eq!(superseded, 1, "iter 1 attempt 1 must be superseded by Case A replay");
}

/// C3c Slice 3: when a repeated step stops early on a failed iteration (default
/// `on_iteration_failure: stop`) with `on_failure: continue`, a compensating
/// step that reads `steps.<s>.count` and parks for approval still sees the
/// identical `steps.<s>` scope on resume after approval.
#[tokio::test]
async fn c3c_slice3_compensating_step_keeps_failed_repeat_scope_on_resume() {
    let h = H::with(|c| c.approval_tools = vec!["task_add".into()]);
    let b = agent("builder-1");
    let op = human();

    h.def(
        "rep-fail-compensate-resume",
        r#"
inputs: [statuses]
steps:
  - name: check
    tool: task_list
    on_failure: continue
    repeat:
      max_iterations: 4
      over: "{{ inputs.statuses }}"
    args:
      status: "{{ loop.item }}"
  - name: fix
    tool: task_add
    needs: [check]
    when: { step: check, is: failed }
    args:
      title: "compensated-after-{{ steps.check.count }}-ok"
"#,
    );

    // Pass 1: iteration 0 ("open") succeeds, iteration 1 ("bogus") fails and stops
    // `check` early (`count == 1`); `fix` resolves `"compensated-after-1-ok"` and
    // parks for approval (writing a pending checkpoint, so `has_downstream` is true).
    let p1 = h
        .ok(
            &b,
            "workflow_run",
            json!({
                "name": "rep-fail-compensate-resume",
                "inputs": { "statuses": ["open", "bogus", "done"] },
            }),
        )
        .await;
    assert_eq!(p1["status"], "pending-approval", "{p1}");
    let run_id = p1["run_id"].as_str().unwrap().to_string();
    let aid = p1["approval_id"].as_i64().unwrap();
    assert_eq!(h.task_count().await, 0, "fix has not executed yet");

    // Approve `fix` and resume: `load_resume_state` must reconstruct `steps.check`
    // (`count == 1`, `failed_iterations == []`) identically so `fix` matches its
    // approval payload and creates the compensating task while the run stays `failed`.
    h.ok(&op, "approval_resolve", json!({ "id": aid, "decision": "approve" })).await;
    let p2 = h
        .ok(
            &b,
            "workflow_run",
            json!({ "name": "rep-fail-compensate-resume", "run_id": run_id, "resume": true }),
        )
        .await;
    assert_eq!(p2["status"], "failed", "terminal-failure precedence must hold: {p2}");
    assert_eq!(h.task_count().await, 1, "compensating step must run once after approval");
    let title: String =
        h.hub.db().read(|c| Ok(c.query_row("SELECT title FROM tasks LIMIT 1", [], |r| r.get(0))?)).unwrap();
    assert_eq!(title, "compensated-after-1-ok");
}

/// Regression for `#3234`: when `repeat.over` fails to resolve (non-array,
/// exceeding `max_iterations`, or substitution error) on a step with both
/// `on_failure: continue` and `on_iteration_failure: continue`, resuming after
/// approving a downstream compensating step must keep `empty_repeat_scope()`
/// (`count == 0`, `failed_iterations == []`) rather than treating the iteration-0
/// resolution-failure checkpoint as a failed iteration (`count == 1`).
#[tokio::test]
async fn c3c_slice3_over_resolution_failure_keeps_empty_repeat_scope_on_resume() {
    let h = H::with(|c| c.approval_tools = vec!["task_add".into()]);
    let b = agent("builder-1");
    let op = human();

    h.def(
        "rep-over-bad-compensate-resume",
        r#"
inputs: [items]
steps:
  - name: check
    tool: task_list
    on_failure: continue
    repeat:
      max_iterations: 2
      over: "{{ inputs.items }}"
      on_iteration_failure: continue
    args:
      status: "{{ loop.item }}"
  - name: fix
    tool: task_add
    needs: [check]
    when: { step: check, is: failed }
    args:
      title: "over-failed-count-{{ steps.check.count }}"
"#,
    );

    // Case 1: non-array `over` input ("not-an-array").
    let p1 = h
        .ok(
            &b,
            "workflow_run",
            json!({
                "name": "rep-over-bad-compensate-resume",
                "inputs": { "items": "not-an-array" },
            }),
        )
        .await;
    assert_eq!(p1["status"], "pending-approval", "{p1}");
    let run1 = p1["run_id"].as_str().unwrap().to_string();
    let aid1 = p1["approval_id"].as_i64().unwrap();
    assert_eq!(h.task_count().await, 0);

    h.ok(&op, "approval_resolve", json!({ "id": aid1, "decision": "approve" })).await;
    let r1 = h
        .ok(
            &b,
            "workflow_run",
            json!({ "name": "rep-over-bad-compensate-resume", "run_id": run1, "resume": true }),
        )
        .await;
    assert_eq!(r1["status"], "failed", "must not re-prompt for approval: {r1}");
    assert_eq!(h.task_count().await, 1);
    let title1: String =
        h.hub.db().read(|c| Ok(c.query_row("SELECT title FROM tasks LIMIT 1", [], |r| r.get(0))?)).unwrap();
    assert_eq!(title1, "over-failed-count-0");

    // Case 2: `over` exceeds `max_iterations` (3 > 2).
    let p2 = h
        .ok(
            &b,
            "workflow_run",
            json!({
                "name": "rep-over-bad-compensate-resume",
                "inputs": { "items": ["open", "doing", "done"] },
            }),
        )
        .await;
    assert_eq!(p2["status"], "pending-approval", "{p2}");
    let run2 = p2["run_id"].as_str().unwrap().to_string();
    let aid2 = p2["approval_id"].as_i64().unwrap();

    h.ok(&op, "approval_resolve", json!({ "id": aid2, "decision": "approve" })).await;
    let r2 = h
        .ok(
            &b,
            "workflow_run",
            json!({ "name": "rep-over-bad-compensate-resume", "run_id": run2, "resume": true }),
        )
        .await;
    assert_eq!(r2["status"], "failed", "must not re-prompt for approval: {r2}");
    assert_eq!(h.task_count().await, 2);
}

//! The reviewed workflow definitions shipped in `deploy/workflows/`: every
//! file loads, calls only curated step tools, and passes only arguments those
//! tools accept (task #2930).

use std::path::PathBuf;

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, identity::Transport};
use ua_tools::{Hub, builtin_registry};

fn shipped_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/workflows")
}

fn human() -> Caller {
    Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

/// The ported set: every Python hub workflow except the role workflow
/// `build-review-example`, which this hub does not run (docs/parity.md), and
/// `review-and-PR`, whose `review_and_notify` tool this hub does not have.
const SHIPPED: &[&str] = &["audit-triage-file-tasks", "post-merge-verify", "smoke-echo", "weekly-export"];

#[tokio::test]
async fn shipped_workflows_load_and_pass_only_accepted_arguments() {
    let home = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(home.path());
    cfg.human_identities = vec!["operator".into()];
    cfg.workflow_dir = Some(shipped_dir());
    let hub = Hub::in_memory(cfg).unwrap();
    let reg = builtin_registry();

    let listed = reg.call(&hub, &human(), "workflow_list", json!({})).await.unwrap();
    let rows = listed["workflows"].as_array().unwrap_or_else(|| panic!("{listed}"));
    let mut names: Vec<&str> = rows.iter().map(|w| w["name"].as_str().unwrap()).collect();
    names.sort_unstable();
    assert_eq!(names, SHIPPED, "{listed}");
    for row in rows {
        assert!(row.get("error").is_none(), "{} does not load: {}", row["name"], row["error"]);
    }

    for name in SHIPPED {
        let text = std::fs::read_to_string(shipped_dir().join(format!("{name}.yaml"))).unwrap();
        let doc: Value = serde_saphyr::from_str(&text).unwrap();
        for step in doc["steps"].as_array().unwrap() {
            let tool = step["tool"].as_str().unwrap();
            let def = reg.get(tool).unwrap_or_else(|| panic!("{name}: no tool {tool}"));
            let props = def.input_schema["properties"].as_object();
            for (key, value) in step["args"].as_object().into_iter().flatten() {
                let prop = props.and_then(|p| p.get(key)).unwrap_or_else(|| {
                    panic!("{name} step {}: {tool} takes no argument {key:?}", step["name"])
                });
                if value.as_str().is_some_and(|s| s.contains("{{")) {
                    continue;
                }
                let want = types_of(prop);
                let got = json_type(value);
                assert!(
                    want.is_empty() || want.iter().any(|t| *t == got || (*t == "number" && got == "integer")),
                    "{name} step {}: {tool}.{key} is {got}, schema allows {want:?}",
                    step["name"]
                );
            }
        }
    }
}

/// The JSON types a property schema allows (`type`, or each `anyOf` branch's).
fn types_of(prop: &Value) -> Vec<String> {
    let mut out = Vec::new();
    match &prop["type"] {
        Value::String(t) => out.push(t.clone()),
        Value::Array(ts) => out.extend(ts.iter().filter_map(|t| t.as_str().map(str::to_string))),
        _ => {}
    }
    for branch in prop["anyOf"].as_array().into_iter().flatten() {
        out.extend(types_of(branch));
    }
    out
}

fn json_type(v: &Value) -> String {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
    .to_string()
}

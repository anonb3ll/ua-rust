//! End-to-end integration tests for the transactional sync fail-safe guard
//! (task #3119) wired into `fs_index_symbols`, `[sync_guard]` config, and
//! policy YAML `sync_guard:` overrides.
//!
//! Every call goes through `builtin_registry().call(..)`. Every value is fake.

#![cfg(feature = "code-intel")]

use std::fs;
use std::path::Path;

use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, SyncGuardConfig};
use ua_store::sync_guard::{CHANNEL_FAILSAFE_OVERRIDDEN, REASON_FAILSAFE_REFUSED};
use ua_tools::{Hub, Registry, builtin_registry};

const AGENT: &str = "builder-sync-1";

fn developer() -> Caller {
    Caller {
        label: AGENT.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some("builder-sync-1-s".into()),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

struct H {
    hub: Hub,
    reg: Registry,
    ws: tempfile::TempDir,
    _home: tempfile::TempDir,
}

impl H {
    fn new(customize: impl FnOnce(&mut Config, &Path)) -> Self {
        let home = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(home.path());
        cfg.workspace = Some(ws.path().to_path_buf());
        cfg.clock = ua_core::time::Clock::fixed("2026-06-01T12:00:00+00:00").unwrap();
        customize(&mut cfg, home.path());
        let hub = Hub::in_memory(cfg).unwrap();
        ua_tools::people::bootstrap(&hub).unwrap();
        Self { hub, reg: builtin_registry(), ws, _home: home }
    }

    fn write_rust_functions(&self, rel: &str, count: usize) {
        let path = self.ws.path().join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut src = String::new();
        for i in 0..count {
            src.push_str(&format!("pub fn sym_{i}() -> usize {{ {i} }}\n"));
        }
        fs::write(&path, src).unwrap();
    }

    async fn ok(&self, tool: &str, args: Value) -> Value {
        self.reg
            .call(&self.hub, &developer(), tool, args.clone())
            .await
            .unwrap_or_else(|e| panic!("{tool}({args}) failed: {e:?}"))
    }

    async fn call(&self, tool: &str, args: Value) -> ua_core::UaResult<Value> {
        self.reg.call(&self.hub, &developer(), tool, args).await
    }

    fn stored_symbol_count(&self) -> i64 {
        self.hub
            .db()
            .read(|c| {
                c.query_row("SELECT COUNT(*) FROM code_blob_symbols WHERE org_id = ?1", [DEFAULT_ORG], |r| {
                    r.get(0)
                })
                .map_err(Into::into)
            })
            .unwrap()
    }

    fn override_events(&self) -> Vec<(String, String, Value)> {
        self.hub
            .db()
            .read(|c| {
                let mut stmt = c.prepare(
                    "SELECT ulid, org_id, payload FROM event_log WHERE channel = ?1 ORDER BY seq ASC",
                )?;
                let rows = stmt
                    .query_map([CHANNEL_FAILSAFE_OVERRIDDEN], |r| {
                        let ulid: String = r.get(0)?;
                        let org_id: String = r.get(1)?;
                        let raw: String = r.get(2)?;
                        let payload: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
                        Ok((ulid, org_id, payload))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap()
    }
}

#[tokio::test]
async fn below_both_thresholds_succeeds_without_override() {
    let h = H::new(|_, _| {});
    h.write_rust_functions("src/lib.rs", 20);
    let initial = h.ok("fs_index_symbols", json!({ "path": "." })).await;
    assert_eq!(initial["symbols_indexed"], 20);
    assert_eq!(h.stored_symbol_count(), 20);

    // Remove 5 of 20 (25% <= 75% and 5 <= 10): below both thresholds.
    h.write_rust_functions("src/lib.rs", 15);
    let next = h.ok("fs_index_symbols", json!({ "path": "." })).await;
    assert_eq!(next["symbols_indexed"], 15);
    assert!(next.get("failsafe_overridden").is_none());
    assert_eq!(h.stored_symbol_count(), 15);
    assert!(h.override_events().is_empty());
}

#[tokio::test]
async fn above_only_one_threshold_succeeds() {
    let h = H::new(|_, _| {});

    // Case A: above share (>75%) ONLY (removed = 9 <= 10, share = 9/10 = 90%).
    h.write_rust_functions("src/a.rs", 10);
    h.ok("fs_index_symbols", json!({ "path": "src/a.rs" })).await;
    h.write_rust_functions("src/a.rs", 1);
    let res_a = h.ok("fs_index_symbols", json!({ "path": "src/a.rs" })).await;
    assert_eq!(res_a["symbols_indexed"], 1);
    assert!(res_a.get("failsafe_overridden").is_none());

    // Case B: above count (>10) ONLY (removed = 12 > 10, share = 12/16 = 75.0% exact boundary).
    h.write_rust_functions("src/b.rs", 16);
    h.ok("fs_index_symbols", json!({ "path": "src/b.rs" })).await;
    h.write_rust_functions("src/b.rs", 4);
    let res_b = h.ok("fs_index_symbols", json!({ "path": "src/b.rs" })).await;
    assert_eq!(res_b["symbols_indexed"], 4);
    assert!(res_b.get("failsafe_overridden").is_none());
    assert!(h.override_events().is_empty());
}

#[tokio::test]
async fn above_both_thresholds_refuses_with_no_mutation_and_force_overrides_with_ledger_event() {
    let h = H::new(|_, _| {});
    h.write_rust_functions("src/lib.rs", 20);
    h.ok("fs_index_symbols", json!({ "path": "." })).await;
    assert_eq!(h.stored_symbol_count(), 20);

    // Shrink to 4 symbols: removes 16/20 (80% > 75% AND 16 > 10).
    h.write_rust_functions("src/lib.rs", 4);
    let err = h.call("fs_index_symbols", json!({ "path": "." })).await.unwrap_err();
    assert_eq!(err.reason_code(), Some(REASON_FAILSAFE_REFUSED), "{err:?}");

    // Refusal leaves all 20 prior rows intact and writes zero override events.
    assert_eq!(h.stored_symbol_count(), 20);
    assert!(h.override_events().is_empty());

    // Re-running with force=true succeeds and records who/when/what on the ledger.
    let forced = h.ok("fs_index_symbols", json!({ "path": ".", "force": true })).await;
    assert_eq!(forced["symbols_indexed"], 4);
    assert_eq!(forced["failsafe_overridden"], true);
    let ulid = forced["override_event_ulid"].as_str().expect("override_event_ulid");
    assert_eq!(h.stored_symbol_count(), 4);

    let events = h.override_events();
    assert_eq!(events.len(), 1);
    let (ev_ulid, org_id, payload) = &events[0];
    assert_eq!(ev_ulid, ulid);
    assert_eq!(org_id, DEFAULT_ORG);
    assert_eq!(payload["source_kind"], "code_symbols");
    assert_eq!(payload["actor_label"], AGENT);
    assert_eq!(payload["recorded_at"], "2026-06-01T12:00:00+00:00");
    assert_eq!(payload["current_count"], 20);
    assert_eq!(payload["removed_count"], 16);
    assert_eq!(payload["incoming_count"], 4);
    assert_eq!(payload["min_removed"], 10);
    assert_eq!(payload["max_share"], 0.75);
}

#[tokio::test]
async fn config_and_policy_yaml_thresholds_apply_and_invalid_policy_fails_closed() {
    // 1. Config override: min_removed = 2, max_share = 0.50.
    let h_cfg = H::new(|cfg, _| {
        cfg.sync_guard = SyncGuardConfig { min_removed: 2, max_share: 0.50 };
    });
    h_cfg.write_rust_functions("src/lib.rs", 5);
    h_cfg.ok("fs_index_symbols", json!({ "path": "." })).await;
    // Remove 3/5 (60% > 50% and 3 > 2): refused under custom config!
    h_cfg.write_rust_functions("src/lib.rs", 2);
    let err = h_cfg.call("fs_index_symbols", json!({ "path": "." })).await.unwrap_err();
    assert_eq!(err.reason_code(), Some(REASON_FAILSAFE_REFUSED));
    assert_eq!(h_cfg.stored_symbol_count(), 5);

    // 2. Policy YAML override takes precedence over Config defaults (10, 0.75).
    let h_pol = H::new(|cfg, home| {
        let p = home.join("policy.yaml");
        fs::write(
            &p,
            "version: 1\nenabled: true\nsync_guard:\n  min_removed: 2\n  max_share: 0.5\nrules:\n  - name: allow-code\n    type: tool\n    tool: \"fs_*\"\n    action: allow\n",
        )
        .unwrap();
        cfg.policy_file = Some(p);
    });
    h_pol.write_rust_functions("src/lib.rs", 5);
    h_pol.ok("fs_index_symbols", json!({ "path": "." })).await;
    h_pol.write_rust_functions("src/lib.rs", 2);
    let err = h_pol.call("fs_index_symbols", json!({ "path": "." })).await.unwrap_err();
    assert_eq!(err.reason_code(), Some(REASON_FAILSAFE_REFUSED));
    assert_eq!(h_pol.stored_symbol_count(), 5);

    // 3. Malformed policy sync_guard.max_share fails closed at policy load.
    let h_bad = H::new(|cfg, home| {
        let p = home.join("bad-policy.yaml");
        fs::write(
            &p,
            "version: 1\nenabled: true\nsync_guard:\n  max_share: 1.5\nrules:\n  - name: allow-code\n    type: tool\n    tool: \"fs_*\"\n    action: allow\n",
        )
        .unwrap();
        cfg.policy_file = Some(p);
    });
    h_bad.write_rust_functions("src/lib.rs", 5);
    let err = h_bad.call("fs_index_symbols", json!({ "path": "." })).await.unwrap_err();
    assert_eq!(err.reason_code(), Some("policy_unavailable"));
}

#[test]
fn config_toml_loads_and_validates_sync_guard() {
    let dir = tempfile::tempdir().unwrap();
    let ok_path = dir.path().join("ok.toml");
    fs::write(&ok_path, "[sync_guard]\nmin_removed = 25\nmax_share = 0.6\n").unwrap();
    let cfg = Config::load_from(&ok_path).unwrap();
    assert_eq!(cfg.sync_guard.min_removed, 25);
    assert!((cfg.sync_guard.max_share - 0.6).abs() < 1e-12);

    let bad_path = dir.path().join("bad.toml");
    fs::write(&bad_path, "[sync_guard]\nmax_share = 1.25\n").unwrap();
    assert!(Config::load_from(&bad_path).is_err());
}

//! Per-organization deliverable isolation and ledger partitioning (#3107).

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
use ua_tools::{Hub, builtin_registry};

const ORG_B: &str = "org-b";
const REPO_A: &str = "owner-a/widgets";
const REPO_B: &str = "owner-b/kestrel";
const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn caller(org: &str, label: &str, kind: ActorKind, profile: Profile) -> Caller {
    Caller {
        label: label.into(),
        kind,
        profile,
        enforce_profile: true,
        session_key: Some(format!("{org}-{label}-s")),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn reason(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.code().to_string())
}

fn add_org(hub: &Hub, id: &str) {
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
                 VALUES (?1, ?1, 'Org B', '[\"developer\",\"coordinator\",\"operator\"]', '2026-01-01T00:00:00+00:00')",
                [id],
            )?;
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn two_org_commit_deliverables_are_isolated_and_ledgered_per_org() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path().join("home"));
    cfg.human_identities = vec!["operator".into()];
    let hub = Hub::in_memory(cfg).unwrap();
    let reg = builtin_registry();
    add_org(&hub, ORG_B);

    let a_builder = caller(DEFAULT_ORG, "builder-1", ActorKind::Agent, Profile::Developer);
    let b_builder = caller(ORG_B, "builder-1", ActorKind::Agent, Profile::Developer);
    let a_lead = caller(DEFAULT_ORG, "lead-1", ActorKind::Agent, Profile::Coordinator);
    let b_lead = caller(ORG_B, "lead-1", ActorKind::Agent, Profile::Coordinator);

    // Bind default project in both organizations.
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO project_repo_bindings (org_id, project, repo, default_branch, bound_by, bound_at) \
                 VALUES ('default', 'default', ?1, 'main', 'operator', '2026-01-01T00:00:00+00:00'), \
                        ('org-b', 'default', ?2, 'main', 'b-owner', '2026-01-01T00:00:00+00:00')",
                rusqlite::params![REPO_A, REPO_B],
            )?;
            Ok(())
        })
        .unwrap();

    let ta = reg.call(&hub, &a_lead, "task_add", json!({ "title": "A task" })).await.unwrap()["id"]
        .as_i64()
        .unwrap();
    let tb = reg.call(&hub, &b_lead, "task_add", json!({ "title": "B task" })).await.unwrap()["id"]
        .as_i64()
        .unwrap();
    reg.call(&hub, &a_builder, "task_claim", json!({ "id": ta })).await.unwrap();
    reg.call(&hub, &b_builder, "task_claim", json!({ "id": tb })).await.unwrap();

    let da = reg
        .call(
            &hub,
            &a_builder,
            "deliverable_create",
            json!({ "task_id": ta, "title": "A commit deliverable" }),
        )
        .await
        .unwrap()["deliverable"]["id"]
        .as_i64()
        .unwrap();
    let db_id = reg
        .call(
            &hub,
            &b_builder,
            "deliverable_create",
            json!({ "task_id": tb, "title": "B commit deliverable" }),
        )
        .await
        .unwrap()["deliverable"]["id"]
        .as_i64()
        .unwrap();
    reg.call(&hub, &a_builder, "deliverable_revise", json!({ "deliverable_id": da, "commit": SHA_A }))
        .await
        .unwrap();
    reg.call(&hub, &b_builder, "deliverable_revise", json!({ "deliverable_id": db_id, "commit": SHA_B }))
        .await
        .unwrap();

    // Each org sees only its own deliverables; cross-org get/list preserve foreign-vs-absent parity.
    let got_a = reg.call(&hub, &a_lead, "deliverable_get", json!({ "id": da })).await.unwrap();
    assert_eq!(got_a["deliverable"]["title"], "A commit deliverable");
    let got_b = reg.call(&hub, &b_lead, "deliverable_get", json!({ "id": db_id })).await.unwrap();
    assert_eq!(got_b["deliverable"]["title"], "B commit deliverable");

    let a_on_b = reg.call(&hub, &a_lead, "deliverable_get", json!({ "id": db_id })).await.unwrap_err();
    let a_on_absent = reg.call(&hub, &a_lead, "deliverable_get", json!({ "id": 999_999 })).await.unwrap_err();
    assert_eq!(a_on_b.code(), "not_found");
    assert_eq!(
        a_on_b.to_string().replace(&db_id.to_string(), "ID"),
        a_on_absent.to_string().replace("999999", "ID"),
    );
    let b_on_a = reg.call(&hub, &b_lead, "deliverable_list", json!({ "task_id": ta })).await.unwrap_err();
    let b_on_absent =
        reg.call(&hub, &b_lead, "deliverable_list", json!({ "task_id": 999_999 })).await.unwrap_err();
    assert_eq!(b_on_a.code(), "not_found");
    assert_eq!(
        b_on_a.to_string().replace(&ta.to_string(), "ID"),
        b_on_absent.to_string().replace("999999", "ID"),
    );

    // Ledger isolation: each org's deliverable events land strictly on its own partition.
    let rows = |org: &str| -> Vec<(String, String)> {
        let org = org.to_string();
        hub.db()
            .read(move |c| {
                let mut stmt = c.prepare(
                    "SELECT channel, payload FROM event_log \
                     WHERE channel LIKE 'agent.deliverable.%' AND org_id = ?1 ORDER BY seq",
                )?;
                Ok(stmt.query_map([org], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?)
            })
            .unwrap()
    };
    let a_rows = rows(DEFAULT_ORG);
    let b_rows = rows(ORG_B);
    assert_eq!(
        a_rows.iter().map(|(c, _)| c.as_str()).collect::<Vec<_>>(),
        ["agent.deliverable.created", "agent.deliverable.revised"]
    );
    assert_eq!(
        b_rows.iter().map(|(c, _)| c.as_str()).collect::<Vec<_>>(),
        ["agent.deliverable.created", "agent.deliverable.revised"]
    );
    assert!(a_rows.iter().all(|(_, p)| !p.contains(REPO_B) && !p.contains(SHA_B)), "{a_rows:?}");
    assert!(b_rows.iter().all(|(_, p)| !p.contains(REPO_A) && !p.contains(SHA_A)), "{b_rows:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn non_default_org_file_submit_uses_org_workspace_while_release_stays_default_only() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let ws_a = dir.path().join("ws-a");
    let ws_b = dir.path().join("ws-b");
    let rel_root = dir.path().join("releases");
    fs::create_dir_all(&ws_a).unwrap();
    fs::create_dir_all(&ws_b).unwrap();
    fs::create_dir_all(&rel_root).unwrap();
    fs::set_permissions(&rel_root, fs::Permissions::from_mode(0o700)).unwrap();
    let wt_b = ws_b.join("wt-1");
    fs::create_dir_all(&wt_b).unwrap();
    fs::write(wt_b.join("report.txt"), b"kestrel file deliverable\n").unwrap();

    // 1. Unconfigured org-b fails closed with org_unsupported on deliverable_submit.
    let mut cfg_unconf = Config::for_home(dir.path().join("home-unconf"));
    cfg_unconf.workspace = Some(ws_a.canonicalize().unwrap());
    cfg_unconf.deliverable_release_root = Some(rel_root.canonicalize().unwrap());
    let hub_u = Hub::in_memory(cfg_unconf).unwrap();
    let reg = builtin_registry();
    add_org(&hub_u, ORG_B);
    let b_builder = caller(ORG_B, "builder-b", ActorKind::Agent, Profile::Developer);
    let t_u =
        reg.call(&hub_u, &b_builder, "task_add", json!({ "title": "Unconfigured B" })).await.unwrap()["id"]
            .as_i64()
            .unwrap();
    reg.call(&hub_u, &b_builder, "task_claim", json!({ "id": t_u })).await.unwrap();
    hub_u
        .db()
        .write(|tx| {
            tx.execute("UPDATE tasks SET worktree_path = 'wt-1' WHERE id = ?1", [t_u])?;
            Ok(())
        })
        .unwrap();
    let err = reg
        .call(
            &hub_u,
            &b_builder,
            "deliverable_submit",
            json!({ "task_id": t_u, "title": "report", "path": "report.txt" }),
        )
        .await
        .unwrap_err();
    assert_eq!(reason(&err), "org_unsupported", "{err:?}");

    // 2. Configured [org_workspaces] lets org-b submit file deliverables into org-b's ledger.
    let mut cfg = Config::for_home(dir.path().join("home-conf"));
    cfg.workspace = Some(ws_a.canonicalize().unwrap());
    cfg.org_workspaces.insert(ORG_B.into(), ws_b.canonicalize().unwrap());
    cfg.deliverable_release_root = Some(rel_root.canonicalize().unwrap());
    let hub = Hub::in_memory(cfg).unwrap();
    add_org(&hub, ORG_B);
    let t_b = reg.call(&hub, &b_builder, "task_add", json!({ "title": "Configured B" })).await.unwrap()["id"]
        .as_i64()
        .unwrap();
    reg.call(&hub, &b_builder, "task_claim", json!({ "id": t_b })).await.unwrap();
    hub.db()
        .write(|tx| {
            tx.execute("UPDATE tasks SET worktree_path = 'wt-1' WHERE id = ?1", [t_b])?;
            Ok(())
        })
        .unwrap();
    let submitted: Value = reg
        .call(
            &hub,
            &b_builder,
            "deliverable_submit",
            json!({ "task_id": t_b, "title": "report", "path": "report.txt", "summary": "v1" }),
        )
        .await
        .unwrap();
    assert_eq!(submitted["recorded"], true, "{submitted}");
    let rev_id = submitted["revision"]["id"].as_i64().unwrap();

    let (def_events, b_events): (i64, i64) = hub
        .db()
        .read(|c| {
            let d: i64 = c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel LIKE 'agent.deliverable.%' AND org_id = 'default'",
                [],
                |r| r.get(0),
            )?;
            let b: i64 = c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel LIKE 'agent.deliverable.%' AND org_id = 'org-b'",
                [],
                |r| r.get(0),
            )?;
            Ok((d, b))
        })
        .unwrap();
    assert_eq!((def_events, b_events), (0, 2));

    // 3. deliverable_release, deliverable_release_cancel, and deliverable_verify stay DEFAULT_ORG-only.
    let b_op = caller(ORG_B, "op-b", ActorKind::Human, Profile::Operator);
    for (who, tool, args) in [
        (&b_builder, "deliverable_release", json!({ "revision_id": rev_id, "destination": "report.txt" })),
        (&b_op, "deliverable_release_cancel", json!({ "approval_id": 1 })),
        (&b_builder, "deliverable_verify", json!({ "revision_id": rev_id })),
    ] {
        let e = reg.call(&hub, who, tool, args).await.unwrap_err();
        assert_eq!(reason(&e), "org_unsupported", "{tool} must stay default-only: {e:?}");
    }
}

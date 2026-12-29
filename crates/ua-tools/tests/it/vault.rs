//! The vault family, exercised through the governed registry against a temp vault.

use std::path::PathBuf;

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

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

fn human() -> Caller {
    Caller { kind: ActorKind::Human, profile: Profile::Coordinator, ..agent("operator") }
}

fn anon() -> Caller {
    Caller::local("local-ide", Transport::Stdio)
}

struct T {
    hub: Hub,
    reg: Registry,
    root: PathBuf,
    _dir: tempfile::TempDir,
}

impl T {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let mut cfg = Config::for_home(std::env::temp_dir());
        cfg.human_identities = vec!["operator".into()];
        cfg.vault_path = Some(root.clone());
        Self { hub: Hub::in_memory(cfg).unwrap(), reg: builtin_registry(), root, _dir: dir }
    }

    fn put(&self, rel: &str, text: &str) -> PathBuf {
        let p = self.root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        p
    }

    fn get(&self, rel: &str) -> String {
        std::fs::read_to_string(self.root.join(rel)).unwrap()
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        match self.reg.call(&self.hub, who, tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{tool}({args}) failed: {e}"),
        }
    }

    async fn err(&self, who: &Caller, tool: &str, args: Value) -> UaError {
        match self.reg.call(&self.hub, who, tool, args.clone()).await {
            Ok(v) => panic!("{tool}({args}) should fail, got {v}"),
            Err(e) => e,
        }
    }

    async fn events(&self, channel: &str) -> Vec<Value> {
        let r = self.ok(&human(), "event_log_query", json!({ "channels": [channel] })).await;
        r["events"].as_array().unwrap().clone()
    }
}

fn reason(e: &UaError) -> String {
    match e {
        UaError::Denied { reason_code, .. } => reason_code.clone(),
        other => other.code().to_string(),
    }
}

#[tokio::test]
async fn unconfigured_vault_is_refused() {
    let hub = Hub::in_memory(Config::for_home(std::env::temp_dir())).unwrap();
    let reg = builtin_registry();
    for (tool, args) in [
        ("vault_read", json!({"path": "a.md"})),
        ("vault_write", json!({"path": "Wiki/a.md", "content": "x"})),
        ("vault_journal", json!({"entry": "x", "agent": "a"})),
        ("vault_query", json!({"query": "x"})),
    ] {
        let e = reg.call(&hub, &agent("builder-1"), tool, args).await.unwrap_err();
        assert_eq!(reason(&e), "vault_not_configured", "{tool}");
    }
    // The Obsidian client reports itself unconfigured without failing.
    let s = reg.call(&hub, &agent("builder-1"), "obsidian_status", json!({})).await.unwrap();
    assert_eq!(s["configured"], false);
    assert_eq!(s["missing"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn read_write_modes_and_paging() {
    let t = T::new();
    let a = agent("builder-1");
    let w = t.ok(&a, "vault_write", json!({"path": "Wiki/Note.md", "content": "one\ntwo\n"})).await;
    assert_eq!(w["mode"], "overwrite");
    assert_eq!(w["total_lines_after"], 2);
    assert!(w["revision"].as_str().unwrap().starts_with("sha256:"));

    let w = t
        .ok(&a, "vault_write", json!({"path": "Wiki/Note.md", "content": "three\n", "mode": "append"}))
        .await;
    assert_eq!(w["append"], true);
    assert_eq!(w["total_lines_after"], 3);
    // The legacy append flag reports the effective mode.
    let w =
        t.ok(&a, "vault_write", json!({"path": "Wiki/Note.md", "content": "four\n", "append": true})).await;
    assert_eq!(w["mode"], "append");
    assert_eq!(t.get("Wiki/Note.md"), "one\ntwo\nthree\nfour\n");

    let e = t.err(&a, "vault_write", json!({"path": "Wiki/Note.md", "content": "x", "mode": "create"})).await;
    assert_eq!(e.code(), "conflict");
    let w =
        t.ok(&a, "vault_write", json!({"path": "Wiki/New/Deep.md", "content": "x", "mode": "create"})).await;
    assert_eq!(w["path"], "Wiki/New/Deep.md");
    let e = t.err(&a, "vault_write", json!({"path": "Wiki/Note.md", "content": "x", "mode": "patch"})).await;
    assert_eq!(e.code(), "invalid_argument");

    let r = t.ok(&a, "vault_read", json!({"path": "Wiki/Note.md", "offset": 1, "limit": 2})).await;
    assert_eq!(r["content"], "two\nthree");
    assert_eq!(r["total_lines"], 4);
    assert_eq!(r["truncated"], true);
    assert_eq!(r["locked"], false);
    let e = t.err(&a, "vault_read", json!({"path": "Wiki/Missing.md"})).await;
    assert_eq!(e.code(), "not_found");

    // Writes leave hashes in the ledger, never content.
    let ev = t.events("agent.vault.written").await;
    assert_eq!(ev.len(), 4);
    assert_eq!(ev[0]["payload"]["path"], "Wiki/Note.md");
    assert!(!ev.iter().any(|e| e["payload"].to_string().contains("three")));
}

#[tokio::test]
async fn templates_fill_placeholders() {
    let t = T::new();
    let a = agent("builder-1");
    t.put("Templates/Daily.md", "# {{title}}\nDate: {{date}}\n\n{{content}}\n");
    let w = t
        .ok(
            &a,
            "vault_write",
            json!({"path": "Inbox/Standup.md", "content": "Body text", "template": "Templates/Daily.md"}),
        )
        .await;
    assert_eq!(w["path"], "Inbox/Standup.md");
    let text = t.get("Inbox/Standup.md");
    assert!(text.starts_with("# Standup\nDate: 20"), "{text}");
    assert!(text.contains("\n\nBody text\n"));
    assert!(!text.contains("{{"));

    // Without a {{content}} placeholder the content is appended.
    t.put("Templates/Plain.md", "Title: {{title}}\n");
    t.ok(
        &a,
        "vault_write",
        json!({"path": "Inbox/P.md", "content": "tail", "template": "Templates/Plain.md"}),
    )
    .await;
    assert_eq!(t.get("Inbox/P.md"), "Title: P\n\ntail");

    let e = t.err(&a, "vault_write", json!({"path": "Inbox/Q.md", "template": "Templates/None.md"})).await;
    assert_eq!(e.code(), "not_found");
}

#[tokio::test]
async fn lock_guard_and_human_force() {
    let t = T::new();
    let a = agent("builder-1");
    t.put("Wiki/Locked.md", "---\ntitle: L\nlocked: true\n---\nkeep\n");
    let r = t.ok(&a, "vault_read", json!({"path": "Wiki/Locked.md"})).await;
    assert_eq!(r["locked"], true);

    for mode in ["overwrite", "append"] {
        let e =
            t.err(&a, "vault_write", json!({"path": "Wiki/Locked.md", "content": "x", "mode": mode})).await;
        assert_eq!(reason(&e), "note_locked");
    }
    let e = t.err(&a, "vault_write", json!({"path": "Wiki/Locked.md", "content": "x", "force": true})).await;
    assert_eq!(reason(&e), "force_requires_human");
    assert!(t.get("Wiki/Locked.md").contains("keep"));

    t.ok(&human(), "vault_write", json!({"path": "Wiki/Locked.md", "content": "replaced", "force": true}))
        .await;
    assert_eq!(t.get("Wiki/Locked.md"), "replaced");

    // Real-world spellings lock too; falsy values do not.
    for (text, locked) in [
        ("\u{feff}---\r\nlocked: yes # keep\r\n---\r\nbody", true),
        ("---\n'locked': On\n---\n", true),
        ("---\nlocked:\n---\n", true),
        ("---\nlocked: maybe\n", true),
        ("---\nlocked: false\n---\n", false),
        ("---\nlocked: no\n---\n", false),
        ("plain\nlocked: true\n", false),
    ] {
        t.put("Wiki/Spelling.md", text);
        let r = t.ok(&a, "vault_read", json!({"path": "Wiki/Spelling.md"})).await;
        assert_eq!(r["locked"], locked, "{text:?}");
    }
}

#[tokio::test]
async fn revision_conflicts() {
    let t = T::new();
    let a = agent("builder-1");
    t.ok(&a, "vault_write", json!({"path": "Wiki/R.md", "content": "v1"})).await;
    let rev =
        t.ok(&a, "vault_read", json!({"path": "Wiki/R.md"})).await["revision"].as_str().unwrap().to_string();

    // Someone edits the note between the read and the write.
    t.put("Wiki/R.md", "v2 from elsewhere");
    let e = t
        .err(&a, "vault_write", json!({"path": "Wiki/R.md", "content": "v1b", "expected_revision": rev}))
        .await;
    assert_eq!(e.code(), "conflict");
    assert_eq!(t.get("Wiki/R.md"), "v2 from elsewhere");

    let rev2 =
        t.ok(&a, "vault_read", json!({"path": "Wiki/R.md"})).await["revision"].as_str().unwrap().to_string();
    let w = t
        .ok(&a, "vault_write", json!({"path": "Wiki/R.md", "content": "v3", "expected_revision": rev2}))
        .await;
    assert_ne!(w["revision"], json!(rev2));

    let e = t
        .err(&a, "vault_write", json!({"path": "Wiki/R.md", "content": "x", "expected_revision": "absent"}))
        .await;
    assert_eq!(e.code(), "conflict");
    t.ok(&a, "vault_write", json!({"path": "Wiki/Fresh.md", "content": "x", "expected_revision": "absent"}))
        .await;
    let e = t
        .err(&a, "vault_write", json!({"path": "Wiki/R.md", "content": "x", "expected_revision": "abc"}))
        .await;
    assert_eq!(e.code(), "invalid_argument");
}

#[tokio::test]
async fn write_confinement_and_escapes() {
    let t = T::new();
    let a = agent("builder-1");
    t.put("Projects/Curated.md", "curated");
    let r = t.ok(&a, "vault_read", json!({"path": "Projects/Curated.md"})).await;
    assert_eq!(r["content"], "curated");

    for (path, code) in [
        ("Projects/Curated.md", "vault_write_dir"),
        ("Wikipedia/x.md", "vault_write_dir"),
        ("Wiki/image.png", "vault_file_type"),
        ("Wiki/../Projects/x.md", "parent_traversal"),
        (".obsidian/app.md", "hidden_path"),
        ("Wiki/.trash/x.md", "hidden_path"),
        ("/etc/x.md", "outside_vault"),
    ] {
        let e = t.err(&a, "vault_write", json!({"path": path, "content": "x"})).await;
        assert_eq!(reason(&e), code, "{path}");
    }
    t.put(".obsidian/workspace.md", "x");
    let e = t.err(&a, "vault_read", json!({"path": ".obsidian/workspace.md"})).await;
    assert_eq!(reason(&e), "hidden_path");
    assert_eq!(t.get("Projects/Curated.md"), "curated");

    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.md"), "outside").unwrap();
        std::fs::create_dir_all(t.root.join("Wiki")).unwrap();
        std::os::unix::fs::symlink(outside.path(), t.root.join("Wiki/out")).unwrap();
        let e = t.err(&a, "vault_read", json!({"path": "Wiki/out/secret.md"})).await;
        assert_eq!(reason(&e), "outside_vault");
        let e = t.err(&a, "vault_write", json!({"path": "Wiki/out/new.md", "content": "x"})).await;
        assert_eq!(reason(&e), "outside_vault");
        // Listing and search skip the escaping link.
        let l = t.ok(&a, "vault_list", json!({"path": "Wiki"})).await;
        assert!(!l["entries"].to_string().contains("out"));
        let s = t.ok(&a, "vault_search", json!({"pattern": "outside"})).await;
        assert_eq!(s["matches"].as_array().unwrap().len(), 0);
    }
}

#[tokio::test]
async fn embeds_expand_with_depth_and_cycle_limits() {
    let t = T::new();
    let a = agent("builder-1");
    t.put("Notes/A.md", "Top\n![[B]]\nEnd");
    t.put("Notes/B.md", "Bee\n![[C#Part]]");
    t.put("Notes/C.md", "Sea\n![[D|alias]]");
    t.put("Notes/D.md", "Dee");
    let r = t.ok(&a, "vault_read", json!({"path": "Notes/A.md", "expand_embeds": true})).await;
    let c = r["content"].as_str().unwrap();
    assert!(c.contains("--- [Transclusion: B] ---\nBee"), "{c}");
    assert!(c.contains("--- [Transclusion: C] ---\nSea"), "{c}");
    // Two levels deep: C's own embed stays a link.
    assert!(c.contains("![[D|alias]]") && !c.contains("Dee"), "{c}");
    // The revision covers the raw note, not the expansion.
    let raw = t.ok(&a, "vault_read", json!({"path": "Notes/A.md"})).await;
    assert_eq!(raw["revision"], r["revision"]);
    assert!(raw["content"].as_str().unwrap().contains("![[B]]"));

    t.put("Notes/X.md", "x1 ![[Y]]");
    t.put("Notes/Y.md", "y1 ![[X]]");
    let r = t.ok(&a, "vault_read", json!({"path": "Notes/X.md", "expand_embeds": true})).await;
    assert!(r["content"].as_str().unwrap().contains("[Transclusion cycle: X]"), "{}", r["content"]);

    // Embedded inbox text marks the whole result untrusted.
    t.put("Inbox/cap.md", "captured");
    t.put("Notes/E.md", "![[cap]]");
    let r = t.ok(&a, "vault_read", json!({"path": "Notes/E.md", "expand_embeds": true})).await;
    assert_eq!(r["trust"]["level"], "untrusted");
    assert!(t.ok(&a, "vault_read", json!({"path": "Notes/D.md"})).await.get("trust").is_none());
}

#[tokio::test]
async fn links_and_backlinks() {
    let t = T::new();
    let a = agent("builder-1");
    t.put("Wiki/Hub.md", "See [[Topic]] and [[Wiki/Other|other]] and ![[Pic.png]].\n`[[NotALink]]`\n");
    t.put("Wiki/Topic.md", "Back to [[Hub#Intro]].");
    t.put("Notes/Ref.md", "| a | [[Wiki/Hub\\|hub]] |\n|---|---|\n");
    t.put("Notes/None.md", "no links here");
    let l = t.ok(&a, "vault_links", json!({"path": "Wiki/Hub.md"})).await;
    assert_eq!(l["outgoing"], json!(["Pic.png", "Topic", "Wiki/Other"]));
    assert_eq!(l["embeds"], json!(["Pic.png"]));
    assert_eq!(l["backlinks"], json!(["Notes/Ref.md", "Wiki/Topic.md"]));
}

#[tokio::test]
async fn journal_appends_attributed_lines() {
    let t = T::new();
    let a = agent("builder-1");
    let r = t.ok(&a, "vault_journal", json!({"entry": "Shipped  the\nfix, see task #7", "agent": "builder-1", "tags": ["commit"], "date": "2026-01-02"})).await;
    assert_eq!(r["path"], "Logs/2026-01-02.md");
    assert_eq!(r["created_note"], true);
    let r2 = t
        .ok(&a, "vault_journal", json!({"entry": "second", "agent": "builder-1", "date": "2026-01-02"}))
        .await;
    assert_eq!(r2["created_note"], false);
    let text = t.get("Logs/2026-01-02.md");
    assert!(text.starts_with("---\ndate: 2026-01-02\ntype: journal\n---\n"), "{text}");
    let lines: Vec<&str> = text.lines().filter(|l| l.starts_with("- **")).collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].ends_with("[builder-1] Shipped the fix, see task #7 #commit"), "{}", lines[0]);

    // A verified caller cannot journal as someone else.
    let e = t.err(&a, "vault_journal", json!({"entry": "x", "agent": "builder-2"})).await;
    assert_eq!(reason(&e), "identity_mismatch");
    let e = t.err(&a, "vault_journal", json!({"entry": "x".repeat(241), "agent": "builder-1"})).await;
    assert_eq!(e.code(), "invalid_argument");
    let e = t.err(&anon(), "vault_journal", json!({"entry": "x", "agent": "  "})).await;
    assert_eq!(e.code(), "invalid_argument");

    // A locked day note takes no appends.
    t.put("Logs/2026-01-03.md", "---\nlocked: true\n---\n");
    let e =
        t.err(&a, "vault_journal", json!({"entry": "x", "agent": "builder-1", "date": "2026-01-03"})).await;
    assert_eq!(reason(&e), "note_locked");

    let ev = t.events("agent.journal.appended").await;
    assert_eq!(ev.len(), 2);
    assert_eq!(ev[0]["payload"]["path"], "Logs/2026-01-02.md");
    assert!(!ev[0]["payload"].to_string().contains("Shipped"));

    // The digest merges streams and drops a second mention of the same #id.
    t.put(
        "Logs/ci/2026-01-02.md",
        "- **00:00** [ci-bot] build green for task #7\n- **23:59** [ci-bot] nightly done\n",
    );
    let d = t.ok(&a, "vault_briefing_digest", json!({"date": "2026-01-02", "include_inbox": false})).await;
    assert_eq!(d["deduped_count"], 1);
    assert_eq!(d["source_counts"]["journal"], 2);
    assert_eq!(d["source_counts"]["ci"], 2);
    let entries = d["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries.last().unwrap()["text"], "nightly done");
    assert_eq!(entries[0]["tags"], json!(["commit"]));
}

#[tokio::test]
async fn query_ranks_by_lexical_seeds_and_pagerank() {
    let t = T::new();
    let a = agent("builder-1");
    // Rust is the seed; Cargo is unmentioned but linked from both seeds;
    // Island matches nothing and links nowhere.
    t.put("Wiki/Rust.md", "# Rust language\nRust is fast. See [[Cargo]].");
    t.put("Wiki/Ownership.md", "# Ownership\nA rust idea. See [[Cargo]] and [[Rust]].");
    t.put("Wiki/Cargo.md", "# Cargo\nThe build tool.");
    t.put("Wiki/Island.md", "# Island\nUnrelated text.");
    let q = t.ok(&a, "vault_query", json!({"query": "rust"})).await;
    let paths: Vec<&str> =
        q["results"].as_array().unwrap().iter().map(|r| r["path"].as_str().unwrap()).collect();
    assert_eq!(paths, ["Wiki/Rust.md", "Wiki/Ownership.md", "Wiki/Cargo.md"]);
    let cargo = &q["results"][2];
    assert_eq!(cargo["lexical"], 0.0);
    assert!(cargo["pagerank"].as_f64().unwrap() > 0.0);
    assert_eq!(cargo["links_in"], 2);
    assert_eq!(q["graph"], json!({"notes": 4, "edges": 3, "seeds": 2}));
    assert_eq!(q["results"][0]["score"], 1.0);

    let none = t.ok(&a, "vault_query", json!({"query": "zzz"})).await;
    assert_eq!(none["results"].as_array().unwrap().len(), 0);
    let e = t.err(&a, "vault_query", json!({"query": "  "})).await;
    assert_eq!(e.code(), "invalid_argument");
}

#[tokio::test]
async fn ingest_status_gate_and_archive_plan() {
    let t = T::new();
    let a = agent("curator-1");
    t.put("Inbox/idea.md", "An idea.\nprocessed → [[Wiki/Idea]]\n");
    t.put("Inbox/blank.md", "  \n");
    t.put("Inbox/old.md", "superseded: [[Inbox/idea]]\n");
    let s = t.ok(&a, "vault_ingest_status", json!({"path": "Inbox/idea.md"})).await;
    assert_eq!(s["status"], "new");
    assert_eq!(s["trust"], Value::Null);

    let m = t
        .ok(
            &a,
            "vault_ingest_status",
            json!({"path": "Inbox/idea.md", "mark": true, "agent": "curator-1", "pages": ["Wiki/Idea.md"]}),
        )
        .await;
    assert_eq!(m["status"], "marked");
    let s = t.ok(&a, "vault_ingest_status", json!({"path": "Inbox/idea.md"})).await;
    assert_eq!(s["status"], "unchanged");
    assert_eq!(s["pages"], json!(["Wiki/Idea.md"]));
    assert_eq!(s["agent"], "curator-1");

    let plan = t.ok(&human(), "vault_archive_plan", json!({"as_of": "2026-01-05"})).await;
    assert_eq!(plan["read_only"], true);
    assert_eq!(
        plan["counts"],
        json!({"archive_ready": 2, "archive_only": 2, "authoritative": 0, "pending": 1})
    );
    let idea =
        plan["candidates"].as_array().unwrap().iter().find(|c| c["source"] == "Inbox/idea.md").unwrap();
    assert_eq!(idea["destination"], "Archive/inbox-archive/2026-01-05/idea.md");
    assert_eq!(idea["action"], "move");

    t.put("Inbox/idea.md", "An idea, edited.\nprocessed → [[Wiki/Idea]]\n");
    let s = t.ok(&a, "vault_ingest_status", json!({"path": "Inbox/idea.md"})).await;
    assert_eq!(s["status"], "changed");
    let s = t.ok(&a, "vault_ingest_status", json!({"path": "Inbox/blank.md"})).await;
    assert_eq!(s["status"], "empty");
    let e = t
        .err(&a, "vault_ingest_status", json!({"path": "Inbox/blank.md", "mark": true, "agent": "curator-1"}))
        .await;
    assert_eq!(e.code(), "invalid_argument");

    let d = t.ok(&a, "vault_briefing_digest", json!({"date": "2026-01-05"})).await;
    assert_eq!(d["inbox"].as_array().unwrap().len(), 3);
    assert_eq!(d["inbox_pending_count"], 2);
    assert_eq!(t.events("agent.vault.ingest_marked").await.len(), 1);
}

/// N1 of the I5d review, pinned: a mark writes the caller's organization on
/// both the ledger row and its `agent.vault.ingest_marked` event (the default
/// organization, under the vault's default-only fence), not a constant.
#[tokio::test]
async fn an_ingest_mark_and_its_event_carry_the_callers_organization() {
    let t = T::new();
    let a = agent("curator-1");
    assert_eq!(a.org_id, ua_core::DEFAULT_ORG);
    t.put("Inbox/idea.md", "An idea.\n");
    t.ok(&a, "vault_ingest_status", json!({"path": "Inbox/idea.md", "mark": true, "agent": "curator-1"}))
        .await;
    let (row, event): (String, String) = t
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT (SELECT org_id FROM vault_ingest_ledger WHERE path = 'Inbox/idea.md'),
                        (SELECT org_id FROM event_log WHERE channel = 'agent.vault.ingest_marked')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    assert_eq!((row.as_str(), event.as_str()), (a.org_id.as_str(), a.org_id.as_str()));
}

#[tokio::test]
async fn memory_promote_dry_run_and_write() {
    let t = T::new();
    let a = agent("builder-1");
    let id = t
        .ok(&a, "memory_save", json!({"content": "Prefer small PRs.\nThey review faster.", "title": "Small PRs win", "confidence": 0.9}))
        .await["id"]
        .as_str()
        .unwrap()
        .to_string();
    let weak = t
        .ok(&a, "memory_save", json!({"content": "Maybe tabs.", "title": "Tabs", "confidence": 0.3}))
        .await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let dry = t.ok(&a, "memory_promote", json!({"id": id, "dry_run": true})).await;
    assert_eq!(dry["promoted"], false);
    assert_eq!(dry["path"], "Wiki/Learnings/small-prs-win.md");
    assert_eq!(dry["index_line"], "- [[Wiki/Learnings/small-prs-win|Small PRs win]] — Prefer small PRs.");
    let md = dry["markdown"].as_str().unwrap();
    assert!(md.contains("type: promoted-learning"));
    // OKF fields (task #3156): an agent's promotion is an unreviewed draft.
    assert!(md.contains("status: draft\ngenerated: { by: \"builder-1\", at: "), "{md}");
    assert!(md.contains(&format!("resource: \"ua:memory/{id}\"")), "{md}");
    assert!(!t.root.join("Wiki/Learnings/small-prs-win.md").exists());

    t.put("Wiki/Index.md", "# Index\n\nCurated text.\n");
    let done = t.ok(&a, "memory_promote", json!({"id": id})).await;
    assert_eq!(done["promoted"], true);
    assert_eq!(done["index_updated"], true);
    assert_eq!(done["promoted_by"], "builder-1");
    let page = t.get("Wiki/Learnings/small-prs-win.md");
    let r = t.ok(&a, "vault_read", json!({"path": "Wiki/Learnings/small-prs-win.md"})).await;
    assert_eq!(r["okf"]["status"], "draft");
    assert_eq!(r["okf"]["trust_tier"], "unverified");
    assert!(page.contains(&format!("source_memory_id: \"{id}\"")), "{page}");
    assert!(page.contains("# Small PRs win\n\nPrefer small PRs.\nThey review faster."));
    let index = t.get("Wiki/Index.md");
    assert!(index.starts_with("# Index\n\nCurated text.\n\n## Promoted learnings\n\n<!-- promoted-learnings:start -->\n- [[Wiki/Learnings/small-prs-win|"), "{index}");
    // Promoting again keeps one index line.
    t.ok(&a, "memory_promote", json!({"id": id})).await;
    assert_eq!(t.get("Wiki/Index.md").matches("small-prs-win|").count(), 1);

    let e = t.err(&a, "memory_promote", json!({"id": weak})).await;
    assert_eq!(e.code(), "invalid_argument");
    let e = t.err(&a, "memory_promote", json!({"id": "nope"})).await;
    assert_eq!(e.code(), "not_found");

    // A locked page is never overwritten.
    t.put("Wiki/Learnings/small-prs-win.md", "---\nlocked: true\n---\n");
    let e = t.err(&a, "memory_promote", json!({"id": id})).await;
    assert_eq!(reason(&e), "note_locked");
    assert_eq!(t.events("agent.memory.promoted").await.len(), 2);
}

#[tokio::test]
async fn move_list_search_custodian_and_memory_ingest() {
    let t = T::new();
    let a = agent("builder-1");
    t.put("Inbox/cap.md", "a capture");
    // Moving notes is for an operator (a verified human). The developer
    // profile does not list the tool; a coordinator-profile agent sees it but
    // is refused, since a profile grants nothing.
    let e = t.err(&a, "vault_move", json!({"source": "Inbox/cap.md", "destination": "Wiki/Cap.md"})).await;
    assert_eq!(reason(&e), "profile_denied", "the developer profile does not list the tool");
    let boss = Caller { profile: Profile::Coordinator, ..agent("coord-1") };
    let e = t.err(&boss, "vault_move", json!({"source": "Inbox/cap.md", "destination": "Wiki/Cap.md"})).await;
    assert_eq!(reason(&e), "operator_required");
    // Nor an unattended routine running under the human's label.
    let routine = Caller { kind: ActorKind::Agent, ..human() };
    let e =
        t.err(&routine, "vault_move", json!({"source": "Inbox/cap.md", "destination": "Wiki/Cap.md"})).await;
    assert_eq!(reason(&e), "operator_required");
    let coord = human();
    let m = t
        .ok(&coord, "vault_move", json!({"source": "Inbox/cap.md", "destination": "Wiki/Moved/Cap.md"}))
        .await;
    assert_eq!(m["destination"], "Wiki/Moved/Cap.md");
    assert!(!t.root.join("Inbox/cap.md").exists());
    t.put("Inbox/two.md", "two");
    let e = t
        .err(&coord, "vault_move", json!({"source": "Inbox/two.md", "destination": "Wiki/Moved/Cap.md"}))
        .await;
    assert_eq!(e.code(), "conflict");

    let l = t.ok(&a, "vault_list", json!({"path": "Wiki", "glob": "**/*.md"})).await;
    assert_eq!(l["entries"][0]["name"], "Moved/Cap.md");
    let l = t.ok(&a, "vault_list", json!({})).await;
    let names: Vec<&str> =
        l["entries"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["Inbox", "Wiki"]);
    let s = t.ok(&a, "vault_search", json!({"pattern": "^a cap"})).await;
    assert_eq!(s["matches"][0]["path"], "Wiki/Moved/Cap.md");
    assert_eq!(s["matches"][0]["line_no"], 1);

    // Custodian: one broken link, one orphan, missing aliases; dry run writes nothing.
    t.put("Wiki/Index.md", "# Index\n[[Alpha]]\n");
    t.put("Wiki/Alpha.md", "---\naliases: [First]\n---\n# Alpha\nLinks to [[Beta]] and [[Ghost]].\n");
    t.put("Wiki/Beta.md", "# Beta\nBack to [[First]].\n");
    let r = t.ok(&a, "vault_wiki_custodian", json!({"dry_run": true})).await;
    assert_eq!(r["broken_links"], json!([{"source": "Alpha", "target": "Ghost"}]));
    assert_eq!(r["orphans"], json!(["Cap"]));
    assert_eq!(r["unindexed_pages"], json!(["Beta", "Cap"]));
    assert_eq!(r["missing_aliases"], json!(["Beta", "Cap"]));
    assert_eq!(r["index_rebuilt"], false);
    assert!(!t.root.join("Wiki/Health.md").exists());
    let r = t.ok(&a, "vault_wiki_custodian", json!({})).await;
    assert_eq!(r["index_rebuilt"], true);
    assert!(t.get("Wiki/Health.md").contains("broken link to `[[Ghost]]`"));
    assert_eq!(t.get("Wiki/Index.md"), "# Index\n[[Alpha]]\n");

    // Vault notes copied into memory; a second run changes nothing.
    let r = t.ok(&a, "vault_to_memory_ingest", json!({"subdirs": ["Wiki"]})).await;
    assert_eq!(r["ingested_count"], 4); // Alpha, Beta, Health, Index
    let r = t.ok(&a, "vault_to_memory_ingest", json!({"subdirs": ["Wiki"]})).await;
    assert_eq!(r["ingested_count"], 0);
    assert_eq!(r["unchanged_count"], 4);
    let hits = t.ok(&a, "memory_search", json!({"query": "Ghost"})).await;
    assert!(hits["results"].to_string().contains("Alpha"));
}

fn set_tags(t: &T, id: &str, tags: &str) {
    t.hub.db().write(|tx| Ok(tx.execute("UPDATE memory SET tags = ?2 WHERE id = ?1", [id, tags])?)).unwrap();
}

const BROKEN_PLAIN: &str = "not json";
const BROKEN_MARKED: &str = "not json \"meta:deleted\"";

/// Task #2882: tags that are not JSON never make the read raise. They count
/// as deleted only when their text carries the delete tag, as in the graph.
#[tokio::test]
async fn memory_promote_reads_a_note_whose_tags_do_not_parse() {
    let t = T::new();
    let a = agent("builder-1");
    let note = json!({"content": "Prefer small PRs.", "title": "Small PRs win", "confidence": 0.9});
    let id = t.ok(&a, "memory_save", note).await["id"].as_str().unwrap().to_string();
    let args = json!({"id": id, "dry_run": true});

    set_tags(&t, &id, BROKEN_PLAIN);
    let dry = t.ok(&a, "memory_promote", args.clone()).await;
    assert_eq!(dry["path"], "Wiki/Learnings/small-prs-win.md");
    for deleted in [BROKEN_MARKED, r#"["meta:deleted"]"#] {
        set_tags(&t, &id, deleted);
        assert_eq!(t.err(&a, "memory_promote", args.clone()).await.code(), "not_found", "{deleted}");
    }
    set_tags(&t, &id, r#"["meta:deleted-by-human"]"#);
    t.ok(&a, "memory_promote", args).await;
}

/// Tags that do not parse prove no vault tag either, so the damaged note is
/// never matched to the page: the read does not raise, and the page goes to
/// `memory_save` as a new note.
#[tokio::test]
async fn vault_ingest_passes_over_a_note_whose_tags_do_not_parse() {
    for broken in [BROKEN_PLAIN, BROKEN_MARKED] {
        let t = T::new();
        let a = agent("builder-1");
        let args = json!({"subdirs": ["Wiki"]});
        t.put("Wiki/Alpha.md", "# Alpha\n");
        assert_eq!(t.ok(&a, "vault_to_memory_ingest", args.clone()).await["ingested_count"], 1);
        let notes = || -> Vec<(String, String)> {
            t.hub
                .db()
                .read(|c| {
                    Ok(c.prepare("SELECT id, tags FROM memory WHERE title = 'Alpha' ORDER BY seq")?
                        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                        .collect::<Result<_, _>>()?)
                })
                .unwrap()
        };
        let old = notes()[0].0.clone();
        set_tags(&t, &old, broken);

        let r = t.ok(&a, "vault_to_memory_ingest", args.clone()).await;
        assert_eq!(r["unchanged_count"], 0, "{r}");
        let after = notes();
        assert_eq!(after[0], (old, broken.to_string()));
        // With the delete tag in the damaged text, `memory_save`'s own
        // similar-note check decides whether the page is saved or skipped.
        if broken == BROKEN_PLAIN {
            assert_eq!((&r["ingested_count"], after.len()), (&json!(1), 2), "{r}");
            assert_eq!(t.ok(&a, "vault_to_memory_ingest", args).await["unchanged_count"], 1);
        }
    }
}

#[tokio::test]
async fn obsidian_url_must_be_loopback() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.vault_path = Some(dir.path().to_path_buf());
    cfg.obsidian_api_url = Some("https://example.com:27124".into());
    cfg.obsidian_api_key = Some("test-key".to_string().into());
    let hub = Hub::in_memory(cfg).unwrap();
    let e =
        builtin_registry().call(&hub, &agent("builder-1"), "obsidian_status", json!({})).await.unwrap_err();
    assert_eq!(reason(&e), "obsidian_url");
    assert!(!e.to_string().contains("test-key"));
}

#[cfg(unix)]
#[tokio::test]
async fn vault_tools_open_beneath_root_and_refuse_hard_links_and_escape_symlinks() {
    use std::os::unix::fs::symlink;
    let t = T::new();
    let a = agent("builder-1");
    let op = human();
    let outside = tempfile::tempdir().unwrap();
    let outside = outside.path().canonicalize().unwrap();
    std::fs::write(outside.join("secret.md"), "outside-secret").unwrap();

    // Normal nested create, append, conditional replace, read, and move still work.
    t.ok(
        &a,
        "vault_write",
        json!({"path": "Wiki/deep/nested/note.md", "content": "one\n", "mode": "create"}),
    )
    .await;
    t.ok(
        &a,
        "vault_write",
        json!({"path": "Wiki/deep/nested/note.md", "content": "two\n", "mode": "append"}),
    )
    .await;
    let r = t.ok(&a, "vault_read", json!({"path": "Wiki/deep/nested/note.md"})).await;
    assert_eq!(r["content"], "one\ntwo");
    let rev = r["revision"].as_str().unwrap().to_string();
    t.ok(
        &a,
        "vault_write",
        json!({"path": "Wiki/deep/nested/note.md", "content": "three\n", "expected_revision": rev}),
    )
    .await;
    t.ok(
        &op,
        "vault_move",
        json!({"source": "Wiki/deep/nested/note.md", "destination": "Wiki/moved/final.md"}),
    )
    .await;
    assert_eq!(t.ok(&a, "vault_read", json!({"path": "Wiki/moved/final.md"})).await["content"], "three");

    // An in-root symlink inside Wiki/ still works because the policy gate canonicalizes it first.
    symlink(t.root.join("Wiki/moved"), t.root.join("Wiki/alias")).unwrap();
    assert_eq!(t.ok(&a, "vault_read", json!({"path": "Wiki/alias/final.md"})).await["content"], "three");

    // A dangling leaf symlink pointing outside the vault is refused without creating the target.
    symlink(outside.join("created.md"), t.root.join("Wiki/dangling.md")).unwrap();
    for mode in ["overwrite", "append", "create"] {
        let e = t
            .err(&a, "vault_write", json!({"path": "Wiki/dangling.md", "content": "pwned", "mode": mode}))
            .await;
        assert_eq!(e.code(), "denied", "dangling symlink write ({mode}) must be denied: {e:?}");
    }
    assert!(!outside.join("created.md").exists(), "nothing written outside vault");

    // A hard link inside the vault pointing to a file outside the vault must NEVER be overwritten in place.
    std::fs::hard_link(outside.join("secret.md"), t.root.join("Wiki/hard.md")).unwrap();
    for mode in ["overwrite", "append"] {
        let e =
            t.err(&a, "vault_write", json!({"path": "Wiki/hard.md", "content": "pwned", "mode": mode})).await;
        assert!(e.to_string().contains("hard link") || e.code() == "invalid_argument", "unexpected: {e:?}");
    }
    assert_eq!(
        std::fs::read_to_string(outside.join("secret.md")).unwrap(),
        "outside-secret",
        "hard-linked outside file must remain untouched"
    );
}

/// OKF v0.3 concept metadata (task #3156): vault notes keep their front
/// matter through ingest, and `vault_read`, `memory_search`, `memory_get` and
/// `context_pack` report type, lifecycle, declared trust tier and staleness.
#[tokio::test]
async fn okf_front_matter_flows_from_vault_to_memory_reads() {
    let t = T::new();
    let a = agent("builder-1");
    let page = |fm: &str, body: &str| format!("---\n{fm}\n---\n\n# Body\n\n{body} zephyrprobe.\n");
    t.put(
        "Wiki/Human.md",
        &page(
            "type: Metric\nlocked: true\nx-ua-owner: builder-1\n\
             generated: { by: agent-1/model-a, at: 2026-06-01T00:00:00Z }\n\
             verified: { by: \"human:reviewer-1\", at: 2026-06-02T00:00:00Z }",
            "Reviewed revenue definition",
        ),
    );
    t.put(
        "Wiki/Machine.md",
        &page(
            "type: Metric\ngenerated: { by: agent-1/model-a, at: 2026-06-01T00:00:00Z }\n\
             verified:\n  - { by: \"human:reviewer-1\", at: 2026-05-01T00:00:00Z }\n  - { by: \"process:nightly\", at: 2026-06-03T00:00:00Z }",
            "Nightly checked margin",
        ),
    );
    t.put("Wiki/Plain.md", &page("type: Playbook\nstale_after: 2999-01-01", "Unreviewed playbook"));
    t.put("Wiki/Stale.md", &page("type: Playbook\nstale_after: 2020-01-01", "Old freshness alert steps"));
    t.put(
        "Wiki/Old.md",
        &page("type: Playbook\nstatus: deprecated\nsuperseded_by: /Wiki/Plain.md", "Retired runbook"),
    );
    t.put("Wiki/Legacy.md", &page("type: assessment\nstatus: current", "Legacy status page"));
    t.put("Wiki/NoType.md", &page("title: untyped", "Untyped page"));

    let r = t.ok(&a, "vault_read", json!({"path": "Wiki/Human.md"})).await;
    assert_eq!(r["locked"], true);
    assert_eq!(r["okf"]["type"], "Metric");
    assert_eq!(r["okf"]["trust_tier"], "human-reviewed");
    assert_eq!(r["okf"]["trust_source"], "frontmatter");
    let r = t.ok(&a, "vault_read", json!({"path": "Wiki/NoType.md"})).await;
    assert!(r.get("okf").is_none(), "a note without a type is not an OKF concept");

    let r = t.ok(&a, "vault_to_memory_ingest", json!({"subdirs": ["Wiki"]})).await;
    assert_eq!(r["ingested_count"], 7);

    let hits = t.ok(&a, "memory_search", json!({"query": "zephyrprobe", "limit": 20})).await;
    let results = hits["results"].as_array().unwrap();
    assert_eq!(results.len(), 7, "{hits}");
    let by_title = |title: &str| -> Value {
        results.iter().find(|r| r["title"] == title).cloned().unwrap_or_else(|| panic!("{title} missing"))
    };
    assert_eq!(by_title("Human")["okf"]["trust_tier"], "human-reviewed");
    assert_eq!(by_title("Machine")["okf"]["trust_tier"], "machine-confirmed");
    assert_eq!(by_title("Machine")["okf"]["verified_before_last_change"], 1);
    assert_eq!(by_title("Plain")["okf"]["trust_tier"], "unverified");
    assert_eq!(by_title("Plain")["okf"]["stale"], false);
    assert_eq!(by_title("Stale")["okf"]["stale"], true);
    assert_eq!(by_title("Stale")["explanation"]["okf_multiplier"], 0.8);
    assert!(by_title("Stale")["explanation"]["why"].to_string().contains("okf_stale"));
    let old = by_title("Old");
    assert_eq!(old["okf"]["status"], "deprecated");
    assert_eq!(old["okf"]["current"], false);
    assert_eq!(old["explanation"]["okf_multiplier"], 0.5);
    assert!(old["explanation"]["why"].to_string().contains("okf_retired"));
    assert_eq!(by_title("Legacy")["okf"]["status"], "stable");
    assert_eq!(by_title("Legacy")["okf"]["status_raw"], "current");
    assert!(by_title("NoType").get("okf").is_none());
    // A declared human review never raises a note: its multiplier is absent or 1.
    assert_eq!(by_title("Human")["explanation"]["okf_multiplier"], 1.0);

    // The copy keeps the page's front matter verbatim: unknown keys and the lock.
    let id = by_title("Human")["id"].as_str().unwrap().to_string();
    let got = t.ok(&a, "memory_get", json!({"id": id})).await;
    let content = got["content"].as_str().unwrap();
    assert!(content.contains("x-ua-owner: builder-1") && content.contains("locked: true"), "{content}");
    assert_eq!(got["okf"]["trust_tier"], "human-reviewed");

    let pack = t.ok(&a, "context_pack", json!({"query": "zephyrprobe", "budget": 20000})).await;
    let items = pack["items"].as_array().unwrap();
    let titles: Vec<&str> = items.iter().filter_map(|i| i["title"].as_str()).collect();
    assert!(!titles.contains(&"Old"), "a retired concept is not packed: {titles:?}");
    assert!(titles.contains(&"Stale"), "a stale concept stays, flagged: {titles:?}");
    let retired = pack["okf_retired"].as_array().unwrap();
    assert_eq!(retired.len(), 1);
    assert_eq!(retired[0]["title"], "Old");
    assert_eq!(retired[0]["superseded_by"], "/Wiki/Plain.md");
    let stale = items.iter().find(|i| i["title"] == "Stale").unwrap();
    assert_eq!(stale["okf"]["stale"], true);
}

#[tokio::test]
async fn vault_write_and_move_index_links_to_and_vault_query_reads_the_index() {
    let t = T::new();
    let a = agent("builder-1");
    let op = human();

    // Write `Rust.md` and `Ownership.md` BEFORE `Cargo.md` to prove forward-reference backfill.
    t.ok(
        &a,
        "vault_write",
        json!({"path": "Wiki/Rust.md", "content": "# Rust language\nRust is fast. See [[Cargo]].\n"}),
    )
    .await;
    t.ok(
        &a,
        "vault_write",
        json!({"path": "Wiki/Ownership.md", "content": "# Ownership\nA rust idea. See [[Cargo]] and [[Rust]].\n"}),
    )
    .await;
    t.ok(&a, "vault_write", json!({"path": "Wiki/Cargo.md", "content": "# Cargo\nThe build tool.\n"})).await;
    t.ok(&a, "vault_write", json!({"path": "Wiki/Island.md", "content": "# Island\nUnrelated text.\n"}))
        .await;

    // Verify `vault_note` nodes and `links_to` edges are indexed in the graph store.
    let cargo_node =
        t.ok(&a, "graph_node_get", json!({"kind": "vault_note", "external_id": "Wiki/Cargo.md"})).await;
    assert_eq!(cargo_node["node"]["kind"], "vault_note");
    assert_eq!(cargo_node["node"]["display_label"], "Cargo");

    let nbs = t
        .ok(
            &a,
            "graph_neighbors",
            json!({
                "kind": "vault_note",
                "external_id": "Wiki/Cargo.md",
                "direction": "in",
                "edge_kinds": ["links_to"],
                "node_kinds": ["vault_note"]
            }),
        )
        .await;
    assert_eq!(nbs["neighbors"].as_array().unwrap().len(), 2, "expected 2 incoming links_to: {nbs}");

    // `vault_query` walks the indexed links (`graph.source == "graph"`).
    let q = t.ok(&a, "vault_query", json!({"query": "rust"})).await;
    assert_eq!(q["graph"]["source"], "graph", "{q}");
    assert_eq!(q["graph"]["notes"], 4);
    assert_eq!(q["graph"]["edges"], 3);
    assert_eq!(q["graph"]["seeds"], 2);
    let paths: Vec<&str> =
        q["results"].as_array().unwrap().iter().map(|r| r["path"].as_str().unwrap()).collect();
    assert_eq!(paths, ["Wiki/Rust.md", "Wiki/Ownership.md", "Wiki/Cargo.md"]);
    let cargo = &q["results"][2];
    assert_eq!(cargo["lexical"], 0.0);
    assert!(cargo["pagerank"].as_f64().unwrap() > 0.0);
    assert_eq!(cargo["links_in"], 2);

    // Removing a wikilink retracts (closes with `valid_to`), never deletes, the old `links_to` edge.
    t.ok(
        &a,
        "vault_write",
        json!({"path": "Wiki/Rust.md", "content": "# Rust language\nRust is fast without links.\n"}),
    )
    .await;
    let nbs_after = t
        .ok(
            &a,
            "graph_neighbors",
            json!({
                "kind": "vault_note",
                "external_id": "Wiki/Cargo.md",
                "direction": "in",
                "edge_kinds": ["links_to"],
                "node_kinds": ["vault_note"]
            }),
        )
        .await;
    assert_eq!(nbs_after["neighbors"].as_array().unwrap().len(), 1);
    let closed_count: i64 = t
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM graph_edges WHERE kind = 'links_to' AND valid_to IS NOT NULL",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(closed_count, 1, "retracted links_to edge must remain in history");

    // Moving a note archives the old `vault_note` node and indexes the destination.
    t.ok(&op, "vault_move", json!({"source": "Wiki/Cargo.md", "destination": "Wiki/CargoRenamed.md"})).await;
    let old_err =
        t.err(&a, "graph_node_get", json!({"kind": "vault_note", "external_id": "Wiki/Cargo.md"})).await;
    assert_eq!(old_err.code(), "not_found");
    let moved_node = t
        .ok(&a, "graph_node_get", json!({"kind": "vault_note", "external_id": "Wiki/CargoRenamed.md"}))
        .await;
    assert_eq!(moved_node["node"]["kind"], "vault_note");
}

#[tokio::test]
async fn sync_vault_graph_enforces_3119_failsafe_and_ledgers_forced_override() {
    let t = T::new();
    let op = human();

    let mut hub_body = String::from("# Hub\n");
    for i in 0..12 {
        t.put(&format!("Wiki/Leaf{i}.md"), &format!("# Leaf {i}\nBody {i}.\n"));
        hub_body.push_str(&format!("- [[Leaf{i}]]\n"));
    }
    t.put("Wiki/Hub.md", &hub_body);

    // First full sync indexes all 13 notes and 12 `links_to` edges.
    let first = ua_tools::families::vault::graph_index::sync_vault_for_hub(&t.hub, &op, false).unwrap();
    assert_eq!(first.notes_seen, 13);
    assert_eq!(first.nodes_created, 13);
    assert_eq!(first.edges_created, 12);
    assert!(!first.forced);

    // Second sync with unchanged disk is strictly idempotent.
    let second = ua_tools::families::vault::graph_index::sync_vault_for_hub(&t.hub, &op, false).unwrap();
    assert_eq!(second.nodes_created, 0);
    assert_eq!(second.nodes_updated, 0);
    assert_eq!(second.edges_created, 0);
    assert_eq!(second.edges_retracted, 0);

    // Clearing Hub's links would close 12 of 12 (100% > 10 and > 75%): refused without force!
    t.put("Wiki/Hub.md", "# Hub\nAll links removed.\n");
    let err = ua_tools::families::vault::graph_index::sync_vault_for_hub(&t.hub, &op, false).unwrap_err();
    assert_eq!(err.reason_code(), Some("ingest_failsafe_triggered"));
    let still_live: i64 = t
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM graph_edges WHERE kind = 'links_to' AND valid_to IS NULL",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(still_live, 12, "refused sync must leave all live edges intact");

    // Passing force=true overrides the fail-safe, retracts all 12 edges, and records the override event.
    let forced = ua_tools::families::vault::graph_index::sync_vault_for_hub(&t.hub, &op, true).unwrap();
    assert!(forced.forced);
    assert_eq!(forced.edges_retracted, 12);
    let override_events: i64 = t
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.vault.graph_sync_forced'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(override_events, 1, "forced fail-safe override must be ledgered");
}

#[tokio::test]
async fn vault_query_falls_back_on_external_disk_drift_and_scopes_subdirectory_queries() {
    let t = T::new();
    let a = agent("builder-1");
    let op = human();

    // Index a 2-directory vault through `vault_write` so both subtrees are indexed.
    t.ok(
        &a,
        "vault_write",
        json!({"path": "Wiki/Sub/Alpha.md", "content": "# Alpha\nQuartz query term. See [[Beta]] and [[Outside]].\n"}),
    )
    .await;
    t.ok(&a, "vault_write", json!({"path": "Wiki/Sub/Beta.md", "content": "# Beta\nLocal peer note.\n"}))
        .await;
    t.ok(
        &a,
        "vault_write",
        json!({"path": "Wiki/Outside.md", "content": "# Outside\nExternal neighbor linked from Alpha.\n"}),
    )
    .await;

    // 1. Vault-root query uses the fresh graph index (`graph.source == "graph"`).
    let root_q = t.ok(&a, "vault_query", json!({"query": "quartz"})).await;
    assert_eq!(root_q["graph"]["source"], "graph", "{root_q}");
    assert_eq!(root_q["graph"]["notes"], 3);
    assert_eq!(root_q["graph"]["edges"], 2);
    let root_paths: Vec<&str> =
        root_q["results"].as_array().unwrap().iter().map(|r| r["path"].as_str().unwrap()).collect();
    assert!(root_paths.contains(&"Wiki/Sub/Beta.md"));
    assert!(root_paths.contains(&"Wiki/Outside.md"));

    // 2. Subdirectory query (`path: "Wiki/Sub"`) falls back to subtree disk walk so
    //    `graph.notes`, `graph.edges`, and `links_out` never leak out-of-subtree notes.
    let sub_q = t.ok(&a, "vault_query", json!({"query": "quartz", "path": "Wiki/Sub"})).await;
    assert!(sub_q["graph"].get("source").is_none(), "subtree query must use disk walk: {sub_q}");
    assert_eq!(sub_q["graph"]["notes"], 2, "subtree must count only Wiki/Sub notes: {sub_q}");
    assert_eq!(sub_q["graph"]["edges"], 1, "subtree must count only Wiki/Sub internal edges: {sub_q}");
    let sub_paths: Vec<&str> =
        sub_q["results"].as_array().unwrap().iter().map(|r| r["path"].as_str().unwrap()).collect();
    assert_eq!(sub_paths, ["Wiki/Sub/Alpha.md", "Wiki/Sub/Beta.md"]);
    assert_eq!(sub_q["results"][0]["links_out"], 1, "Alpha -> Outside must not count inside Wiki/Sub");

    // 3. External disk edit (outside hub) removing [[Beta]] from Alpha.md:
    //    `vault_query` detects `content_sha256` drift and falls back to disk walk immediately.
    t.put("Wiki/Sub/Alpha.md", "# Alpha\nQuartz query term. See [[Outside]].\n");
    let after_edit = t.ok(&a, "vault_query", json!({"query": "quartz"})).await;
    assert!(
        after_edit["graph"].get("source").is_none(),
        "external disk edit must invalidate graph index fallback: {after_edit}"
    );
    assert_eq!(after_edit["graph"]["edges"], 1);
    let edit_paths: Vec<&str> =
        after_edit["results"].as_array().unwrap().iter().map(|r| r["path"].as_str().unwrap()).collect();
    assert_eq!(edit_paths, ["Wiki/Sub/Alpha.md", "Wiki/Outside.md"]);

    // Re-syncing restores indexed reads.
    ua_tools::families::vault::graph_index::sync_vault_for_hub(&t.hub, &op, false).unwrap();
    let resynced = t.ok(&a, "vault_query", json!({"query": "quartz"})).await;
    assert_eq!(resynced["graph"]["source"], "graph", "{resynced}");
    assert_eq!(resynced["graph"]["edges"], 1);

    // 4. External file deletion on disk (outside hub) removing Wiki/Outside.md:
    //    `vault_query` detects the extra live `vault_note` node and falls back to disk walk.
    std::fs::remove_file(t.root.join("Wiki/Outside.md")).unwrap();
    let after_delete = t.ok(&a, "vault_query", json!({"query": "quartz"})).await;
    assert!(
        after_delete["graph"].get("source").is_none(),
        "external file delete must invalidate graph index fallback: {after_delete}"
    );
    assert_eq!(after_delete["graph"]["notes"], 2);
    assert_eq!(after_delete["graph"]["edges"], 0);
    let del_paths: Vec<&str> =
        after_delete["results"].as_array().unwrap().iter().map(|r| r["path"].as_str().unwrap()).collect();
    assert_eq!(del_paths, ["Wiki/Sub/Alpha.md"]);
}

/// Only the links the vault sync mirrored are walked, so an edge a caller
/// asserted between two notes does not make the index disagree with the disk.
#[tokio::test]
async fn vault_query_ignores_asserted_links_to_edges() {
    let t = T::new();
    let a = agent("builder-1");
    for (path, text) in [
        ("Wiki/Rust.md", "# Rust\nSee [[Cargo]].\n"),
        ("Wiki/Cargo.md", "# Cargo\nThe build tool.\n"),
        ("Wiki/Island.md", "# Island\nUnrelated text.\n"),
    ] {
        t.ok(&a, "vault_write", json!({"path": path, "content": text})).await;
    }
    let mut ids = Vec::new();
    for path in ["Wiki/Rust.md", "Wiki/Island.md"] {
        let n = t.ok(&a, "graph_node_get", json!({"kind": "vault_note", "external_id": path})).await;
        ids.push(n["node"]["id"].clone());
    }
    t.ok(&a, "graph_edge_assert", json!({"src_id": ids[0], "dst_id": ids[1], "kind": "links_to"})).await;

    let q = t.ok(&a, "vault_query", json!({"query": "rust"})).await;
    // Every note is below Wiki/, and a query below the root walks the disk.
    let disk = t.ok(&a, "vault_query", json!({"query": "rust", "path": "Wiki"})).await;
    assert_eq!(q["graph"]["source"], "graph", "{q}");
    assert!(disk["graph"].get("source").is_none(), "{disk}");
    assert_eq!(q["graph"]["edges"], 1, "{q}");
    assert_eq!(q["results"], disk["results"]);
}

/// A strong lexical hit can rank below the first 50 notes by PageRank alone.
/// It still reports the links it has.
#[tokio::test]
async fn vault_query_reports_link_counts_of_a_hit_with_low_pagerank() {
    let t = T::new();
    let a = agent("builder-1");
    // Each strong note gives its PageRank away to a hub, which spreads it over
    // its leaves.
    for s in ["A", "B"] {
        t.put(
            &format!("Wiki/Strong{s}.md"),
            &format!("# Quartz\n{}\nSee [[Hub{s}]].\n", "quartz ".repeat(10)),
        );
        let leaves: String = (0..50).map(|i| format!("[[Leaf{s}{i}]]\n")).collect();
        t.put(&format!("Wiki/Hub{s}.md"), &format!("# Hub\n{leaves}"));
        for i in 0..50 {
            t.put(&format!("Wiki/Leaf{s}{i}.md"), "# Leaf\n");
        }
    }
    // Weak hits in linked pairs keep all of theirs.
    for i in 0..60 {
        t.put(&format!("Wiki/Weak{i:02}.md"), &format!("# Weak\nquartz [[Weak{:02}]]\n", i ^ 1));
    }
    ua_tools::families::vault::graph_index::sync_vault_for_hub(&t.hub, &human(), false).unwrap();

    let q = t.ok(&a, "vault_query", json!({"query": "quartz"})).await;
    let disk = t.ok(&a, "vault_query", json!({"query": "quartz", "path": "Wiki"})).await;
    assert_eq!(q["graph"]["source"], "graph", "{}", q["graph"]);
    for path in ["Wiki/StrongA.md", "Wiki/StrongB.md"] {
        let strong = q["results"].as_array().unwrap().iter().find(|r| r["path"] == path).unwrap();
        assert_eq!(strong["links_out"], 1, "{strong}");
        assert!(strong["pagerank"].as_f64().unwrap() > 0.0, "{strong}");
    }
    assert_eq!(q["results"], disk["results"]);
}

//! `ua kg bench` on the checked-in fixture is a CI gate: the same bytes twice,
//! every floor in `bench/kg/floor.json` met, and no leak.

use serde_json::json;
#[path = "../bench/kg/harness.rs"]
mod kg_bench;

use kg_bench::{Fixture, Options};

fn strip_live_latency_timings(report: &serde_json::Value) -> serde_json::Value {
    let mut normalized = report.clone();
    if let Some(lat) = normalized.pointer_mut("/sections/latency").and_then(serde_json::Value::as_object_mut)
    {
        for key in ["p50_ms", "p95_ms", "max_ms"] {
            if lat.contains_key(key) {
                lat.insert(key.into(), json!(0.0));
            }
        }
    }
    if let Some(checks) = normalized.pointer_mut("/floor/checks").and_then(serde_json::Value::as_array_mut) {
        for check in checks {
            if check.get("metric") == Some(&json!("latency.p95_ms")) {
                check["value"] = json!(0.0);
            }
        }
    }
    normalized
}

#[tokio::test]
async fn fixture_bench_is_deterministic_and_meets_its_floor() {
    let a = kg_bench::run(Options::default()).await.unwrap();
    let b = kg_bench::run(Options::default()).await.unwrap();
    let (ja, jb) = (
        serde_json::to_string_pretty(&strip_live_latency_timings(&a)).unwrap(),
        serde_json::to_string_pretty(&strip_live_latency_timings(&b)).unwrap(),
    );
    assert_eq!(ja, jb, "kg bench deterministic report changed between runs");
    assert_eq!(
        kg_bench::table(&strip_live_latency_timings(&a)),
        kg_bench::table(&strip_live_latency_timings(&b))
    );
    let raw_a = serde_json::to_string_pretty(&a).unwrap();
    assert_eq!(a["floor"]["ok"], json!(true), "{raw_a}");
    assert_eq!(a["sections"]["leaks"]["failures"], json!(0), "{raw_a}");
    assert!(a["sections"]["leaks"]["checks"].as_u64().unwrap() >= 90, "{raw_a}");
    assert!(a["sections"]["multi_hop"]["recall_at_10"].as_f64().unwrap() >= 0.80, "{raw_a}");
    assert!(a["sections"]["multi_hop"]["cited_path_rate"].as_f64().unwrap() >= 0.80, "{raw_a}");
    let tq = &a["sections"]["temporal_qa"];
    assert_eq!(tq["status"], json!("ok"), "{raw_a}");
    assert_eq!(tq["failed"], json!([]), "{raw_a}");
    assert_eq!(tq["total"], a["fixture"]["questions"], "{raw_a}");
    assert_eq!(tq["correct"], tq["total"], "{raw_a}");
    assert_eq!(tq["accuracy"], json!(1.0), "{raw_a}");
    assert_eq!(tq["by_kind"]["world_at"]["accuracy"], json!(1.0), "{raw_a}");
    assert_eq!(tq["by_kind"]["as_of"]["accuracy"], json!(1.0), "{raw_a}");
    let lat = &a["sections"]["latency"];
    assert_eq!(lat["status"], json!("ok"), "{raw_a}");
    assert_eq!(lat["corpus"], json!("fixture"), "{raw_a}");
    assert_eq!(lat["queries"], json!(25), "{raw_a}");
    let p95 = lat["p95_ms"].as_f64().unwrap();
    assert!((0.0..=150.0).contains(&p95), "fixture p95_ms={p95}: {raw_a}");
    assert_eq!(a["sections"]["extraction"]["status"], json!("not_built"), "{raw_a}");
}

#[test]
fn fixtures_that_contradict_themselves_are_refused() {
    Fixture::builtin().unwrap();
    let bad = |text: &str| Fixture::parse(text).unwrap_err().to_string();
    let actors = r#""actors": [{ "label": "a", "org": "default" }, { "label": "b", "org": "org-b" }]"#;
    let mentions = r#"[{ "id": "m1", "actor": "a", "category": "c", "class": "Project", "label": "x", "truth": "t1" }, { "id": "m2", "actor": "a", "category": "c", "class": "Project", "label": "y", "truth": "t2" }]"#;
    let m = |id: &str, actor: &str, truth: &str| {
        format!(
            r#"{{ "id": "{id}", "actor": "{actor}", "category": "c", "class": "Thing", "label": "x", "truth": "{truth}" }}"#
        )
    };
    let doc = |mentions: Vec<String>| {
        format!(r#"{{ "version": 1, "description": "", {actors}, "mentions": [{}] }}"#, mentions.join(","))
    };
    assert!(bad(&doc(vec![m("m1", "a", "t"), m("m1", "a", "t")])).contains("twice"));
    assert!(bad(&doc(vec![m("m1", "nobody", "t")])).contains("unknown actor"));
    assert!(bad(&doc(vec![m("m1", "a", "t"), m("m2", "b", "t")])).contains("spans organizations"));
    assert!(bad(r#"{ "version": 2, "description": "", "actors": [], "mentions": [] }"#).contains("version"));
    assert!(
        bad(&format!(r#"{{ "version": 1, "description": "", {actors}, "mentions": [], "extra": [] }}"#))
            .contains("extra")
    );

    let facts_doc = |facts: &str, questions: &str| {
        format!(
            r#"{{ "version": 1, "description": "", {actors}, "mentions": {mentions}, "temporal_facts": [{facts}], "questions": [{questions}] }}"#
        )
    };
    let fact = |id: &str, actor: &str, subject: &str, predicate: &str, tail: &str| {
        format!(
            r#"{{ "id": "{id}", "actor": "{actor}", "subject": "{subject}", "predicate": "{predicate}"{tail} }}"#
        )
    };
    let lit = |id: &str, tail: &str| {
        fact(id, "operator", "m1", "started_on", &format!(r#", "literal": "2026-01-01"{tail}"#))
    };
    assert!(bad(&facts_doc(&format!("{},{}", lit("f1", ""), lit("f1", "")), "")).contains("twice"));
    assert!(
        bad(&facts_doc(&fact("f1", "nobody", "m1", "started_on", r#", "literal": "2026-01-01""#), ""))
            .contains("unknown actor")
    );
    assert!(
        bad(&facts_doc(&fact("f1", "operator", "missing", "started_on", r#", "literal": "2026-01-01""#), ""))
            .contains("unknown subject")
    );
    assert!(
        bad(&facts_doc(&fact("f1", "operator", "m1", "no_such", r#", "literal": "2026-01-01""#), ""))
            .contains("unknown predicate")
    );
    assert!(
        bad(&facts_doc(&fact("f1", "operator", "m1", "works_on", r#", "object": "missing""#), ""))
            .contains("unknown object")
    );
    assert!(
        bad(&facts_doc(&fact("f1", "operator", "m1", "started_on", r#", "object": "m2""#), ""))
            .contains("literal predicate")
    );

    let question = |kind: &str, expect: &str| {
        format!(
            r#"{{ "id": "q1", "kind": "{kind}", "reader": "a", "at": "2026-01-01T00:00:00Z", "subject": "m1", "predicate": "started_on", "expect": [{expect}] }}"#
        )
    };
    let valid_fact = lit("f1", "");
    assert!(bad(&facts_doc(&valid_fact, &question("world_at", r#""missing""#))).contains("unknown fact"));
    assert!(bad(&facts_doc(&valid_fact, &question("other", r#""f1""#))).contains("kind"));
    assert!(
        bad(&facts_doc(
            &valid_fact,
            r#"{ "id": "q1", "kind": "as_of", "reader": "a", "subject": "m1", "predicate": "started_on", "expect": ["f1"] }"#
        ))
        .contains("as_of")
    );
}

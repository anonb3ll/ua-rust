//! `ua kg bench` on the checked-in fixture is a CI gate: the same bytes twice,
//! every floor in `bench/kg/floor.json` met, and no leak.

use serde_json::json;
#[path = "../bench/kg/harness.rs"]
mod kg_bench;

use kg_bench::{Fixture, Options};

#[tokio::test]
async fn fixture_bench_is_deterministic_and_meets_its_floor() {
    let a = kg_bench::run(Options::default()).await.unwrap();
    let b = kg_bench::run(Options::default()).await.unwrap();
    let (ja, jb) = (serde_json::to_string_pretty(&a).unwrap(), serde_json::to_string_pretty(&b).unwrap());
    assert_eq!(ja, jb, "kg bench report changed between runs");
    assert_eq!(kg_bench::table(&a), kg_bench::table(&b));
    assert_eq!(a["floor"]["ok"], json!(true), "{ja}");
    assert_eq!(a["sections"]["leaks"]["failures"], json!(0), "{ja}");
    assert!(a["sections"]["leaks"]["checks"].as_u64().unwrap() >= 90, "{ja}");
    assert!(a["sections"]["multi_hop"]["recall_at_10"].as_f64().unwrap() >= 0.80, "{ja}");
    assert!(a["sections"]["multi_hop"]["cited_path_rate"].as_f64().unwrap() >= 0.80, "{ja}");
    for section in ["temporal_qa", "extraction", "latency"] {
        assert_eq!(a["sections"][section]["status"], json!("not_built"), "{section}");
    }
}

#[test]
fn fixtures_that_contradict_themselves_are_refused() {
    Fixture::builtin().unwrap();
    let bad = |text: &str| Fixture::parse(text).unwrap_err().to_string();
    let actors = r#""actors": [{ "label": "a", "org": "default" }, { "label": "b", "org": "org-b" }]"#;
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
        bad(r#"{ "version": 1, "description": "", "actors": [], "mentions": [], "unknown_field": [] }"#)
            .contains("unknown_field")
    );
}

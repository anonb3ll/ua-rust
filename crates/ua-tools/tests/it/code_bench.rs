//! `ua code bench` on the checked-in fixture is a CI gate: every floor in
//! `bench/code/floor.json` holds in every language.
#![cfg(feature = "code-intel")]

#[path = "../../bench/code/harness.rs"]
mod code_bench;

#[tokio::test]
async fn the_fixture_meets_its_floor_in_every_language() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("bench/code");
    let r = code_bench::run(code_bench::Options {
        workspace: dir.join("fixture"),
        labels: dir.join("labels.json"),
        floor: Some(dir.join("floor.json")),
        contracts: Some(dir.join("contracts.json")),
    })
    .await
    .unwrap();
    println!("{}", code_bench::table(&r));
    let shown = serde_json::to_string_pretty(&r).unwrap();
    assert_eq!(r["floor"]["ok"], true, "{}\n{shown}", code_bench::table(&r));
    for section in [&r["languages"], &r["contracts"]["languages"]] {
        assert_eq!(section.as_object().unwrap().len(), 4, "{shown}");
    }
}

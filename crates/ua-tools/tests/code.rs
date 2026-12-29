//! Code family: symbol indexing on fixture sources, repository maps, images,
//! formatting, dev-server detection and docsets, through the registry.
//! The symbol tests need the `code-intel` feature (tree-sitter).

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

const RUST_SRC: &str = r#"//! Crate docs.

/// A friendly greeter.
#[derive(Debug, Clone)]
pub struct Greeter {
    name: String,
}

/// Ways to say hello.
pub enum Mood { Happy, Grumpy }

pub trait Speak {
    /// Say something.
    fn speak(&self) -> String;
}

impl Greeter {
    /// Build a greeter.
    pub fn new(name: &str) -> Self {
        Greeter { name: name.to_string() }
    }

    pub fn greet(&self, other: &str) -> String {
        format!("hello {other}")
    }
}

/// Top-level helper that returns a Greeter.
pub fn make_greeter() -> Greeter {
    fn inner_not_indexed() {}
    Greeter::new("x")
}

mod nested {
    pub fn deep_function() {}
}
"#;

const PY_SRC: &str = r#""""Module docstring."""
import functools


class Inventory:
    """Track items in stock.

    More detail here.
    """

    def __init__(self, items, *, strict=False):
        self.items = items

    @functools.cache
    def count(self, name: str) -> int:
        """Count one item."""
        return 0


def load_inventory(path, **kwargs):
    '''Load from disk.'''
    def nested():
        pass
    return Inventory([])
"#;

const TS_SRC: &str = r#"/** Shapes we can draw. */
export interface Shape {
  area(): number;
}

export type Point = { x: number; y: number };

/** A circle. */
export class Circle implements Shape {
  constructor(private r: number) {}
  /** Area of the circle. */
  area(): number {
    return Math.PI * this.r * this.r;
  }
}

export function makeCircle(r: number): Circle {
  return new Circle(r);
}

export const double = (n: number): number => n * 2;

enum Color { Red, Green }
"#;

const JS_SRC: &str = r#"// helpers
function plain(a, b) { return a + b; }

const arrow = (x) => x + 1;

class Widget {
  render() { return "<div/>"; }
}

module.exports = { plain, arrow, Widget };
"#;

const GO_SRC: &str = r#"package main

// Server holds state.
type Server struct {
	port int
}

// Handler serves requests.
type Handler interface {
	Serve() error
}

// Start runs the server.
func (s *Server) Start(addr string) error {
	return nil
}

// main is the entry point.
func main() {
}
"#;

const PNG_3X5: &[u8] = &[
    0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', 0, 0, 0, 13, b'I', b'H', b'D', b'R', 0, 0, 0, 3, 0, 0,
    0, 5, 8, 6, 0, 0, 0,
];

struct Env {
    _home: tempfile::TempDir,
    _ws: tempfile::TempDir,
    _docs: tempfile::TempDir,
    ws: PathBuf,
    docs: PathBuf,
    hub: Hub,
    reg: Registry,
}

fn write(root: &Path, rel: &str, content: impl AsRef<[u8]>) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

fn setup_with(tweak: impl FnOnce(&mut Config, &Path)) -> Env {
    let home = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    let docs_dir = tempfile::tempdir().unwrap();
    let ws = ws_dir.path().canonicalize().unwrap();
    let docs = docs_dir.path().canonicalize().unwrap();
    write(&ws, "src/lib.rs", RUST_SRC);
    write(&ws, "app/inventory.py", PY_SRC);
    write(&ws, "web/shapes.ts", TS_SRC);
    write(&ws, "web/widget.js", JS_SRC);
    write(&ws, "cmd/main.go", GO_SRC);
    write(&ws, "node_modules/dep/index.js", "function vendored() {}");
    write(&ws, "target/debug/build.rs", "fn generated() {}");
    write(&ws, "README.md", "# readme");
    let mut cfg = Config::for_home(home.path());
    cfg.workspace = Some(ws.clone());
    cfg.human_identities = vec!["operator".into()];
    tweak(&mut cfg, &docs);
    let hub = Hub::in_memory(cfg).unwrap();
    Env { _home: home, _ws: ws_dir, _docs: docs_dir, ws, docs, hub, reg: builtin_registry() }
}

fn setup() -> Env {
    setup_with(|_, _| {})
}

fn agent(label: &str, profile: Profile) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile,
        enforce_profile: true,
        session_key: Some("s1".into()),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

impl Env {
    async fn call(&self, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, &agent("builder-1", Profile::Developer), tool, args).await
    }

    async fn ok(&self, tool: &str, args: Value) -> Value {
        self.call(tool, args.clone()).await.unwrap_or_else(|e| panic!("{tool} {args}: {e}"))
    }

    #[cfg(feature = "code-intel")]
    async fn symbols(&self, file: &str) -> Vec<Value> {
        self.ok("fs_list_symbols", json!({ "file_path": file })).await["symbols"].as_array().unwrap().clone()
    }
}

#[cfg(feature = "code-intel")]
fn find<'a>(syms: &'a [Value], name: &str) -> &'a Value {
    syms.iter().find(|s| s["name"] == name).unwrap_or_else(|| panic!("no symbol {name} in {syms:?}"))
}

fn reason(e: &UaError) -> String {
    match e {
        UaError::Denied { reason_code, .. } => reason_code.clone(),
        other => other.code().to_string(),
    }
}

/// The symbol tools read beneath the workspace root from the opened
/// descriptor. A leaf that is a FIFO or a symlink when the read happens is
/// refused: a FIFO swapped in after the check does not block the read (which
/// holds a database read connection), and a link swapped in is not followed
/// out of the root. Without a hook between check and read, the swap is
/// raced: a thread keeps replacing `src/swap.rs` (by atomic rename) with a
/// regular file, a FIFO and a link to an outside file, while the tools run.
/// Every call must return in time and none may surface the outside symbol.
#[cfg(all(feature = "code-intel", unix))]
#[tokio::test]
async fn symbol_reads_refuse_a_fifo_or_link_swapped_in() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    let env = setup();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().canonicalize().unwrap().join("secret.rs");
    std::fs::write(&secret, "pub fn outside_secret_fn() {}\n").unwrap();
    let src = env.ws.join("src");
    std::fs::write(src.join("swap.rs"), "pub fn inside_fn() {}\n").unwrap();

    // Direct, without a race: a FIFO or a dangling link at the leaf is refused, not read.
    let fifo = src.join("pipe.rs");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status().is_ok_and(|s| s.success());
    if made {
        let r = tokio::time::timeout(
            Duration::from_secs(10),
            env.call("fs_list_symbols", json!({ "file_path": "src/pipe.rs" })),
        )
        .await
        .expect("fs_list_symbols must not block on a FIFO");
        assert!(r.is_err(), "{r:?}");
    }
    std::os::unix::fs::symlink(outside.path().join("missing.rs"), src.join("dangling.rs")).unwrap();
    let e = env.call("fs_list_symbols", json!({ "file_path": "src/dangling.rs" })).await.unwrap_err();
    assert_eq!(reason(&e), "outside_sandbox", "{e}");

    let stop = Arc::new(AtomicBool::new(false));
    let swapper = {
        let (stop, src, secret) = (stop.clone(), src.clone(), secret.clone());
        std::thread::spawn(move || {
            let (target, tmp) = (src.join("swap.rs"), src.join(".swap.tmp"));
            let mut i = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let _ = std::fs::remove_file(&tmp);
                let ok = match i % 3 {
                    0 => std::fs::write(&tmp, "pub fn inside_fn() {}\n").is_ok(),
                    1 => std::process::Command::new("mkfifo").arg(&tmp).status().is_ok_and(|s| s.success()),
                    _ => std::os::unix::fs::symlink(&secret, &tmp).is_ok(),
                };
                if ok {
                    let _ = std::fs::rename(&tmp, &target);
                }
                i += 1;
            }
        })
    };

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut calls = 0;
    while Instant::now() < deadline {
        for (tool, args) in [
            ("fs_list_symbols", json!({ "file_path": "src/swap.rs" })),
            ("fs_index_symbols", json!({ "path": "src" })),
            (
                "fs_query_ast",
                json!({
                    "language": "rust",
                    "query": "(function_item name: (identifier) @name)",
                    "path": "src"
                }),
            ),
        ] {
            let r = tokio::time::timeout(Duration::from_secs(10), env.call(tool, args))
                .await
                .unwrap_or_else(|_| panic!("{tool} blocked on a swapped-in FIFO"));
            if let Ok(v) = r {
                assert!(!v.to_string().contains("outside_secret_fn"), "{tool} read through a link: {v}");
            }
            calls += 1;
        }
    }
    stop.store(true, Ordering::Relaxed);
    swapper.join().unwrap();
    assert!(calls > 0);
    let found = env.ok("fs_search_symbols", json!({ "query": "outside_secret" })).await;
    assert!(!found.to_string().contains("outside_secret_fn"), "the index holds an outside symbol: {found}");
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn indexes_fixture_sources() {
    let env = setup();
    let out = env.ok("fs_index_symbols", json!({})).await;
    assert_eq!(out["files_indexed"], 5, "{out}");
    assert_eq!(out["degraded"], false);
    for lang in ["rust", "python", "typescript", "javascript", "go"] {
        assert_eq!(out["languages"][lang], 1, "{lang}: {out}");
    }
    let total = out["symbols_indexed"].as_u64().unwrap();
    let parts = ["classes", "functions", "methods"].iter().map(|k| out[k].as_u64().unwrap()).sum::<u64>();
    assert_eq!(total, parts);

    // Rust: structs, enums, traits, impl methods with their parent, doc comments past attributes.
    let rs = env.symbols("src/lib.rs").await;
    let greeter = find(&rs, "Greeter");
    assert_eq!(greeter["type"], "class");
    assert_eq!(greeter["kind"], "struct");
    assert_eq!(greeter["docstring"], "A friendly greeter.");
    assert_eq!(greeter["line_no"], 5);
    assert_eq!(find(&rs, "Mood")["kind"], "enum");
    assert_eq!(find(&rs, "Speak")["kind"], "trait");
    let speak = find(&rs, "speak");
    assert_eq!((speak["type"].as_str(), speak["parent"].as_str()), (Some("method"), Some("Speak")));
    let new = find(&rs, "new");
    assert_eq!(new["parent"], "Greeter");
    assert_eq!(new["signature"], "(name: &str) -> Self");
    assert_eq!(new["docstring"], "Build a greeter.");
    assert_eq!(find(&rs, "make_greeter")["type"], "function");
    assert_eq!(find(&rs, "deep_function")["type"], "function");
    assert!(rs.iter().all(|s| s["name"] != "inner_not_indexed"), "function bodies are not indexed");

    // Python: class docstring first line, decorated methods, nested defs skipped.
    let py = env.symbols("app/inventory.py").await;
    let inv = find(&py, "Inventory");
    assert_eq!(inv["docstring"], "Track items in stock.");
    let count = find(&py, "count");
    assert_eq!((count["type"].as_str(), count["parent"].as_str()), (Some("method"), Some("Inventory")));
    assert_eq!(count["docstring"], "Count one item.");
    assert_eq!(count["signature"], "(self, name: str) -> int");
    assert_eq!(find(&py, "load_inventory")["docstring"], "Load from disk.");
    assert!(py.iter().all(|s| s["name"] != "nested"));

    // TypeScript: interfaces, aliases, classes, exported functions, arrow functions, enums.
    let ts = env.symbols("web/shapes.ts").await;
    assert_eq!(find(&ts, "Shape")["kind"], "interface");
    assert_eq!(find(&ts, "Shape")["docstring"], "Shapes we can draw.");
    assert_eq!(find(&ts, "Point")["kind"], "type");
    assert_eq!(find(&ts, "Circle")["docstring"], "A circle.");
    let area: Vec<&Value> = ts.iter().filter(|s| s["name"] == "area").collect();
    assert!(area.iter().any(|s| s["parent"] == "Circle" && s["docstring"] == "Area of the circle."));
    assert_eq!(find(&ts, "makeCircle")["signature"], "(r: number): Circle");
    assert_eq!(find(&ts, "double")["type"], "function");
    assert_eq!(find(&ts, "Color")["kind"], "enum");

    let js = env.symbols("web/widget.js").await;
    assert_eq!(find(&js, "plain")["signature"], "(a, b)");
    assert_eq!(find(&js, "arrow")["type"], "function");
    assert_eq!(find(&js, "render")["parent"], "Widget");

    // Go: struct and interface types, receiver methods.
    let go = env.symbols("cmd/main.go").await;
    assert_eq!(find(&go, "Server")["kind"], "struct");
    assert_eq!(find(&go, "Server")["docstring"], "Server holds state.");
    assert_eq!(find(&go, "Handler")["kind"], "interface");
    let start = find(&go, "Start");
    assert_eq!((start["type"].as_str(), start["parent"].as_str()), (Some("method"), Some("Server")));
    assert_eq!(start["signature"], "(addr string) error");
    assert_eq!(find(&go, "main")["docstring"], "main is the entry point.");

    // Dependency and build trees were skipped.
    let vendored = env.ok("fs_search_symbols", json!({ "query": "vendored" })).await;
    assert_eq!(vendored["results"].as_array().unwrap().len(), 0);
    let generated = env.ok("fs_search_symbols", json!({ "query": "generated" })).await;
    assert_eq!(generated["results"].as_array().unwrap().len(), 0);

    // The index build is on the ledger.
    let human = Caller { kind: ActorKind::Human, ..agent("operator", Profile::Operator) };
    let events = env
        .reg
        .call(&env.hub, &human, "event_log_query", json!({ "channels": ["agent.code.indexed"] }))
        .await
        .unwrap();
    assert_eq!(events["count"], 1);
    assert_eq!(events["events"][0]["payload"]["files_indexed"], 5);
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn search_list_and_reindex() {
    let env = setup();
    env.ok("fs_index_symbols", json!({ "path": "." })).await;

    let res = env.ok("fs_search_symbols", json!({ "query": "greet" })).await;
    let names: Vec<&str> =
        res["results"].as_array().unwrap().iter().map(|r| r["name"].as_str().unwrap()).collect();
    assert_eq!(names[0], "greet", "exact match first: {names:?}");
    assert!(names.contains(&"Greeter") && names.contains(&"make_greeter"));
    assert_eq!(res["results"][0]["file_path"], "src/lib.rs");
    assert!(res.get("note").is_none());

    let sem = env.ok("fs_search_symbols", json!({ "query": "Circle", "semantic": true })).await;
    assert_eq!(sem["semantic"], false);
    assert!(sem["note"].as_str().unwrap().contains("lexical"));
    assert_eq!(sem["results"][0]["name"], "Circle");

    // LIKE wildcards in the query are literal.
    let none = env.ok("fs_search_symbols", json!({ "query": "%" })).await;
    assert_eq!(none["results"].as_array().unwrap().len(), 0);

    // An unindexed file is parsed on the fly.
    write(&env.ws, "extra/late.py", "def arrived_late():\n    pass\n");
    let late = env.ok("fs_list_symbols", json!({ "file_path": "extra/late.py" })).await;
    assert_eq!(late["source"], "parse");
    assert_eq!(late["symbols"][0]["name"], "arrived_late");
    let md = env.ok("fs_list_symbols", json!({ "file_path": "README.md" })).await;
    assert!(md["note"].as_str().unwrap().contains("no grammar"));

    // Re-indexing a subdirectory replaces only that subtree.
    write(&env.ws, "app/inventory.py", "def replaced():\n    pass\n");
    let sub = env.ok("fs_index_symbols", json!({ "path": "app" })).await;
    assert_eq!(sub["files_indexed"], 1);
    assert_eq!(sub["path"], "app");
    let py = env.symbols("app/inventory.py").await;
    assert_eq!(py.len(), 1);
    assert_eq!(py[0]["name"], "replaced");
    assert!(!env.symbols("src/lib.rs").await.is_empty(), "other files keep their symbols");

    // Paths stay inside the workspace.
    let err = env.call("fs_index_symbols", json!({ "path": "../" })).await.unwrap_err();
    assert_eq!(reason(&err), "outside_sandbox");
    let err =
        env.call("fs_list_symbols", json!({ "file_path": "node_modules/dep/index.js" })).await.unwrap_err();
    assert_eq!(reason(&err), "dependency_dir");
    let err = env.call("fs_index_symbols", json!({ "path": "nope" })).await.unwrap_err();
    assert_eq!(err.code(), "not_found");
}

/// Words only add rows: a query without a space answers as it always did.
#[cfg(feature = "code-intel")]
#[tokio::test]
async fn several_words_find_what_no_single_name_holds() {
    let env = setup();
    write(&env.ws, "app/late.py", "def inventory_loader():\n    \"\"\"Load the inventory.\"\"\"\n");
    env.ok("fs_index_symbols", json!({ "path": "." })).await;
    let names = |v: &Value| -> Vec<String> {
        v["results"].as_array().unwrap().iter().map(|r| r["name"].as_str().unwrap().into()).collect()
    };

    for one in ["greet", "load_inventory", "Greeter.new", " greet ", "nothing_like_it", "%"] {
        let res = env.ok("fs_search_symbols", json!({ "query": one })).await;
        assert!(res.get("words").is_none(), "{one}: {res}");
    }

    // Order of the words, case and plural do not matter.
    for query in ["inventory load", "Load Inventories Inventory", "loads  inventory"] {
        let res = env.ok("fs_search_symbols", json!({ "query": query })).await;
        let found = names(&res);
        assert!(found[..2].contains(&"load_inventory".to_string()), "{query}: {found:?}");
        assert_eq!(res["words"]["results"], found.len(), "{res}");
    }
    let res = env.ok("fs_search_symbols", json!({ "query": "make circle" })).await;
    assert_eq!(names(&res)[0], "makeCircle", "{res}");
    assert_eq!(res["words"]["searched"], json!(["make", "circle"]));
    // Documentation counts; one word of two does not.
    let res = env.ok("fs_search_symbols", json!({ "query": "helper returns" })).await;
    assert_eq!(names(&res), ["make_greeter"]);
    let res = env.ok("fs_search_symbols", json!({ "query": "circle nothing_like_it" })).await;
    assert_eq!((names(&res).len(), &res["words"]["results"]), (0, &json!(0)), "{res}");

    // The path still bounds the answer.
    let res = env.ok("fs_search_symbols", json!({ "query": "load inventory", "path": "src" })).await;
    assert_eq!(res["results"], json!([]), "{res}");
    let res = env.ok("fs_search_symbols", json!({ "query": "load inventory", "path": "app/late.py" })).await;
    assert_eq!(names(&res), ["inventory_loader"]);

    // At most 100 rows, and pages join up to the unpaged answer.
    let many: String = (0..130).map(|i| format!("def row_{i}_entry():\n    pass\n")).collect();
    write(&env.ws, "app/many.py", &many);
    env.ok("fs_index_symbols", json!({ "path": "app" })).await;
    let whole = env.ok("fs_search_symbols", json!({ "query": "entry row" })).await;
    assert_eq!((names(&whole).len(), &whole["words"]["results"]), (100, &json!(100)));
    let (mut joined, mut cursor) = (Vec::new(), Value::Null);
    loop {
        let args = json!({ "query": "entry row", "max_tokens": 1500, "cursor": cursor });
        let page = env.ok("fs_search_symbols", args).await;
        joined.extend(names(&page));
        cursor = page["next_cursor"].clone();
        if cursor.is_null() {
            break;
        }
    }
    assert_eq!(joined, names(&whole));
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn qualified_index_v2_qualifies_references_and_increments() {
    let env = setup();
    let first = env.ok("fs_index_symbols", json!({ "path": "." })).await;
    assert_eq!(first["files_indexed"], 5, "{first}");
    assert!(first["symbols_indexed"].as_u64().unwrap() > 10, "{first}");
    assert!(first["references_indexed"].as_u64().unwrap() > 10, "{first}");
    assert_eq!(first["files_unchanged"], 0, "{first}");
    assert_eq!(first["files_removed"], 0, "{first}");

    // Qualified names carry the module path and enclosing type.
    for (query, qualified, name) in [
        ("app.inventory.Inventory.count", "app.inventory.Inventory.count", "count"),
        ("main.Server.Start", "main.Server.Start", "Start"),
        ("web.shapes.Circle.area", "web.shapes.Circle.area", "area"),
        ("web.widget.Widget.render", "web.widget.Widget.render", "render"),
        ("Greeter.new", "Greeter.new", "new"),
    ] {
        let found = env.ok("fs_search_symbols", json!({ "query": query })).await;
        let top = &found["results"][0];
        assert_eq!(top["qualified_name"], qualified, "{query}: {found}");
        assert_eq!(top["name"], name, "{query}: {found}");
    }

    // Status reads the stored v2 records.
    let status = env.ok("fs_index_status", json!({ "path": "." })).await;
    assert_eq!(status["index_version"], 3, "{status}");
    assert_eq!(status["files_indexed"], 5, "{status}");
    assert_eq!(status["symbols_indexed"], first["symbols_indexed"], "{status}");
    assert_eq!(status["references_indexed"], first["references_indexed"], "{status}");
    assert_eq!(status["files_with_truncated_refs"], 0, "{status}");
    assert!(status["latest_indexed_at"].is_string(), "{status}");
    let latest_before = status["latest_indexed_at"].clone();

    // Reference candidates: first definition and first reference per file.
    let refs = env.ok("fs_reference_candidates", json!({ "symbol": "Greeter", "path": "src" })).await;
    let rows = refs["results"].as_array().unwrap();
    assert!(rows.len() >= 2, "{refs}");
    assert_eq!(rows[0]["file_path"], "src/lib.rs", "{refs}");
    assert_eq!(rows[0]["occurrence"], "definition", "{refs}");
    assert!(
        rows.iter().any(|r| r["occurrence"] == "reference" && r["line_no"].as_u64().unwrap() > 5),
        "{refs}"
    );
    assert_eq!(refs["semantic"], false, "{refs}");
    let empty = env.call("fs_reference_candidates", json!({ "symbol": "  " })).await.unwrap_err();
    assert_eq!(empty.code(), "invalid_argument");

    // Unchanged files are not rewritten or reparsed.
    let again = env.ok("fs_index_symbols", json!({ "path": "." })).await;
    assert_eq!(again["files_indexed"], 0, "{again}");
    assert_eq!(again["files_unchanged"], 5, "{again}");
    assert_eq!(again["symbols_indexed"], 0, "{again}");
    assert_eq!(again["references_indexed"], 0, "{again}");
    let status_again = env.ok("fs_index_status", json!({ "path": "." })).await;
    assert_eq!(status_again["latest_indexed_at"], latest_before, "unchanged files do not rewrite records");
    assert_eq!(status_again["symbols_indexed"], status["symbols_indexed"]);

    // On-the-fly parsing reports the same qualified form; a new file is added
    // on the next index without touching the five unchanged files.
    write(&env.ws, "extra/late.py", "def arrived_late():\n    pass\n");
    let late = env.ok("fs_list_symbols", json!({ "file_path": "extra/late.py" })).await;
    assert_eq!(late["source"], "parse");
    assert_eq!(late["symbols"][0]["qualified_name"], "extra.late.arrived_late");
    let added_file = env.ok("fs_index_symbols", json!({ "path": "." })).await;
    assert_eq!(added_file["files_indexed"], 1, "{added_file}");
    assert_eq!(added_file["files_unchanged"], 5, "{added_file}");
    assert_eq!(added_file["symbols_indexed"], 1, "{added_file}");
    let status_six = env.ok("fs_index_status", json!({ "path": "." })).await;
    assert_eq!(status_six["files_indexed"], 6, "{status_six}");

    // Changing one file replaces only that file.
    write(&env.ws, "app/inventory.py", format!("{PY_SRC}\ndef added_v2():\n    pass\n"));
    let changed = env.ok("fs_index_symbols", json!({ "path": "." })).await;
    assert_eq!(changed["files_indexed"], 1, "{changed}");
    assert_eq!(changed["files_unchanged"], 5, "{changed}");
    assert_eq!(changed["files_removed"], 0, "{changed}");
    let added = env.ok("fs_search_symbols", json!({ "query": "added_v2" })).await;
    assert_eq!(added["results"][0]["qualified_name"], "app.inventory.added_v2", "{added}");
    assert!(env.ok("fs_index_status", json!({ "path": "app" })).await["files_indexed"] == 1);

    // Deleting a file removes its rows, reference candidates and file record.
    std::fs::remove_file(env.ws.join("web/widget.js")).unwrap();
    let removed = env.ok("fs_index_symbols", json!({ "path": "." })).await;
    assert_eq!(removed["files_removed"], 1, "{removed}");
    assert_eq!(removed["files_indexed"], 0, "{removed}");
    assert_eq!(removed["files_unchanged"], 5, "{removed}");
    let gone = env.ok("fs_search_symbols", json!({ "query": "Widget" })).await;
    assert_eq!(gone["results"].as_array().unwrap().len(), 0, "{gone}");
    let gone_refs = env.ok("fs_reference_candidates", json!({ "symbol": "Widget" })).await;
    assert_eq!(gone_refs["results"].as_array().unwrap().len(), 0, "{gone_refs}");
    let final_status = env.ok("fs_index_status", json!({ "path": "." })).await;
    assert_eq!(final_status["files_indexed"], 5, "{final_status}");
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn reference_answers_say_how_sure_they_are() {
    let env = setup();
    let ask = |symbol: &'static str| env.ok("fs_reference_candidates", json!({ "symbol": symbol }));

    // Nothing indexed yet: unknown, not unused.
    let none = ask("Greeter").await;
    assert_eq!(none["results"], json!([]), "{none}");
    assert_eq!(none["absence"], "nothing_indexed", "{none}");
    assert_eq!(none["degraded_reasons"], json!(["nothing_indexed"]), "{none}");
    assert_eq!(none["index"]["latest_indexed_at"], Value::Null, "{none}");

    // A clean index with references.
    env.ok("fs_index_symbols", json!({ "path": "." })).await;
    let clean = ask("Greeter").await;
    assert_eq!(clean["absence"], Value::Null, "{clean}");
    assert_eq!(clean["degraded"], false, "{clean}");
    assert_eq!(clean["degraded_reasons"], json!([]), "{clean}");
    assert_eq!(clean["changed_files"], json!([]), "{clean}");
    assert_eq!(clean["truncated"], false, "{clean}");
    let rows = clean["results"].as_array().unwrap();
    assert_eq!(clean["total"], rows.len(), "{clean}");
    assert!(rows.iter().all(|r| r["evidence"] == "syntactic"), "{clean}");
    assert_eq!(clean["index"]["files_indexed"], 5, "{clean}");
    assert!(clean["index"]["latest_indexed_at"].is_string(), "{clean}");

    // The two other empty cases.
    let unused = ask("make_greeter").await;
    assert_eq!(unused["absence"], "declared_without_references", "{unused}");
    assert_eq!(unused["results"][0]["occurrence"], "definition", "{unused}");
    assert!(unused["note"].as_str().unwrap().contains("not as proof"), "{unused}");
    let unknown = ask("no_such_symbol").await;
    assert_eq!(unknown["absence"], "name_not_indexed", "{unknown}");
    assert_eq!(unknown["degraded"], false, "{unknown}");
    // Declared elsewhere in the workspace, with no row under the asked path.
    let elsewhere =
        env.ok("fs_reference_candidates", json!({ "symbol": "make_greeter", "path": "app" })).await;
    assert_eq!(elsewhere["results"], json!([]), "{elsewhere}");
    assert_eq!(elsewhere["absence"], "declared_without_references", "{elsewhere}");

    // More rows than one answer returns.
    for i in 0..101 {
        write(&env.ws, &format!("many/m{i}.py"), "shared_name()\n");
    }
    env.ok("fs_index_symbols", json!({ "path": "many" })).await;
    let many = ask("shared_name").await;
    assert_eq!(many["results"].as_array().unwrap().len(), 100, "{many}");
    assert_eq!((&many["total"], &many["truncated"]), (&json!(101), &json!(true)), "{many}");

    // An edit after indexing is noticed; so is a deleted file.
    write(&env.ws, "src/lib.rs", format!("// moved down\n{RUST_SRC}"));
    let edited = ask("Greeter").await;
    assert_eq!(edited["changed_files"], json!(["src/lib.rs"]), "{edited}");
    assert_eq!(edited["degraded_reasons"], json!(["files_changed"]), "{edited}");
    std::fs::remove_file(env.ws.join("src/lib.rs")).unwrap();
    assert_eq!(ask("Greeter").await["changed_files"], json!(["src/lib.rs"]));

    // A file with more names than the map keeps limits every answer over it.
    let wide: String = (0..2100).map(|i| format!("wide_{i} = {i}\n")).collect();
    write(&env.ws, "wide/names.py", wide);
    env.ok("fs_index_symbols", json!({ "path": "wide" })).await;
    let cut = env.ok("fs_reference_candidates", json!({ "symbol": "wide_2099", "path": "wide" })).await;
    assert_eq!(cut["absence"], "name_not_indexed", "{cut}");
    assert_eq!(cut["degraded"], true, "{cut}");
    assert_eq!(cut["degraded_reasons"], json!(["references_truncated"]), "{cut}");
    assert_eq!(cut["index"]["files_with_truncated_refs"], 1, "{cut}");
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn reference_rows_split_the_declaring_line_and_notice_same_size_edits() {
    let env = setup();
    let src = "def spin(n): return spin(n - 1)\n";
    write(&env.ws, "rec/one.py", src);
    env.ok("fs_index_symbols", json!({ "path": "rec" })).await;
    let ask = || env.ok("fs_reference_candidates", json!({ "symbol": "spin", "path": "rec" }));

    // A use of the name on its own declaring line is a reference (#3296).
    let rec = ask().await;
    assert_eq!(rec["absence"], Value::Null, "{rec}");
    let kinds: Vec<(&str, i64)> = rec["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["occurrence"].as_str().unwrap(), r["column"].as_i64().unwrap()))
        .collect();
    assert_eq!(kinds, vec![("definition", 5), ("reference", 21)], "{rec}");
    assert_eq!((&rec["total"], &rec["truncated"]), (&json!(2), &json!(false)), "{rec}");

    // An edit that keeps the size is still found by its hash; putting the
    // bytes back makes the file current again.
    let same_size = src.replace("n - 1", "n - 2");
    assert_eq!(same_size.len(), src.len());
    write(&env.ws, "rec/one.py", &same_size);
    let edited = ask().await;
    assert_eq!(edited["changed_files"], json!(["rec/one.py"]), "{edited}");
    write(&env.ws, "rec/one.py", src);
    let back = ask().await;
    assert_eq!(back["changed_files"], json!([]), "{back}");
    assert_eq!(back["degraded_reasons"], json!([]), "{back}");
}

#[cfg(feature = "code-intel")]
const CALLS_LIB: &str = r#"pub mod util;

pub struct Till { cash: i64 }

impl Till {
    pub fn total(&self) -> i64 { util::round(self.cash) }
}

pub struct Shelf;

impl Shelf {
    pub fn total(&self) -> i64 { 0 }
}

pub fn close(till: &Till) -> i64 { till.total() }

pub fn day(till: &Till) -> i64 { close(till) }

pub fn week(till: &Till) -> i64 { day(till) }

pub fn guess(list: &[i64]) -> i64 { unknown(list).total() }

pub fn hook() -> fn(&Till) -> i64 { keep(close) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closes() { assert_eq!(close(&Till { cash: 1 }), 1); }
}
"#;

#[cfg(feature = "code-intel")]
fn names(v: &Value) -> Vec<&str> {
    v["results"].as_array().unwrap().iter().map(|r| r["name"].as_str().unwrap_or("-")).collect()
}

#[cfg(feature = "code-intel")]
fn calls_env() -> Env {
    let env = setup();
    write(&env.ws, "till/src/lib.rs", CALLS_LIB);
    write(&env.ws, "till/src/util.rs", "pub fn round(n: i64) -> i64 { n }\npub fn unused() {}\n");
    env
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn call_graph_answers_callers_callees_and_paths() {
    let env = calls_env();
    let ask = |args: Value| env.ok("fs_call_graph", args);

    let none = ask(json!({ "symbol": "close" })).await;
    assert_eq!(none["absence"], "nothing_indexed", "{none}");
    let idx = env.ok("fs_index_symbols", json!({})).await;
    assert!(idx["calls_indexed"].as_u64().unwrap() > 0, "{idx}");

    // Callers: tests are included and marked, and a function handed over
    // without a call says so.
    let r = ask(json!({ "symbol": "close", "path": "till" })).await;
    let got = names(&r);
    assert_eq!(got.len(), 3, "{r}");
    for (row, tail) in r["results"].as_array().unwrap().iter().zip(["day", "hook", "closes"]) {
        assert!(row["name"].as_str().unwrap().ends_with(tail), "{r}");
        assert_eq!(row["evidence"], "scoped", "{r}");
        assert_eq!(row["in_test"], tail == "closes", "{r}");
        assert_eq!(row["passed_as_value"] == true, tail == "hook", "{r}");
    }
    assert_eq!((&r["absence"], &r["degraded"]), (&Value::Null, &json!(false)), "{r}");
    let r = ask(json!({ "symbol": "close", "path": "till", "include_tests": false })).await;
    assert_eq!((names(&r).len(), &r["omitted"]["in_test"]), (2, &json!(1)), "{r}");
    let r = ask(json!({ "symbol": "close", "path": "till", "limit": 1 })).await;
    assert_eq!((names(&r).len(), &r["total"], &r["truncated"]), (1, &json!(3), &json!(true)), "{r}");
    assert_eq!(r["omitted"]["over_limit"], 2, "{r}");

    // Two methods share a name: a typed receiver picks one, an unknown one is
    // only a name match, and the filter counts what it drops.
    let r = ask(json!({ "symbol": "Till.total" })).await;
    let rows = r["results"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{r}");
    assert_eq!((&rows[0]["evidence"], &rows[1]["evidence"]), (&json!("scoped"), &json!("syntactic")), "{r}");
    assert!(names(&r)[0].ends_with("close") && names(&r)[1].ends_with("guess"), "{r}");
    assert_eq!(rows[1]["candidates"], 2, "{r}");
    let r = ask(json!({ "symbol": "Till.total", "min_evidence": "scoped" })).await;
    assert_eq!((names(&r).len(), &r["omitted"]["below_min_evidence"]), (1, &json!(1)), "{r}");
    let r = ask(json!({ "symbol": "Shelf.total" })).await;
    assert_eq!((names(&r).len(), &r["omitted"]["resolved_elsewhere"]), (1, &json!(1)), "{r}");

    // Further away, in both directions.
    let r = ask(json!({ "symbol": "Till.total", "depth": 3, "min_evidence": "scoped" })).await;
    let depth = |n: &str| {
        r["results"].as_array().unwrap().iter().find(|x| x["name"].as_str().unwrap().ends_with(n)).unwrap()
            ["depth"]
            .clone()
    };
    assert_eq!((depth("close"), depth("day"), depth("week")), (json!(1), json!(2), json!(3)), "{r}");

    // Past the first step a call that fits by name only is not followed. It is
    // counted, once, and only where a followed declaration is a candidate.
    let skipped = |v: &Value| v["omitted"]["name_only_past_first_step"].clone();
    let r = ask(json!({ "symbol": "round" })).await;
    assert_eq!((names(&r).len(), skipped(&r)), (1, json!(0)), "{r}");
    let r = ask(json!({ "symbol": "round", "depth": 4 })).await;
    assert!(names(&r).iter().all(|n| !n.ends_with("guess")), "{r}");
    assert_eq!(skipped(&r), json!(1), "{r}");
    let r = ask(json!({ "symbol": "close", "depth": 3 })).await;
    assert_eq!(skipped(&r), json!(0), "{r}");
    // At the first step the same call is a row, not an omission.
    let r = ask(json!({ "symbol": "total", "depth": 3 })).await;
    assert!(names(&r).iter().any(|n| n.ends_with("guess")), "{r}");
    assert_eq!(skipped(&r), json!(0), "{r}");

    let r = ask(json!({ "symbol": "Till.total", "direction": "callees" })).await;
    assert_eq!((names(&r).len(), &r["results"][0]["file_path"]), (1, &json!("till/src/util.rs")), "{r}");
    let r = ask(json!({ "symbol": "week", "direction": "callees", "to": "round" })).await;
    assert_eq!(r["call_path"].as_array().map(Vec::len), Some(5), "{r}");
    let r = ask(json!({ "symbol": "round", "direction": "callees", "to": "week" })).await;
    assert_eq!(r["call_path"], Value::Null, "{r}");

    // Empty answers say why.
    let r = ask(json!({ "symbol": "unused" })).await;
    assert_eq!(r["absence"], "no_calls_found", "{r}");
    assert!(r["note"].as_str().unwrap().contains("not proof"), "{r}");
    assert_eq!(ask(json!({ "symbol": "nowhere" })).await["absence"], "name_not_indexed");

    for bad in [
        json!({ "symbol": " " }),
        json!({ "symbol": "close", "depth": 0 }),
        json!({ "symbol": "close", "depth": 6 }),
        json!({ "symbol": "close", "to": "week" }),
        json!({ "symbol": "close", "path": "../outside" }),
        json!({ "symbol": "close", "min_evidence": "compiler" }),
        json!({ "symbol": "close", "extra": 1 }),
    ] {
        assert!(env.call("fs_call_graph", bad.clone()).await.is_err(), "{bad}");
    }
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn call_graph_counts_name_matches_past_the_first_step() {
    let env = setup();
    write(
        &env.ws,
        "deep/a.py",
        "class A:\n    def run(self):\n        leaf()\n\n\nclass B:\n    def run(self):\n        \
         A.run(self)\n\n\ndef leaf():\n    pass\n\n\ndef maybe(x):\n    x.run()\n    x.run(); x.run()\n\n\n\
         def test_maybe(x):\n    x.run()\n\n\ndef top():\n    maybe(1)\n",
    );
    env.ok("fs_index_symbols", json!({ "path": "deep" })).await;
    let ask = |args: Value| env.ok("fs_call_graph", args);
    let skipped = |v: &Value| v["omitted"]["name_only_past_first_step"].clone();

    // A.run is reached at step 2 and B.run at step 3; `x.run()` fits both and
    // is still one call. Two calls on one line stay two.
    let r = ask(json!({ "symbol": "leaf", "depth": 4 })).await;
    assert_eq!(names(&r).len(), 2, "{r}");
    assert_eq!(skipped(&r), json!(4), "{r}");
    let r = ask(json!({ "symbol": "leaf", "depth": 4, "include_tests": false })).await;
    let in_test = r["omitted"]["in_test"].as_u64().unwrap();
    assert_eq!(skipped(&r).as_u64().unwrap() + in_test, 4, "{r}");

    // The other direction leaves the same kind of call out, and says so.
    let r = ask(json!({ "symbol": "top", "direction": "callees", "depth": 3 })).await;
    assert_eq!((names(&r).len(), skipped(&r)), (1, json!(3)), "{r}");
    let r = ask(json!({ "symbol": "top", "direction": "callees" })).await;
    assert_eq!(skipped(&r), json!(0), "{r}");
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn call_graph_handles_recursion_and_crowded_aliases() {
    let env = setup();
    write(
        &env.ws,
        "rec/a.py",
        "def once():\n    pass\n\n\ndef down(n):\n    down(n - 1)\n\n\ndef ping():\n    pong()\n\n\ndef pong():\n    ping()\n",
    );
    // `al` is a common name; only the last file imports it from `target`.
    write(&env.ws, "rec/target.py", "def wanted():\n    pass\n");
    write(&env.ws, "rec/crowd.py", "al()\n".repeat(20_000));
    write(&env.ws, "rec/z.py", "from rec.target import wanted as al\n\n\ndef user():\n    al()\n");
    env.ok("fs_index_symbols", json!({ "path": "rec" })).await;

    let chain = |name: &'static str| {
        env.ok("fs_call_graph", json!({ "symbol": name, "direction": "callees", "to": name }))
    };
    let lines = |v: &Value| -> Vec<Value> {
        v["call_path"].as_array().unwrap().iter().map(|s| s["called_at"].clone()).collect()
    };
    let down = chain("down").await;
    assert_eq!(lines(&down), [Value::Null, json!(6)], "{down}");
    let ping = chain("ping").await;
    assert_eq!(lines(&ping), [Value::Null, json!(10), json!(14)], "{ping}");
    assert_eq!(chain("once").await["call_path"], Value::Null);

    let r = env.ok("fs_call_graph", json!({ "symbol": "wanted" })).await;
    assert_eq!((names(&r).len(), &r["results"][0]["file_path"]), (1, &json!("rec/z.py")), "{r}");
    assert_eq!(r["results"][0]["evidence"], "scoped", "{r}");
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn call_graph_follows_reindexing() {
    let env = calls_env();
    env.ok("fs_index_symbols", json!({})).await;
    let ask = || env.ok("fs_call_graph", json!({ "symbol": "round" }));
    let count = |sql: &'static str| -> i64 {
        env.hub.db().read(|c| Ok(c.query_row(sql, [], |r| r.get(0))?)).unwrap()
    };
    const OTHER_FILES: &str = "SELECT COUNT(*) FROM code_blob_calls WHERE blob_id NOT IN \
         (SELECT id FROM code_blobs WHERE repo_path = 'till/src/util.rs')";
    assert_eq!(names(&ask().await).len(), 1);
    let others = count(OTHER_FILES);

    // An edit is answered from the file before the index knows it, and
    // re-indexing one file replaces only that file's calls.
    write(&env.ws, "till/src/util.rs", "pub fn round(n: i64) -> i64 { n }\npub fn twice() { round(2); }\n");
    let edited = ask().await;
    assert_eq!(names(&edited).len(), 2, "{edited}");
    assert_eq!((&edited["changed_files"], &edited["degraded"]), (&json!([]), &json!(false)), "{edited}");
    let idx = env.ok("fs_index_symbols", json!({ "path": "till" })).await;
    assert_eq!(idx["files_indexed"], 1, "{idx}");
    assert_eq!(names(&ask().await).len(), 2);
    assert_eq!(count(OTHER_FILES), others);

    // An index an older extractor wrote: the answer admits the gap, and the
    // next run parses the unchanged files again, once, and drops the old rows.
    env.hub
        .db()
        .write(|tx| {
            tx.execute("DELETE FROM code_blob_calls", [])?;
            tx.execute("UPDATE code_blobs SET extractor_version = 0", [])?;
            Ok(())
        })
        .unwrap();
    let old = ask().await;
    assert_eq!((&old["degraded"], names(&old).len()), (&json!(true), 0), "{old}");
    assert_eq!(old["index"]["files_without_calls"], old["index"]["files_indexed"], "{old}");
    let again = env.ok("fs_index_symbols", json!({})).await;
    assert_eq!(again["files_unchanged"], 0, "{again}");
    assert_eq!(names(&ask().await).len(), 2);
    assert_eq!(count("SELECT COUNT(*) FROM code_blobs WHERE extractor_version = 0"), 0);
    let settled = env.ok("fs_index_symbols", json!({})).await;
    assert_eq!((&settled["files_indexed"], &settled["calls_indexed"]), (&json!(0), &json!(0)), "{settled}");

    // A deleted file takes its calls with it.
    std::fs::remove_file(env.ws.join("till/src/lib.rs")).unwrap();
    env.ok("fs_index_symbols", json!({ "path": "till" })).await;
    assert_eq!(names(&ask().await).len(), 1);
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn index_failsafe_uses_whole_scope_and_preserves_unparsable_files() {
    let env = setup();
    let mut many = String::new();
    for i in 0..12 {
        many.push_str(&format!("def many_{i}():\n    pass\n"));
    }
    write(&env.ws, "many.py", &many);
    let first = env.ok("fs_index_symbols", json!({ "path": "." })).await;
    assert_eq!(first["files_indexed"], 6, "{first}");
    assert!(first["symbols_indexed"].as_u64().unwrap() >= 12, "{first}");

    // Removing one large file must not look like 100% removal: the denominator
    // is the whole indexed scope, not just the affected file.
    std::fs::remove_file(env.ws.join("many.py")).unwrap();
    let deleted = env.ok("fs_index_symbols", json!({ "path": "." })).await;
    assert_eq!(deleted["files_removed"], 1, "{deleted}");
    assert!(deleted.get("failsafe_overridden").is_none(), "{deleted}");
    let gone = env.ok("fs_search_symbols", json!({ "query": "many_0" })).await;
    assert!(gone["results"].as_array().unwrap().is_empty(), "{gone}");

    // The same holds for moving one large file.
    write(&env.ws, "many.py", &many);
    env.ok("fs_index_symbols", json!({ "path": "." })).await;
    std::fs::rename(env.ws.join("many.py"), env.ws.join("moved.py")).unwrap();
    let moved = env.ok("fs_index_symbols", json!({ "path": "." })).await;
    assert_eq!(moved["files_removed"], 1, "{moved}");
    assert_eq!(moved["files_indexed"], 1, "{moved}");
    let found = env.ok("fs_search_symbols", json!({ "query": "many_0" })).await;
    assert_eq!(found["results"][0]["file_path"], "moved.py", "{found}");

    // A mid-edit syntax error keeps the last indexed rows and reports degraded,
    // rather than treating the file as deleted and tripping the fail-safe.
    write(&env.ws, "moved.py", "def broken(:\n    pass\n");
    let broken = env.ok("fs_index_symbols", json!({ "path": "." })).await;
    assert_eq!(broken["degraded"], true, "{broken}");
    assert_eq!(broken["files_removed"], 0, "{broken}");
    assert!(broken.get("failsafe_overridden").is_none(), "{broken}");
    let kept = env.ok("fs_search_symbols", json!({ "query": "many_0" })).await;
    assert_eq!(kept["results"][0]["file_path"], "moved.py", "{kept}");
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn ast_query_returns_captures_and_bounds() {
    let env = setup();

    // Rust: a structural query sees nested functions the symbol index skips.
    let out = env
        .ok(
            "fs_query_ast",
            json!({
                "language": "rust",
                "query": "(function_item name: (identifier) @name)",
                "path": "src"
            }),
        )
        .await;
    assert_eq!(out["files_scanned"], 1, "{out}");
    assert_eq!(out["files_parsed"], 1, "{out}");
    assert_eq!(out["degraded"], false, "{out}");
    assert_eq!(out["truncated"], false, "{out}");
    let matches = out["matches"].as_array().unwrap();
    let names: Vec<&str> =
        matches.iter().filter(|m| m["capture"] == "name").map(|m| m["text"].as_str().unwrap()).collect();
    assert!(names.contains(&"new") && names.contains(&"greet"), "{names:?}");
    assert!(names.contains(&"make_greeter") && names.contains(&"inner_not_indexed"), "{names:?}");
    let new = matches.iter().find(|m| m["text"] == "new").unwrap();
    assert_eq!(new["file_path"], "src/lib.rs");
    assert_eq!(new["language"], "rust");
    assert_eq!(new["capture"], "name");
    assert_eq!(new["node_kind"], "identifier");
    assert_eq!(new["line_no"], 19, "{new}");
    assert_eq!(new["column"], 12, "{new}");
    assert_eq!(new["end_line_no"], 19, "{new}");
    assert!(new["end_column"].as_u64().unwrap() > new["column"].as_u64().unwrap());

    // Python: nested defs are captures too, not just top-level declarations.
    let py = env
        .ok(
            "fs_query_ast",
            json!({
                "language": "python",
                "query": "(function_definition name: (identifier) @fn)",
                "path": "app"
            }),
        )
        .await;
    let py_names: Vec<&str> =
        py["matches"].as_array().unwrap().iter().map(|m| m["text"].as_str().unwrap()).collect();
    assert_eq!(py_names, ["__init__", "count", "load_inventory", "nested"], "{py}");

    // Limit truncation and clamping (a zero limit becomes one).
    let one = env
        .ok(
            "fs_query_ast",
            json!({
                "language": "rust",
                "query": "(function_item name: (identifier) @name)",
                "path": "src",
                "limit": 0
            }),
        )
        .await;
    assert_eq!(one["limit"], 1, "{one}");
    assert_eq!(one["matches"].as_array().unwrap().len(), 1, "{one}");
    assert_eq!(one["truncated"], true, "{one}");

    // Long captures are bounded and flagged.
    let long = "x".repeat(500);
    write(&env.ws, "src/long.rs", format!("const S: &str = \"{long}\";\n"));
    let capped = env
        .ok(
            "fs_query_ast",
            json!({
                "language": "rust",
                "query": "(string_literal) @s",
                "path": "src/long.rs"
            }),
        )
        .await;
    let hit = &capped["matches"][0];
    assert_eq!(hit["text_truncated"], true, "{hit}");
    assert_eq!(hit["text"].as_str().unwrap().chars().count(), 401, "{hit}");

    // Columns count characters, not UTF-8 bytes.
    write(&env.ws, "src/unicode.rs", "/* é */ pub fn café() {}\n");
    let uni = env
        .ok(
            "fs_query_ast",
            json!({
                "language": "rust",
                "query": "(function_item name: (identifier) @name)",
                "path": "src/unicode.rs"
            }),
        )
        .await;
    let hit = &uni["matches"][0];
    assert_eq!(hit["text"], "café", "{hit}");
    assert_eq!(hit["column"], 16, "{hit}");

    // Query errors are explicit and name the problem.
    let bad = env
        .call("fs_query_ast", json!({ "language": "rust", "query": "(function_item name: (identifier)" }))
        .await
        .unwrap_err();
    assert_eq!(bad.code(), "invalid_argument");
    assert!(bad.to_string().contains("invalid tree-sitter query"), "{bad}");

    let no_capture = env
        .call("fs_query_ast", json!({ "language": "rust", "query": "(function_item)" }))
        .await
        .unwrap_err();
    assert_eq!(no_capture.code(), "invalid_argument");
    assert!(no_capture.to_string().contains("capture"), "{no_capture}");

    let unknown = env
        .call("fs_query_ast", json!({ "language": "cobol", "query": "(function_item) @f" }))
        .await
        .unwrap_err();
    assert_eq!(unknown.code(), "invalid_argument");
    assert!(unknown.to_string().contains("unsupported language"), "{unknown}");

    let wrong_file = env
        .call(
            "fs_query_ast",
            json!({ "language": "rust", "query": "(function_item) @f", "path": "README.md" }),
        )
        .await
        .unwrap_err();
    assert_eq!(wrong_file.code(), "invalid_argument");
    assert!(wrong_file.to_string().contains("not a rust file"), "{wrong_file}");

    // Paths stay inside the workspace.
    let outside = env
        .call("fs_query_ast", json!({ "language": "rust", "query": "(function_item) @f", "path": "../" }))
        .await
        .unwrap_err();
    assert_eq!(reason(&outside), "outside_sandbox", "{outside}");
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn ast_query_reports_partial_parse_and_stops_at_limit() {
    let env = setup();
    write(&env.ws, "src/broken.rs", "fn broken( {\n    let x = ;\n");
    let out = env
        .ok(
            "fs_query_ast",
            json!({
                "language": "rust",
                "query": "(function_item name: (identifier) @name)",
                "path": "src"
            }),
        )
        .await;
    assert_eq!(out["degraded"], true, "{out}");
    assert!(out["parse_errors"].as_u64().unwrap() >= 1, "{out}");
    let bad = out["parse_error_files"].as_array().unwrap();
    assert!(bad.iter().any(|f| f == "src/broken.rs"), "{out}");
    assert!(out["warning"].as_str().unwrap().contains("syntax errors"), "{out}");

    // Reaching the match limit stops the file walk instead of scanning the rest.
    let one = env
        .ok(
            "fs_query_ast",
            json!({
                "language": "rust",
                "query": "(identifier) @id",
                "path": ".",
                "limit": 1
            }),
        )
        .await;
    assert_eq!(one["truncated"], true, "{one}");
    assert_eq!(one["matches"].as_array().unwrap().len(), 1, "{one}");
    assert_eq!(one["files_scanned"], 1, "{one}");

    // Exact match count equal to `limit` must NOT report `truncated: true`.
    write(&env.ws, "exact/one.rs", "pub fn alpha() {}\n");
    write(&env.ws, "exact/two.rs", "pub fn beta() {}\n");
    write(&env.ws, "exact/empty.rs", "const X: i32 = 1;\n");
    let single_exact = env
        .ok(
            "fs_query_ast",
            json!({
                "language": "rust",
                "query": "(function_item name: (identifier) @name)",
                "path": "exact/one.rs",
                "limit": 1
            }),
        )
        .await;
    assert_eq!(single_exact["matches"].as_array().unwrap().len(), 1, "{single_exact}");
    assert_eq!(single_exact["truncated"], false, "{single_exact}");

    let dir_exact = env
        .ok(
            "fs_query_ast",
            json!({
                "language": "rust",
                "query": "(function_item name: (identifier) @name)",
                "path": "exact",
                "limit": 2
            }),
        )
        .await;
    assert_eq!(dir_exact["matches"].as_array().unwrap().len(), 2, "{dir_exact}");
    assert_eq!(dir_exact["truncated"], false, "{dir_exact}");

    let dir_over = env
        .ok(
            "fs_query_ast",
            json!({
                "language": "rust",
                "query": "(function_item name: (identifier) @name)",
                "path": "exact",
                "limit": 1
            }),
        )
        .await;
    assert_eq!(dir_over["matches"].as_array().unwrap().len(), 1, "{dir_over}");
    assert_eq!(dir_over["truncated"], true, "{dir_over}");
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn repo_map_ranks_and_budgets() {
    let env = setup();
    // It reads the index and never builds it.
    let unbuilt = env.ok("fs_repo_map", json!({})).await;
    assert_eq!(unbuilt["degraded_reasons"], json!(["nothing_indexed"]), "{unbuilt}");
    let status = env.ok("fs_index_status", json!({})).await;
    assert_eq!((&status["view"], &status["degraded"]), (&Value::Null, &json!(true)), "{status}");
    assert!(status["note"].as_str().unwrap().contains("fs_index_symbols"), "{status}");
    env.ok("fs_index_symbols", json!({})).await;
    let map = env.ok("fs_repo_map", json!({})).await;
    let text = map["repo_map"].as_str().unwrap();
    assert!(text.starts_with("# Codebase Map: ."), "{text}");
    for f in ["src/lib.rs", "app/inventory.py", "web/shapes.ts", "cmd/main.go"] {
        assert!(text.contains(&format!("## `{f}`")), "{f} missing:\n{text}");
    }
    assert!(text.contains("`struct Greeter`"), "{text}");
    assert!(text.contains("`fn new(name: &str) -> Self`"), "{text}");
    assert!(text.contains("`def load_inventory(path, **kwargs)`"), "{text}");
    assert!(
        text.contains("`func Server.Start(addr string) error`")
            || text.contains("`func Start(addr string) error`"),
        "{text}"
    );

    let sub = env.ok("fs_repo_map", json!({ "path": "web" })).await;
    let sub_text = sub["repo_map"].as_str().unwrap();
    assert!(sub_text.contains("web/shapes.ts") && !sub_text.contains("src/lib.rs"), "{sub_text}");

    let small = env.ok("fs_repo_map", json!({ "token_budget": 40 })).await;
    let small_text = small["repo_map"].as_str().unwrap();
    assert!(small_text.contains("[truncated to fit token budget]"), "{small_text}");
    assert!(small_text.len() < text.len());

    let empty = env.ok("fs_repo_map", json!({ "path": "README.md" })).await;
    assert!(empty["repo_map"].as_str().unwrap().contains("No indexed symbols"));
}

#[cfg(feature = "code-intel")]
fn cg5_tokens(v: &Value) -> i64 {
    (v.to_string().chars().count() as i64 + 3) / 4
}

#[cfg(feature = "code-intel")]
fn cg5_extract_min_needed(err: &UaError) -> i64 {
    let msg = err.to_string();
    let marker = "minimum needed: ";
    let rest = msg.split_once(marker).unwrap_or_else(|| panic!("expected {marker:?} in error: {msg}")).1;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<i64>().unwrap_or_else(|_| panic!("bad minimum needed in error: {msg}"))
}

#[cfg(feature = "code-intel")]
async fn cg5_setup_rich_workspace() -> Env {
    let env = setup();
    write(
        &env.ws,
        "cg5/core.py",
        r#"def target_fn(x: int) -> int:
    """Core target function."""
    return x + 1


def mid_one(a: int) -> int:
    """First intermediate."""
    return target_fn(a)


def mid_two(b: int) -> int:
    """Second intermediate."""
    return target_fn(b)


def entry_alpha(v: int) -> int:
    """Entry point alpha."""
    return mid_one(v)


def entry_beta(v: int) -> int:
    """Entry point beta."""
    return mid_two(v)


def entry_gamma(v: int) -> int:
    """Entry point gamma."""
    return target_fn(v)


def entry_delta(v: int) -> int:
    """Entry point delta."""
    return target_fn(v)


def entry_epsilon(v: int) -> int:
    """Entry point epsilon."""
    return target_fn(v)
"#,
    );
    write(
        &env.ws,
        "cg5/caller_a.py",
        "from cg5.core import target_fn\n\ndef call_a(x):\n    return target_fn(x)\n",
    );
    write(
        &env.ws,
        "cg5/caller_b.py",
        "from cg5.core import target_fn\n\ndef call_b(x):\n    return target_fn(x)\n",
    );
    write(
        &env.ws,
        "cg5/caller_c.py",
        "from cg5.core import target_fn\n\ndef call_c(x):\n    return target_fn(x)\n",
    );
    write(
        &env.ws,
        "cg5/test_calls.py",
        "from cg5.core import target_fn\n\ndef test_target():\n    return target_fn(1)\n",
    );
    env.ok("fs_index_symbols", json!({ "path": "." })).await;
    // Leave one extra Python file unindexed for parse-mode `fs_list_symbols`.
    write(
        &env.ws,
        "cg5/unindexed.py",
        "def u_one(a):\n    '''Doc one.'''\n    return a\n\n\
         def u_two(b):\n    '''Doc two.'''\n    return b\n\n\
         def u_three(c):\n    '''Doc three.'''\n    return c\n\n\
         def u_four(d):\n    '''Doc four.'''\n    return d\n",
    );
    env
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn cg5_default_answers_stay_unchanged() {
    let env = cg5_setup_rich_workspace().await;
    let cases = [
        ("fs_call_graph", json!({ "symbol": "target_fn", "path": "cg5/core.py" }), "results"),
        ("fs_reference_candidates", json!({ "symbol": "target_fn", "path": "cg5" }), "results"),
        ("fs_search_symbols", json!({ "query": "entry_" }), "results"),
        ("fs_list_symbols", json!({ "file_path": "cg5/core.py" }), "symbols"),
        ("fs_list_symbols", json!({ "file_path": "cg5/unindexed.py" }), "symbols"),
    ];
    for (tool_name, args, rows_key) in cases {
        let out = env.ok(tool_name, args).await;
        let obj = out.as_object().unwrap();
        assert!(obj.get(rows_key).and_then(Value::as_array).is_some(), "{tool_name}: {out}");
        assert!(!obj.contains_key("format"), "{tool_name} leaked format: {out}");
        assert!(!obj.contains_key("compact"), "{tool_name} leaked compact: {out}");
        assert!(!obj.contains_key("next_cursor"), "{tool_name} leaked next_cursor: {out}");
    }
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn cg5_paging_and_compact_round_trip_across_all_four_tools() {
    use ua_tools::families::code::compact::{RowSchema, parse_compact_rows};

    let env = cg5_setup_rich_workspace().await;
    let cases = [
        (
            "fs_call_graph",
            json!({ "symbol": "target_fn", "path": "cg5/core.py", "depth": 2 }),
            "results",
            RowSchema::CallGraph,
        ),
        (
            "fs_reference_candidates",
            json!({ "symbol": "target_fn", "path": "cg5" }),
            "results",
            RowSchema::ReferenceCandidates,
        ),
        ("fs_search_symbols", json!({ "query": "entry_" }), "results", RowSchema::SearchSymbols),
        ("fs_list_symbols", json!({ "file_path": "cg5/core.py" }), "symbols", RowSchema::ListSymbols),
        ("fs_list_symbols", json!({ "file_path": "cg5/unindexed.py" }), "symbols", RowSchema::ListSymbols),
    ];

    for (tool_name, base_args, rows_key, schema) in cases {
        let full_json = env.ok(tool_name, base_args.clone()).await;
        let expected_rows = full_json[rows_key].as_array().unwrap().clone();
        assert!(expected_rows.len() >= 4, "{tool_name} needs >=4 rows to page: {full_json}");

        // Full compact form: lossless round-trip and smaller than JSON.
        let mut compact_args = base_args.clone();
        compact_args["format"] = json!("compact");
        let full_compact = env.ok(tool_name, compact_args).await;
        assert_eq!(full_compact["format"], "compact", "{tool_name}: {full_compact}");
        assert!(full_compact.get(rows_key).is_none(), "{tool_name}: {full_compact}");
        let parsed = parse_compact_rows(full_compact["compact"].as_str().unwrap(), schema).unwrap();
        assert_eq!(parsed, expected_rows, "{tool_name} compact round-trip mismatch");
        assert!(
            cg5_tokens(&full_compact) < cg5_tokens(&full_json),
            "{tool_name} compact ({}) should be smaller than json ({})",
            cg5_tokens(&full_compact),
            cg5_tokens(&full_json)
        );

        // Too-small budget returns invalid_argument with exact minimum that succeeds on retry.
        for fmt in [None, Some("compact")] {
            let mut tiny = base_args.clone();
            tiny["max_tokens"] = json!(1);
            if let Some(f) = fmt {
                tiny["format"] = json!(f);
            }
            let err = env.call(tool_name, tiny).await.unwrap_err();
            assert_eq!(err.code(), "invalid_argument", "{tool_name} ({fmt:?}): {err}");
            let min_needed = cg5_extract_min_needed(&err);
            assert!(min_needed > 1, "{tool_name}: {err}");

            // Page all the way through using a budget that forces at least 2 pages.
            let full_size = if fmt.is_some() { cg5_tokens(&full_compact) } else { cg5_tokens(&full_json) };
            let budget = (min_needed + 20).min(full_size - 1).max(min_needed);
            let mut collected: Vec<Value> = Vec::new();
            let mut cursor: Option<String> = None;
            let mut pages = 0usize;
            loop {
                let mut req = base_args.clone();
                req["max_tokens"] = json!(budget);
                if let Some(f) = fmt {
                    req["format"] = json!(f);
                }
                if let Some(ref c) = cursor {
                    req["cursor"] = json!(c);
                }
                let page = env.ok(tool_name, req).await;
                pages += 1;
                assert!(pages <= expected_rows.len(), "{tool_name} ({fmt:?}) infinite paging loop");
                assert!(
                    cg5_tokens(&page) <= budget,
                    "{tool_name} ({fmt:?}) page {pages} exceeded max_tokens {budget}: got {}",
                    cg5_tokens(&page)
                );
                // Metadata/counts/degraded_reasons/absence are never cut.
                for key in ["total", "omitted", "declarations_total", "degraded_reasons", "absence"] {
                    if let Some(expected_val) = full_json.get(key) {
                        assert_eq!(
                            page.get(key),
                            Some(expected_val),
                            "{tool_name} ({fmt:?}) page {pages} altered {key}"
                        );
                    }
                }
                let page_rows = if fmt.is_some() {
                    parse_compact_rows(page["compact"].as_str().unwrap(), schema).unwrap()
                } else {
                    page[rows_key].as_array().unwrap().clone()
                };
                assert!(!page_rows.is_empty(), "{tool_name} ({fmt:?}) empty page {pages}");
                collected.extend(page_rows);
                match page["next_cursor"].as_str() {
                    Some(next) => {
                        assert_eq!(page["truncated"], true, "{tool_name} ({fmt:?}) page {pages}");
                        cursor = Some(next.to_string());
                    }
                    None => {
                        assert!(page["next_cursor"].is_null(), "{tool_name}: {page}");
                        break;
                    }
                }
            }
            assert!(pages >= 2, "{tool_name} ({fmt:?}) expected multi-page walk, got {pages}");
            assert_eq!(collected, expected_rows, "{tool_name} ({fmt:?}) joined pages mismatch");
        }
    }
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn cg5_cursor_refusals_and_to_restriction() {
    use ua_tools::families::code::compact::{RowSchema, parse_compact_rows};

    let env = cg5_setup_rich_workspace().await;

    // `to` + `cursor` is explicitly refused; `to` + `format: compact` round-trips cleanly.
    let err = env
        .call(
            "fs_call_graph",
            json!({
                "symbol": "entry_alpha",
                "direction": "callees",
                "to": "target_fn",
                "cursor": "abc",
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_argument");
    assert!(err.to_string().contains("cursor is not supported with to"), "{err}");

    let path_json = env
        .ok("fs_call_graph", json!({ "symbol": "entry_alpha", "direction": "callees", "to": "target_fn" }))
        .await;
    let path_compact = env
        .ok(
            "fs_call_graph",
            json!({
                "symbol": "entry_alpha",
                "direction": "callees",
                "to": "target_fn",
                "format": "compact",
            }),
        )
        .await;
    assert_eq!(path_compact["format"], "compact");
    assert_eq!(
        parse_compact_rows(path_compact["compact"].as_str().unwrap(), RowSchema::CallPath).unwrap(),
        path_json["call_path"].as_array().unwrap().clone()
    );

    // Invalid max_tokens and malformed/empty cursors are refused.
    for bad in [
        json!({ "query": "entry_", "max_tokens": 0 }),
        json!({ "query": "entry_", "max_tokens": -10 }),
        json!({ "query": "entry_", "cursor": "   " }),
        json!({ "query": "entry_", "cursor": "not-valid-cursor!!!" }),
    ] {
        let err = env.call("fs_search_symbols", bad).await.unwrap_err();
        assert_eq!(err.code(), "invalid_argument", "{err}");
    }

    // Mint valid cursors on all four tools.
    let mint = |tool_name: &'static str, args: Value| {
        let env_ref = &env;
        async move {
            let err = env_ref
                .call(tool_name, {
                    let mut a = args.clone();
                    a["max_tokens"] = json!(1);
                    a
                })
                .await
                .unwrap_err();
            let min_needed = cg5_extract_min_needed(&err);
            let mut a = args;
            a["max_tokens"] = json!(min_needed);
            let p1 = env_ref.ok(tool_name, a).await;
            p1["next_cursor"].as_str().expect("expected next_cursor").to_string()
        }
    };

    let search_cur = mint("fs_search_symbols", json!({ "query": "entry_" })).await;
    let cg_cur = mint("fs_call_graph", json!({ "symbol": "target_fn", "path": "cg5/core.py" })).await;
    let ref_cur = mint("fs_reference_candidates", json!({ "symbol": "target_fn", "path": "cg5" })).await;
    let list_cur = mint("fs_list_symbols", json!({ "file_path": "cg5/core.py" })).await;
    let parse_cur = mint("fs_list_symbols", json!({ "file_path": "cg5/unindexed.py" })).await;

    // Cross-tool refusal.
    let err = env
        .call("fs_call_graph", json!({ "symbol": "target_fn", "path": "cg5/core.py", "cursor": search_cur }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_argument");
    assert!(err.to_string().contains("belongs to tool"), "{err}");

    let err = env
        .call("fs_reference_candidates", json!({ "symbol": "target_fn", "path": "cg5", "cursor": cg_cur }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_argument");
    assert!(err.to_string().contains("belongs to tool"), "{err}");

    // Query-argument mismatch refusal.
    let err =
        env.call("fs_search_symbols", json!({ "query": "mid_", "cursor": search_cur })).await.unwrap_err();
    assert_eq!(err.code(), "invalid_argument");
    assert!(err.to_string().contains("query arguments"), "{err}");

    let err = env
        .call(
            "fs_call_graph",
            json!({ "symbol": "target_fn", "path": "cg5/core.py", "depth": 2, "cursor": cg_cur }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_argument");
    assert!(err.to_string().contains("query arguments"), "{err}");

    // Parse-mode cursor invalidated when the file changes on disk.
    write(
        &env.ws,
        "cg5/unindexed.py",
        "def u_one(a):\n    '''Updated doc one.'''\n    return a + 1\n\n\
         def u_two(b):\n    '''Updated doc two.'''\n    return b\n\n\
         def u_three(c):\n    '''Updated doc three.'''\n    return c\n\n\
         def u_four(d):\n    '''Updated doc four.'''\n    return d\n",
    );
    let err = env
        .call("fs_list_symbols", json!({ "file_path": "cg5/unindexed.py", "cursor": parse_cur }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_argument");
    assert!(err.to_string().contains("stale cursor"), "{err}");

    // Parse-mode cursor is also refused as a stale cursor (not mismatched query
    // arguments) if the file gets indexed between pages without edits.
    let parse_cur_before_index = mint("fs_list_symbols", json!({ "file_path": "cg5/unindexed.py" })).await;
    env.ok("fs_index_symbols", json!({ "path": "cg5/unindexed.py" })).await;
    let err = env
        .call("fs_list_symbols", json!({ "file_path": "cg5/unindexed.py", "cursor": parse_cur_before_index }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_argument");
    assert!(err.to_string().contains("stale cursor"), "{err}");

    // Re-index invalidates indexed cursors across all four tools (even within the same second).
    write(
        &env.ws,
        "cg5/core.py",
        "def target_fn(x: int) -> int:\n    return x + 2\n\
         def entry_alpha(v: int) -> int:\n    return target_fn(v)\n\
         def entry_beta(v: int) -> int:\n    return target_fn(v)\n\
         def entry_gamma(v: int) -> int:\n    return target_fn(v)\n\
         def entry_delta(v: int) -> int:\n    return target_fn(v)\n",
    );
    env.ok("fs_index_symbols", json!({ "path": "cg5" })).await;

    for (tool_name, args) in [
        ("fs_search_symbols", json!({ "query": "entry_", "cursor": search_cur })),
        ("fs_call_graph", json!({ "symbol": "target_fn", "path": "cg5/core.py", "cursor": cg_cur })),
        ("fs_reference_candidates", json!({ "symbol": "target_fn", "path": "cg5", "cursor": ref_cur })),
        ("fs_list_symbols", json!({ "file_path": "cg5/core.py", "cursor": list_cur })),
    ] {
        let err = env.call(tool_name, args).await.unwrap_err();
        assert_eq!(err.code(), "invalid_argument", "{tool_name}: {err}");
        assert!(err.to_string().contains("stale cursor"), "{tool_name}: {err}");
    }
}

#[cfg(feature = "code-intel")]
#[tokio::test]
async fn cg5_compact_escaping_handles_spaces_tabs_quotes_and_unicode() {
    use ua_tools::families::code::compact::{RowSchema, parse_compact_rows};

    let env = setup();
    let rel = "dir with spaces/café_日本語/special_mod.py";
    write(
        &env.ws,
        rel,
        "def déjà_vu(a: str = \"hi\\tthere\", b: str = 'x\\\\y') -> str:\n\
         \t\"\"\"Line one\\n\\t\"quoted\" and \\\\-dash café.\"\"\"\n\
         \treturn a + b\n\n\
         def caller_unicode():\n\
         \treturn déjà_vu(\"a\\tb\", 'c')\n",
    );
    env.ok("fs_index_symbols", json!({ "path": "dir with spaces" })).await;

    let checks = [
        ("fs_list_symbols", json!({ "file_path": rel }), "symbols", RowSchema::ListSymbols),
        ("fs_search_symbols", json!({ "query": "déjà" }), "results", RowSchema::SearchSymbols),
        (
            "fs_reference_candidates",
            json!({ "symbol": "déjà_vu", "path": "dir with spaces" }),
            "results",
            RowSchema::ReferenceCandidates,
        ),
        ("fs_call_graph", json!({ "symbol": "déjà_vu", "path": rel }), "results", RowSchema::CallGraph),
    ];

    for (tool_name, args, rows_key, schema) in checks {
        let j = env.ok(tool_name, args.clone()).await;
        let expected = j[rows_key].as_array().unwrap().clone();
        assert!(!expected.is_empty(), "{tool_name}: {j}");
        let mut c_args = args;
        c_args["format"] = json!("compact");
        let c = env.ok(tool_name, c_args).await;
        let parsed = parse_compact_rows(c["compact"].as_str().unwrap(), schema).unwrap();
        assert_eq!(parsed, expected, "{tool_name} special-char round-trip failed");
    }
}

#[tokio::test]
async fn reads_images() {
    let env = setup();
    write(&env.ws, "img/dot.png", PNG_3X5);
    let img = env.ok("read_image", json!({ "path": "img/dot.png" })).await;
    assert_eq!(img["mime"], "image/png");
    assert_eq!((img["width"].as_u64(), img["height"].as_u64()), (Some(3), Some(5)));
    assert_eq!(img["bytes"], PNG_3X5.len());
    assert_eq!(img["description"], format!("PNG image, 3x5, {} B", PNG_3X5.len()));

    let err = env.call("read_image", json!({ "path": "README.md" })).await.unwrap_err();
    assert_eq!(err.code(), "invalid_argument");
    let err = env.call("read_image", json!({ "path": "/etc/hostname" })).await.unwrap_err();
    assert_eq!(reason(&err), "outside_sandbox");
    let err = env.call("read_image", json!({ "path": "img/none.png" })).await.unwrap_err();
    assert_eq!(err.code(), "not_found");
}

#[tokio::test]
async fn renders_formats() {
    let env = setup();
    let t = env
        .ok(
            "format_render",
            json!({ "kind": "table", "payload": { "columns": ["id", "name"], "rows": [[1, "a|b"], [22]] } }),
        )
        .await;
    assert_eq!(t["markdown"], "| id | name |\n| --- | --- |\n| 1 | a\\|b |\n| 22 |  |");
    assert_eq!(t["text"], "id  name\n--  ----\n1   a|b\n22");

    let s = env
        .ok("format_render", json!({ "kind": "section", "payload": { "summary": "Logs", "body": "x" } }))
        .await;
    assert_eq!(s["markdown"], "<details>\n<summary>Logs</summary>\n\nx\n</details>");
    assert_eq!(s["text"], "Logs\n----\nx");

    let c = env
        .ok(
            "format_render",
            json!({ "kind": "code", "payload": { "content": "print(1)", "filename": "a.py" } }),
        )
        .await;
    assert_eq!(c["markdown"], "`a.py`\n```python\nprint(1)\n```");
    assert_eq!(c["text"], "a.py:\nprint(1)");

    let ch = env
        .ok("format_render", json!({ "kind": "chips", "payload": { "mapping": { "ci": "green", "n": 3 } } }))
        .await;
    assert_eq!(ch["markdown"], "`ci: green` `n: 3`");
    assert_eq!(ch["text"], "ci=green · n=3");

    let err = env.call("format_render", json!({ "kind": "section", "payload": {} })).await.unwrap_err();
    assert!(err.to_string().contains("summary"));
    let err = env.call("format_render", json!({ "kind": "graph", "payload": {} })).await.unwrap_err();
    assert!(err.to_string().contains("table|section|code|chips"));
}

#[tokio::test]
async fn detects_dev_servers() {
    let env = setup();
    let p = env.ws.join("proj");
    write(
        &p,
        "package.json",
        r#"{"name": "site", "scripts": {"dev": "vite --port 5173", "build": "vite build", "lint": "eslint ."}}"#,
    );
    write(&p, "pnpm-lock.yaml", "");
    write(
        &p,
        "pyproject.toml",
        "[project]\nname = \"svc\"\n[project.scripts]\nsvc-server = \"svc.server:main\"\nsvc-cli = \"svc.cli:main\"\n",
    );
    write(
        &p,
        "src/svc/server.py",
        "import os, uvicorn\nport = int(os.getenv('SVC_PORT', '8765'))\nuvicorn.run(app)\n",
    );
    write(&p, "src/svc/cli.py", "def main():\n    print('hi')\n");
    write(&p, "Cargo.toml", "[package]\nname = \"api\"\n\n[dependencies]\naxum = \"0.8\"\n");
    write(&p, "src/main.rs", "async fn main() { let l = bind(\"0.0.0.0:8080\").await; }\n");
    write(
        &p,
        "docker-compose.yml",
        "services:\n  db:\n    image: postgres\n    ports:\n      - \"5433:5432\"\n  worker:\n    image: busybox\n",
    );
    write(&p, "Procfile", "web: gunicorn app:app\n# comment\nworker: python worker.py\n");

    let out = env.ok("detect_dev_servers", json!({ "path": "proj" })).await;
    let cfgs = out["configurations"].as_array().unwrap();
    let by_name =
        |n: &str| cfgs.iter().find(|c| c["name"] == n).unwrap_or_else(|| panic!("{n} missing: {out}"));

    let dev = by_name("site (dev)");
    assert_eq!(dev["runtimeExecutable"], "pnpm");
    assert_eq!(dev["runtimeArgs"], json!(["run", "dev"]));
    assert_eq!(dev["port"], 5173);
    assert!(cfgs.iter().all(|c| c["name"] != "site (lint)" && c["name"] != "site (build)"));

    let py = by_name("svc-server");
    assert_eq!(py["runtimeExecutable"], "uv");
    assert_eq!(py["port"], 8765);
    assert!(cfgs.iter().all(|c| c["name"] != "svc-cli"), "CLI entry points are not servers");

    let rs = by_name("api");
    assert_eq!(rs["runtimeExecutable"], "cargo");
    assert_eq!(rs["runtimeArgs"], json!(["run"]));
    assert_eq!(rs["port"], 8080);

    assert_eq!(by_name("db")["port"], 5433);
    assert_eq!(by_name("worker")["port"], Value::Null);
    assert!(by_name("worker")["note"].is_string());
    assert_eq!(by_name("web")["runtimeExecutable"], "gunicorn");
    assert_eq!(by_name("web")["source"], "Procfile");
    assert!(cfgs.iter().all(|c| c.get("conflict").is_some()));
    assert!(out["warnings"].as_array().unwrap().is_empty(), "{out}");

    write(&p, "package.json", "{ not json");
    let out = env.ok("detect_dev_servers", json!({ "path": "proj" })).await;
    assert!(out["warnings"][0].as_str().unwrap().contains("package.json"));

    let err = env.call("detect_dev_servers", json!({ "path": "../" })).await.unwrap_err();
    assert_eq!(reason(&err), "outside_sandbox");
    let err = env.call("detect_dev_servers", json!({ "path": "README.md" })).await.unwrap_err();
    assert_eq!(err.code(), "invalid_argument");
}

fn make_docset(dir: &Path) {
    let ds = dir.join("Rusty.docset");
    write(
        &ds,
        "Contents/Info.plist",
        "<plist><dict><key>CFBundleIdentifier</key><string>rusty</string>\
         <key>CFBundleName</key><string>Rusty Docs</string>\
         <key>DocSetPlatformFamily</key><string>rust</string></dict></plist>",
    );
    write(
        &ds,
        "Contents/Resources/Documents/std/vec.html",
        "<html><body><h1>Vec</h1><p>A contiguous growable array type, written as Vec&lt;T&gt;.</p></body></html>",
    );
    let db = rusqlite::Connection::open(ds.join("Contents/Resources/docSet.dsidx")).unwrap();
    db.execute_batch(
        "CREATE TABLE searchIndex(id INTEGER PRIMARY KEY, name TEXT, type TEXT, path TEXT);
         INSERT INTO searchIndex(name, type, path) VALUES
           ('Vec', 'Struct', 'std/vec.html#main'),
           ('VecDeque', 'Struct', 'std/vecdeque.html'),
           ('into_vec', 'Method', 'std/slice.html'),
           ('HashMap', 'Struct', 'std/hashmap.html');",
    )
    .unwrap();
}

#[tokio::test]
async fn dash_needs_configuration() {
    let env = setup();
    for (tool, args) in [
        ("dash_list", json!({})),
        ("dash_search", json!({ "query": "Vec" })),
        ("dash_view", json!({ "docset_id": "rusty", "path": "x.html" })),
    ] {
        let err = env.call(tool, args).await.unwrap_err();
        assert_eq!(reason(&err), "not_configured", "{tool}");
    }
}

#[tokio::test]
async fn dash_searches_and_views_docsets() {
    let env = setup_with(|cfg, docs| {
        make_docset(docs);
        cfg.dash_docsets = vec![docs.to_path_buf()];
    });
    let list = env.ok("dash_list", json!({})).await;
    assert_eq!(list["docsets"][0]["id"], "rusty");
    assert_eq!(list["docsets"][0]["name"], "Rusty Docs");
    assert_eq!(list["docsets"][0]["platform"], "rust");

    let res = env.ok("dash_search", json!({ "query": "vec" })).await;
    let names: Vec<&str> =
        res["results"].as_array().unwrap().iter().map(|r| r["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["Vec", "VecDeque", "into_vec"]);
    let err = env.call("dash_search", json!({ "query": "vec", "docset": "python" })).await.unwrap_err();
    assert_eq!(err.code(), "not_found");

    let page = env.ok("dash_view", json!({ "docset_id": "Rusty Docs", "path": "std/vec.html#main" })).await;
    assert!(page["content"].as_str().unwrap().contains("contiguous growable array"), "{page}");
    assert_eq!(page["truncated"], false);
    let how = page["extraction"].as_str().unwrap();
    if cfg!(feature = "readability") {
        assert!(["readability", "full-page"].contains(&how), "{page}");
    } else {
        assert_eq!(how, "full-page", "{page}");
    }

    let err =
        env.call("dash_view", json!({ "docset_id": "rusty", "path": "../../Info.plist" })).await.unwrap_err();
    assert_eq!(reason(&err), "outside_docset");
    let err =
        env.call("dash_view", json!({ "docset_id": "rusty", "path": "std/none.html" })).await.unwrap_err();
    assert_eq!(err.code(), "not_found");
    assert!(env.docs.join("Rusty.docset").is_dir());
}

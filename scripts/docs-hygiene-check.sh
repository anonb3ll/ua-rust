#!/usr/bin/env bash
# Prototype hygiene check for repository instructions and documentation:
# 1. Every workspace crate under crates/ appears in AGENTS.md's crate map.
# 2. Relative markdown links and heading anchors under docs/ resolve cleanly.
# 3. Thin harness adapters (CLAUDE.md, GEMINI.md, .github/copilot-instructions.md),
#    when present, stay thin pointers to AGENTS.md (<= 20 lines, no drifted body).
#
# Usage:
#   scripts/docs-hygiene-check.sh            # check current repository
#   scripts/docs-hygiene-check.sh --selftest # run built-in negative tests
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODE="check"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --selftest) MODE="selftest"; shift ;;
    --repo) ROOT="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

python3 - "$ROOT" "$MODE" <<'PY'
import pathlib, re, sys, tempfile

root = pathlib.Path(sys.argv[1]).resolve()
mode = sys.argv[2]

def slugify(heading: str) -> str:
    # GitHub-compatible heading slug approximation (keeps underscores and hyphens).
    s = heading.strip().lower()
    s = re.sub(r"`([^`]*)`", r"\1", s)
    s = re.sub(r"[^\w\s-]", "", s)
    s = s.replace(" ", "-")
    return s

def heading_slugs(md_text: str) -> set[str]:
    cleaned = re.sub(r"```.*?```", "", md_text, flags=re.S)
    counts: dict[str, int] = {}
    slugs: set[str] = set()
    for line in cleaned.splitlines():
        m = re.match(r"^#{1,6}\s+(.*)$", line)
        if not m:
            continue
        base = slugify(m.group(1))
        n = counts.get(base, 0)
        counts[base] = n + 1
        slugs.add(base if n == 0 else f"{base}-{n}")
    return slugs

def check_repo(repo: pathlib.Path) -> list[str]:
    errors: list[str] = []
    # 1. Crate map parity
    crates_dir = repo / "crates"
    agents_md = repo / "AGENTS.md"
    if crates_dir.is_dir() and agents_md.is_file():
        agents_text = agents_md.read_text(errors="replace")
        for c in sorted(p.name for p in crates_dir.iterdir() if (p / "Cargo.toml").is_file()):
            if f"`{c}`" not in agents_text:
                errors.append(f"AGENTS.md crate map is missing workspace crate `{c}`")

    # 2. Thin harness adapters (if present)
    for rel in ("CLAUDE.md", "GEMINI.md", ".github/copilot-instructions.md"):
        ap = repo / rel
        if not ap.is_file():
            continue
        lines = ap.read_text(errors="replace").splitlines()
        if len(lines) > 20:
            errors.append(f"{rel}: {len(lines)} lines exceeds 20-line thin-adapter cap")
        if "AGENTS.md" not in "\n".join(lines):
            errors.append(f"{rel}: thin adapter must reference AGENTS.md")

    # 3. Relative markdown links & same-file / cross-file heading anchors in docs/
    docs_dir = repo / "docs"
    if docs_dir.is_dir():
        slug_cache: dict[pathlib.Path, set[str]] = {}
        link_re = re.compile(r"\[[^\]]+\]\(([^)\s]+)\)")
        for md in sorted(docs_dir.rglob("*.md")):
            text = md.read_text(errors="replace")
            cleaned = re.sub(r"```.*?```", "", text, flags=re.S)
            for m in link_re.finditer(cleaned):
                raw = m.group(1)
                if raw.startswith(("http://", "https://", "mailto:", "file://")):
                    continue
                path_part, _, frag = raw.partition("#")
                target = md if not path_part else (md.parent / path_part).resolve()
                rel_md = md.relative_to(repo)
                ln = cleaned[: m.start()].count("\n") + 1
                if not target.exists():
                    errors.append(f"{rel_md}:{ln}: dead link -> {raw}")
                    continue
                if frag and target.is_file() and target.suffix == ".md":
                    if target not in slug_cache:
                        slug_cache[target] = heading_slugs(target.read_text(errors="replace"))
                    if frag.lower() not in slug_cache[target]:
                        errors.append(f"{rel_md}:{ln}: missing heading anchor #{frag} in {target.relative_to(repo)}")
    return errors

if mode == "selftest":
    with tempfile.TemporaryDirectory() as tmp:
        r = pathlib.Path(tmp)
        (r / "crates/ua-demo").mkdir(parents=True)
        (r / "crates/ua-demo/Cargo.toml").write_text("[package]\nname='ua-demo'\n")
        (r / "AGENTS.md").write_text("# Agents\n")
        (r / "CLAUDE.md").write_text("\n".join(["line"] * 25))
        (r / "docs").mkdir()
        (r / "docs/a.md").write_text("# Top\nSee [bad](#missing-anchor) and [gone](nope.md).\n")
        errs = check_repo(r)
        assert any("ua-demo" in e for e in errs), errs
        assert any("thin-adapter cap" in e for e in errs), errs
        assert any("missing-anchor" in e for e in errs), errs
        assert any("dead link" in e for e in errs), errs
    print("docs-hygiene-check selftest: ok")
    sys.exit(0)

errs = check_repo(root)
if errs:
    for e in errs:
        print(f"FAIL: {e}", file=sys.stderr)
    print(f"docs-hygiene-check: {len(errs)} issue(s) found", file=sys.stderr)
    sys.exit(1)
print("docs-hygiene-check: clean")
PY

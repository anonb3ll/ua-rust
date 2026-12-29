#!/usr/bin/env python3
"""Merge per-crate Cargo integration tests into `tests/it/main.rs` (#3306).

Idempotent, rerunnable script that moves eligible `crates/<crate>/tests/*.rs`
integration-test binaries into `crates/<crate>/tests/it/<mod>.rs` and generates
a single `crates/<crate>/tests/it/main.rs` harness per crate.

Standalone binaries kept separate (auto-detected on every run):
  1. Custom harness (`harness = false` / `required-features` in `Cargo.toml`,
     or a top-level `fn main(`) — e.g. `ua-tools::mcp_gateway`.
  2. Custom global allocator (`#[global_allocator]`) — e.g. `ua-server::board_cost`.
  3. Process-wide environment or working-directory mutation (`set_var`,
     `remove_var`, `set_current_dir`) — e.g. `ua-ingress::no_proxy`,
     `ua-tools::memory_embedder_no_proxy` — or self-reexec (`current_exe()`)
     in the test file or its `tests/<stem>/` submodule directory — e.g.
     `ua-server::factory_scenario`, `ua-tools::skill_sources`.
  4. Targets explicitly named via `--test <name>` in `.github/workflows/ci.yml`
     (unless `--fold-ci-named` is passed, which requires a matching workflow
     change).
  5. Targets explicitly named via `binary(<name>)` in `.config/nextest.toml`
     (e.g. `ua-tools::dispatch_shutdown` with `threads-required = "num-test-threads"`).

Usage:
  scripts/merge-integration-tests.py [--root DIR] [--dry-run] [--check]
                                     [--fold-ci-named]
  scripts/merge-integration-tests.py --verify-lists BEFORE.txt AFTER.txt
"""

import argparse
import re
import shutil
import sys
from pathlib import Path

SHARED_HELPER_DIRS = ("common", "support")

RE_FN_MAIN = re.compile(r"(?m)^(?:async\s+)?fn\s+main\s*\(")
RE_GLOBAL_ALLOC = re.compile(r"#\[global_allocator\]")
RE_PROCESS_MUT = re.compile(
    r"\b(?:std::)?env::(?:set_var|remove_var)\s*\(|\bset_current_dir\s*\("
)
RE_CURRENT_EXE = re.compile(r"\bcurrent_exe\s*\(")
RE_MOD_DECL = re.compile(r"(?m)^([ \t]*)(pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
RE_ATTR_PATH = re.compile(r'(#\[path\s*=\s*")([^"]+)("\])')
RE_INCLUDE = re.compile(r'\b(include_(?:str|bytes)!\s*\(\s*")([^"]+)("\s*\))')
RE_TOML_TEST = re.compile(r"(?ms)^\[\[test\]\]\s*(.*?)(?=^\[|\Z)")
RE_TOML_NAME = re.compile(r'(?m)^name\s*=\s*"([^"]+)"')
RE_TOML_HARNESS_FALSE = re.compile(r"(?m)^harness\s*=\s*false\b")
RE_TOML_REQ_FEATURES = re.compile(r"(?m)^required-features\s*=")
RE_CI_LINE_PKG = re.compile(r"(?:^|\s)-p\s+([A-Za-z0-9_-]+)")
RE_CI_LINE_TESTS = re.compile(r"(?:^|\s)--test\s+([A-Za-z0-9_-]+)")
RE_NEXTEST_PKG = re.compile(r"\bpackage\(\s*([A-Za-z0-9_-]+)\s*\)")
RE_NEXTEST_BIN = re.compile(r"\bbinary\(\s*([A-Za-z0-9_-]+)\s*\)")
RE_INNER_ALLOW_DEAD_CODE = re.compile(r"#!\[allow\([^\]]*\bdead_code\b[^\]]*\)\]")

RUST_KEYWORDS = {
    "as", "async", "await", "break", "const", "continue", "crate", "dyn",
    "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let",
    "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "self",
    "Self", "static", "struct", "super", "trait", "true", "type", "unsafe",
    "use", "where", "while", "main", "common", "support",
}


def ci_named_tests(root: Path) -> set[tuple[str, str]]:
    """Parse `(crate, test_name)` pairs explicitly invoked with `--test` in `.github/workflows/*.yml`."""
    wf_dir = root / ".github" / "workflows"
    found: set[tuple[str, str]] = set()
    if not wf_dir.is_dir():
        return found
    for ci in sorted(wf_dir.glob("*.yml")):
        joined_lines: list[str] = []
        buf = ""
        for raw in ci.read_text(errors="replace").splitlines():
            line = raw.split("#", 1)[0].rstrip()
            if line.endswith("\\"):
                buf += line[:-1] + " "
            else:
                joined_lines.append(buf + line)
                buf = ""
        if buf:
            joined_lines.append(buf)
        for line in joined_lines:
            if "--test " not in line or "cargo " not in line:
                continue
            pkg_m = RE_CI_LINE_PKG.search(line)
            if not pkg_m:
                continue
            pkg = pkg_m.group(1)
            for test_name in RE_CI_LINE_TESTS.findall(line):
                found.add((pkg, test_name))
    return found


def nextest_named_tests(root: Path) -> tuple[set[tuple[str, str]], set[str]]:
    """Parse `binary(<name>)` filters in `.config/nextest.toml`.

    Returns `(scoped_pairs, unscoped_names)` where `scoped_pairs` holds
    `(package, binary)` pairs from lines naming a single `package(...)` and
    `unscoped_names` holds binary names from lines without a unique package.
    """
    cfg = root / ".config" / "nextest.toml"
    scoped: set[tuple[str, str]] = set()
    unscoped: set[str] = set()
    if not cfg.is_file():
        return scoped, unscoped
    for raw in cfg.read_text(errors="replace").splitlines():
        line = raw.split("#", 1)[0]
        bins = RE_NEXTEST_BIN.findall(line)
        if not bins:
            continue
        pkgs = RE_NEXTEST_PKG.findall(line)
        if len(pkgs) == 1:
            for b in bins:
                scoped.add((pkgs[0], b))
        else:
            unscoped.update(bins)
    return scoped, unscoped


def cargo_toml_standalone(crate_dir: Path) -> dict[str, str]:
    """Return `{test_name: reason}` for explicit `[[test]]` targets in Cargo.toml."""
    toml = crate_dir / "Cargo.toml"
    out: dict[str, str] = {}
    if not toml.is_file():
        return out
    text = toml.read_text(errors="replace")
    for m in RE_TOML_TEST.finditer(text):
        block = m.group(1)
        nm = RE_TOML_NAME.search(block)
        if not nm:
            continue
        name = nm.group(1)
        reasons = []
        if RE_TOML_HARNESS_FALSE.search(block):
            reasons.append("harness=false")
        if RE_TOML_REQ_FEATURES.search(block):
            reasons.append("required-features")
        if reasons:
            out[name] = ",".join(reasons)
    return out


def rust_code_mask(text: str) -> bytearray:
    """Return a per-char mask (1 = Rust code, 0 = comment or string/char literal)."""
    n = len(text)
    mask = bytearray(b"\x01" * n)
    i = 0
    while i < n:
        ch = text[i]
        # Line comment: // ... \n
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            start = i
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            mask[start:i] = b"\x00" * (i - start)
            continue
        # Nested block comment: /* ... */
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            start = i
            depth = 1
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            mask[start:i] = b"\x00" * (i - start)
            continue
        # Raw string literal: r#*"..."#*, br#*"..."#*, cr#*"..."#*
        if ch in ("r", "b", "c") and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            j = i
            if ch in ("b", "c") and j + 1 < n and text[j + 1] == "r":
                j += 1
            if text[j] == "r":
                k = j + 1
                while k < n and text[k] == "#":
                    k += 1
                if k < n and text[k] == '"':
                    hashes = k - (j + 1)
                    start = i
                    i = k + 1
                    closing = '"' + ("#" * hashes)
                    end = text.find(closing, i)
                    if end == -1:
                        i = n
                    else:
                        i = end + len(closing)
                    mask[start:i] = b"\x00" * (i - start)
                    continue
        # Regular / byte / c string literal: "...", b"...", c"..."
        if ch == '"':
            start = i - 1 if i > 0 and text[i - 1] in ("b", "c") and (
                i - 1 == 0 or not (text[i - 2].isalnum() or text[i - 2] == "_")
            ) else i
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            mask[start:i] = b"\x00" * (i - start)
            continue
        # Char / byte-char literal (distinguished from lifetimes like 'a / 'static).
        if ch == "'":
            start = i - 1 if i > 0 and text[i - 1] == "b" and (
                i - 1 == 0 or not (text[i - 2].isalnum() or text[i - 2] == "_")
            ) else i
            if i + 2 < n and text[i + 1] == "\\":
                # Escaped char literal: '\'', '\\', '\n', '\x7f', '\u{...}'
                k = i + 2
                if k < n and text[k] == "u" and k + 1 < n and text[k + 1] == "{":
                    close_brace = text.find("}", k + 2)
                    if close_brace != -1 and close_brace + 1 < n and text[close_brace + 1] == "'":
                        i = close_brace + 2
                        mask[start:i] = b"\x00" * (i - start)
                        continue
                elif k < n and text[k] == "x" and k + 3 < n and text[k + 3] == "'":
                    i = k + 4
                    mask[start:i] = b"\x00" * (i - start)
                    continue
                elif k + 1 < n and text[k + 1] == "'":
                    i = k + 2
                    mask[start:i] = b"\x00" * (i - start)
                    continue
            elif i + 2 < n and text[i + 1] != "'" and text[i + 1] != "\n" and text[i + 2] == "'":
                i += 3
                mask[start:i] = b"\x00" * (i - start)
                continue
        i += 1
    return mask


def strip_non_code(text: str, mask: bytearray | None = None) -> str:
    """Replace comments and literals with spaces (preserving newlines)."""
    if mask is None:
        mask = rust_code_mask(text)
    return "".join(ch if (m or ch == "\n") else " " for ch, m in zip(text, mask))


def standalone_reason(
    crate: str,
    tests_dir: Path,
    stem: str,
    text: str,
    toml_special: dict[str, str],
    ci_named: set[tuple[str, str]],
    nextest_scoped: set[tuple[str, str]],
    nextest_unscoped: set[str],
    fold_ci_named: bool,
) -> str | None:
    if stem in toml_special:
        return f"Cargo.toml({toml_special[stem]})"
    sources = [text]
    sub_dir = tests_dir / stem
    if sub_dir.is_dir():
        for sub_file in sorted(sub_dir.rglob("*.rs")):
            sources.append(sub_file.read_text(errors="replace"))
    codes = [strip_non_code(s) for s in sources]
    if RE_FN_MAIN.search(codes[0]):
        return "custom fn main"
    if any(RE_GLOBAL_ALLOC.search(c) for c in codes):
        return "#[global_allocator]"
    if any(RE_PROCESS_MUT.search(c) for c in codes):
        return "mutates process env/cwd"
    if any(RE_CURRENT_EXE.search(c) for c in codes):
        return "re-execs current_exe()"
    if (crate, stem) in nextest_scoped or stem in nextest_unscoped:
        return "named by binary() in .config/nextest.toml"
    if not fold_ci_named and (crate, stem) in ci_named:
        return "named by --test in ci.yml"
    return None


def has_unpathed_submod_dir(tests_dir: Path, stem: str, text: str) -> bool:
    """True when `tests/<stem>/` holds submodules declared via bare `mod <x>;`."""
    sub_dir = tests_dir / stem
    if not sub_dir.is_dir():
        return False
    code = strip_non_code(text)
    lines = code.splitlines()
    for i, line in enumerate(lines):
        m = RE_MOD_DECL.match(line)
        if not m:
            continue
        sub = m.group(3)
        if sub in SHARED_HELPER_DIRS:
            continue
        prev = lines[i - 1].strip() if i > 0 else ""
        if prev.startswith("#[path"):
            continue
        if (sub_dir / f"{sub}.rs").is_file() or (sub_dir / sub / "mod.rs").is_file():
            return True
    return False


def rewrite_moved_test(
    text: str,
    shared_helpers: set[str],
    moved_subdir: str | None,
) -> str:
    """Adapt a moved `tests/<name>.rs` file to live at `tests/it/<name>.rs`.

    Only rewrites real Rust code tokens — never comments or string fixtures.
    """
    mask = rust_code_mask(text)
    replacements: list[tuple[int, int, str]] = []

    # 1. Rewrite bare `mod common;` / `mod support;` (not preceded by `#[path = ...]`)
    # to `use crate::common;` / `use crate::support;`.
    lines = text.splitlines(keepends=True)
    offset = 0
    for i, line in enumerate(lines):
        m = RE_MOD_DECL.match(line)
        if m and m.group(3) in shared_helpers:
            mod_pos = offset + len(m.group(1))
            if mod_pos < len(mask) and mask[mod_pos]:
                prev = lines[i - 1].strip() if i > 0 else ""
                if not prev.startswith("#[path"):
                    indent = m.group(1)
                    vis = m.group(2) or ""
                    helper = m.group(3)
                    nl = "\n" if line.endswith("\n") else ""
                    replacements.append((offset, offset + len(line), f"{indent}{vis}use crate::{helper};{nl}"))
        offset += len(line)

    # 2. Shift relative `#[path = "..."]` in code by one `../`.
    for m in RE_ATTR_PATH.finditer(text):
        if not mask[m.start()]:
            continue
        prefix, rel, suffix = m.group(1), m.group(2), m.group(3)
        if rel.startswith("/"):
            continue
        if moved_subdir and (rel == moved_subdir or rel.startswith(f"{moved_subdir}/")):
            continue
        replacements.append((m.start(), m.end(), f"{prefix}../{rel}{suffix}"))

    # 3. Shift relative `include_str!` / `include_bytes!` in code by one `../`.
    for m in RE_INCLUDE.finditer(text):
        if not mask[m.start()]:
            continue
        prefix, rel, suffix = m.group(1), m.group(2), m.group(3)
        if rel.startswith("/"):
            continue
        if moved_subdir and (rel == moved_subdir or rel.startswith(f"{moved_subdir}/")):
            continue
        replacements.append((m.start(), m.end(), f"{prefix}../{rel}{suffix}"))

    if not replacements:
        return text
    replacements.sort(key=lambda r: r[0])
    out: list[str] = []
    cur = 0
    for start, end, repl in replacements:
        if start < cur:
            continue
        out.append(text[cur:start])
        out.append(repl)
        cur = end
    out.append(text[cur:])
    return "".join(out)


def generate_main_rs(
    crate: str, tests_dir: Path, shared_helpers: list[str], modules: list[str]
) -> str:
    lines = [
        f"//! Consolidated integration-test binary for `{crate}` (#3306).",
        "//!",
        "//! Generated by `scripts/merge-integration-tests.py`. Re-run that script",
        "//! after adding a new integration-test file rather than editing by hand.",
        "",
        "// Previously-separate test binaries may load the same helper via `#[path]`",
        "// or declare an inner module matching their own file stem.",
        "#![allow(clippy::duplicate_mod, clippy::module_inception)]",
        "",
    ]
    for helper in sorted(shared_helpers):
        helper_src = (tests_dir / helper / "mod.rs").read_text(errors="replace")
        if not RE_INNER_ALLOW_DEAD_CODE.search(strip_non_code(helper_src)):
            lines.append("#[allow(dead_code)]")
        lines.append(f'#[path = "../{helper}/mod.rs"]')
        lines.append(f"mod {helper};")
    if shared_helpers:
        lines.append("")
    for mod in sorted(modules):
        lines.append(f"mod {mod};")
    lines.append("")
    return "\n".join(lines)


def update_vocab_allowlist(
    root: Path,
    moved_paths: dict[str, str],
    dry_run: bool,
    check_only: bool,
) -> list[str]:
    """Rewrite moved `crates/<crate>/tests/<name>.rs` entries in vocab-allowlist.txt."""
    issues: list[str] = []
    allowlist = root / "scripts" / "vocab-allowlist.txt"
    if not allowlist.is_file():
        return issues
    orig = allowlist.read_text()
    new_lines: list[str] = []
    changed = False
    for line in orig.splitlines(keepends=True):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            new_lines.append(line)
            continue
        first_tok = stripped.split(None, 1)[0]
        if first_tok in moved_paths:
            new_path = moved_paths[first_tok]
            issues.append(f"vocab-allowlist.txt still references {first_tok} (moved to {new_path})")
            new_lines.append(line.replace(first_tok, new_path, 1))
            changed = True
        else:
            # Also catch already-moved files on `--check` even when no file moved in this pass.
            m = re.match(r"^(crates/([^/]+)/tests/)([A-Za-z0-9_]+\.rs)$", first_tok)
            if m and not (root / first_tok).is_file() and (root / m.group(1) / "it" / m.group(3)).is_file():
                new_path = f"{m.group(1)}it/{m.group(3)}"
                issues.append(f"vocab-allowlist.txt stale path {first_tok} -> {new_path}")
                new_lines.append(line.replace(first_tok, new_path, 1))
                changed = True
            else:
                new_lines.append(line)
    if changed and not dry_run and not check_only:
        allowlist.write_text("".join(new_lines))

    selftest = root / "scripts" / "vocab-check-selftest.sh"
    if selftest.is_file():
        orig_st = selftest.read_text()
        st_changed = False
        st_re = re.compile(r"\b(crates/([^/\s]+)/tests/)([A-Za-z0-9_]+\.rs)\b")

        def st_repl(m: re.Match[str]) -> str:
            nonlocal st_changed
            tests_prefix, _crate, fname = m.groups()
            old_rel = f"{tests_prefix}{fname}"
            new_rel = f"{tests_prefix}it/{fname}"
            if old_rel in moved_paths or (
                not (root / old_rel).is_file() and (root / new_rel).is_file()
            ):
                issues.append(
                    f"vocab-check-selftest.sh still references {old_rel} (moved to {new_rel})"
                )
                st_changed = True
                return new_rel
            return m.group(0)

        updated_st = st_re.sub(st_repl, orig_st)
        if st_changed and not dry_run and not check_only:
            selftest.write_text(updated_st)
    return issues


def update_doc_links(
    root: Path,
    moved_paths: dict[str, str],
    dry_run: bool,
    check_only: bool,
) -> list[str]:
    """Rewrite markdown links under docs/ pointing at moved `crates/*/tests/*.rs` files."""
    issues: list[str] = []
    docs_dir = root / "docs"
    if not docs_dir.is_dir():
        return issues
    link_re = re.compile(r"(\((?:\.\./)+)(crates/([^/]+)/tests/)([A-Za-z0-9_]+\.rs)(\))")
    for md in sorted(docs_dir.rglob("*.md")):
        orig = md.read_text(errors="replace")
        changed = False

        def repl(m: re.Match[str]) -> str:
            nonlocal changed
            prefix, tests_prefix, _crate, fname, suffix = m.groups()
            old_rel = f"{tests_prefix}{fname}"
            new_rel = f"{tests_prefix}it/{fname}"
            if old_rel in moved_paths or (
                not (root / old_rel).is_file() and (root / new_rel).is_file()
            ):
                issues.append(
                    f"{md.relative_to(root).as_posix()} links to moved test {old_rel} (now {new_rel})"
                )
                changed = True
                return f"{prefix}{new_rel}{suffix}"
            return m.group(0)

        updated = link_re.sub(repl, orig)
        if changed and not dry_run and not check_only:
            md.write_text(updated)
    return issues


def parse_nextest_list(path: Path) -> set[tuple[str, str, str]]:
    """Parse `cargo nextest list --message-format oneline --color never`.

    Normalizes merged `(crate::it, mod::rest)` and standalone `(crate::stem, rest)`
    into a canonical `(crate, file_stem, test_name)` triple so before/after sets
    compare 1-to-1.
    """
    entries: set[tuple[str, str, str]] = set()
    for raw in path.read_text(errors="replace").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        binary_id, test_name = parts
        if "::" not in binary_id:
            # Library or bin unit test (`crate` without `::test_bin`): keep exact.
            entries.add((binary_id, "", test_name))
            continue
        crate, target = binary_id.split("::", 1)
        if target == "it":
            if "::" not in test_name:
                raise SystemExit(f"error: merged test {binary_id} {test_name} has no module prefix")
            mod, rest = test_name.split("::", 1)
            entries.add((crate, mod, rest))
        else:
            entries.add((crate, target, test_name))
    return entries


def verify_lists(before_path: Path, after_path: Path) -> int:
    before = parse_nextest_list(before_path)
    after = parse_nextest_list(after_path)
    missing = sorted(before - after)
    extra = sorted(after - before)
    print(f"before: {len(before)} test(s), after: {len(after)} test(s)")
    if missing:
        print(f"MISSING ({len(missing)}):", file=sys.stderr)
        for item in missing[:30]:
            print(f"  - {item[0]}::{item[1]}::{item[2]}", file=sys.stderr)
    if extra:
        print(f"EXTRA ({len(extra)}):", file=sys.stderr)
        for item in extra[:30]:
            print(f"  + {item[0]}::{item[1]}::{item[2]}", file=sys.stderr)
    if missing or extra:
        return 1
    print("OK: exact 1-to-1 test-name bijection")
    return 0


def validate_filter_binaries(
    ci_named: set[tuple[str, str]],
    nextest_scoped: set[tuple[str, str]],
    nextest_unscoped: set[str],
    final_binaries: set[tuple[str, str]],
) -> list[str]:
    """Fail if any `.config/nextest.toml` `binary(...)` or workflow `--test` names a missing binary."""
    issues: list[str] = []
    all_bin_names = {b for _, b in final_binaries}
    for pkg, name in sorted(nextest_scoped):
        if (pkg, name) not in final_binaries:
            issues.append(
                f".config/nextest.toml filter names missing binary `{pkg}::{name}`"
            )
    for name in sorted(nextest_unscoped):
        if name not in all_bin_names:
            issues.append(
                f".config/nextest.toml filter names missing binary `{name}`"
            )
    for pkg, name in sorted(ci_named):
        if (pkg, name) not in final_binaries:
            issues.append(
                f".github/workflows/*.yml --test names missing binary `{pkg}::{name}`"
            )
    return issues


def run_merge(root: Path, dry_run: bool, check_only: bool, fold_ci_named: bool) -> int:
    ci_named = ci_named_tests(root)
    nextest_scoped, nextest_unscoped = nextest_named_tests(root)
    issues: list[str] = []
    moved_paths: dict[str, str] = {}
    final_binaries: set[tuple[str, str]] = set()
    before_binaries = 0
    after_binaries = 0

    for crate_dir in sorted((root / "crates").iterdir()):
        tests_dir = crate_dir / "tests"
        if not tests_dir.is_dir():
            continue
        crate = crate_dir.name
        toml_special = cargo_toml_standalone(crate_dir)
        it_dir = tests_dir / "it"
        existing_it_mods = (
            sorted(p.stem for p in it_dir.glob("*.rs") if p.name != "main.rs")
            if it_dir.is_dir()
            else []
        )

        top_files = sorted(tests_dir.glob("*.rs"))
        before_binaries += len(top_files) + (1 if (it_dir / "main.rs").is_file() else 0)

        standalone: list[tuple[Path, str]] = []
        eligible: list[Path] = []
        for f in top_files:
            text = f.read_text(errors="replace")
            reason = standalone_reason(
                crate,
                tests_dir,
                f.stem,
                text,
                toml_special,
                ci_named,
                nextest_scoped,
                nextest_unscoped,
                fold_ci_named,
            )
            if reason is not None:
                standalone.append((f, reason))
            else:
                if f.stem in RUST_KEYWORDS:
                    raise SystemExit(f"error: {f} stem collides with reserved Rust/module name")
                eligible.append(f)

        total_merged_mods = len(existing_it_mods) + len(eligible)
        for name in toml_special:
            final_binaries.add((crate, name))
        if total_merged_mods <= 1 and not existing_it_mods:
            # Single-file crate (e.g. ua-cost): no binary reduction from merging.
            for f in top_files:
                final_binaries.add((crate, f.stem))
            after_binaries += len(top_files)
            continue

        for p, _ in standalone:
            final_binaries.add((crate, p.stem))
        if total_merged_mods > 0:
            final_binaries.add((crate, "it"))
        after_binaries += len(standalone) + (1 if total_merged_mods > 0 else 0)

        shared_helpers = [
            h for h in SHARED_HELPER_DIRS if (tests_dir / h / "mod.rs").is_file()
        ]
        shared_set = set(shared_helpers)

        for f in eligible:
            rel_old = f.relative_to(root).as_posix()
            rel_new = (it_dir / f.name).relative_to(root).as_posix()
            moved_paths[rel_old] = rel_new
            issues.append(f"unmerged top-level integration test: {rel_old} (should move to {rel_new})")
            if dry_run or check_only:
                continue
            text = f.read_text()
            move_sub = f.stem if has_unpathed_submod_dir(tests_dir, f.stem, text) else None
            rewritten = rewrite_moved_test(text, shared_set, move_sub)
            it_dir.mkdir(parents=True, exist_ok=True)
            (it_dir / f.name).write_text(rewritten)
            f.unlink()
            if move_sub:
                shutil.move(str(tests_dir / move_sub), str(it_dir / move_sub))

        all_mods = sorted(set(existing_it_mods) | {f.stem for f in eligible})
        if all_mods:
            want_main = generate_main_rs(crate, tests_dir, shared_helpers, all_mods)
            main_path = it_dir / "main.rs"
            cur_main = main_path.read_text() if main_path.is_file() else None
            if cur_main != want_main:
                issues.append(
                    f"out-of-date harness: {main_path.relative_to(root).as_posix()} ({len(all_mods)} module(s))"
                )
                if not dry_run and not check_only:
                    it_dir.mkdir(parents=True, exist_ok=True)
                    main_path.write_text(want_main)

        print(
            f"{crate:20s}: merge={len(all_mods):3d} (newly moved={len(eligible):3d})  "
            f"standalone={len(standalone):2d}"
            + (
                "  [" + ", ".join(f"{p.stem}:{r}" for p, r in standalone) + "]"
                if standalone
                else ""
            )
        )

    issues.extend(update_vocab_allowlist(root, moved_paths, dry_run=dry_run, check_only=check_only))
    issues.extend(update_doc_links(root, moved_paths, dry_run=dry_run, check_only=check_only))
    issues.extend(
        validate_filter_binaries(ci_named, nextest_scoped, nextest_unscoped, final_binaries)
    )

    print(f"\nIntegration-test binaries: {before_binaries} -> {after_binaries}")
    if check_only:
        if issues:
            print(f"\nFAIL: {len(issues)} issue(s) found:", file=sys.stderr)
            for item in issues:
                print(f"  - {item}", file=sys.stderr)
            return 1
        print("OK: all eligible integration tests are merged and harnesses are current")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Merge per-crate integration-test binaries into tests/it/main.rs (#3306)."
    )
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--dry-run", action="store_true", help="Print plan without modifying files.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail non-zero if any eligible top-level tests/*.rs or harness is unmerged/stale.",
    )
    parser.add_argument(
        "--fold-ci-named",
        action="store_true",
        help="Also fold targets explicitly named by --test in ci.yml (requires workflow update).",
    )
    parser.add_argument(
        "--verify-lists",
        nargs=2,
        metavar=("BEFORE", "AFTER"),
        type=Path,
        help="Verify 1-to-1 test-name bijection between before/after `cargo nextest list` files.",
    )
    args = parser.parse_args()
    if args.verify_lists:
        return verify_lists(args.verify_lists[0], args.verify_lists[1])
    return run_merge(
        args.root,
        dry_run=args.dry_run,
        check_only=args.check,
        fold_ci_named=args.fold_ci_named,
    )


if __name__ == "__main__":
    raise SystemExit(main())

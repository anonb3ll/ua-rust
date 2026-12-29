#!/usr/bin/env python3
"""Pick the tests a pull request is most likely to break (task #3270).

The four `check-shard` jobs run every test and are the merge gate. This picks
a small set to run beside them, so an author hears about the usual failures
long before a whole shard ends. It is a hint: a test it misses still runs in
the shards, and nothing may treat its result as the gate.

Usage: scripts/likely-tests.py <base> <head> [--root DIR]

Compares two commits and reads the test files from the checkout at --root
(default: this repository), which should be at <head>. Prints the arguments
for `cargo nextest run`, one per line, on stdout, and the reason for each pick
on stderr. Prints nothing on stdout when nothing is picked.

What it picks:
  edited    an integration test file the change edits, or the owner of an edited
            file under tests/<name>/
  helper    a test file with a string literal that resolves to a changed file
            under the same crate's tests/: a shared helper, fixture or snapshot
  reads     the same for any other changed file: these tests check another
            file's source text
  guard     every tests/*_guard.rs, when any file under a crate's src/ changed:
            they scan whole source trees
  unit      the unit tests of each changed source file's module

When more than MAX_FILES test files match, the rules listed first above win and
the rest are named on stderr.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

MAX_FILES = 40
ORDER = ["edited", "helper", "reads", "guard"]
LITERAL = re.compile(r'"([^"\\\n]*[^"\\\n/.][^"\\\n]*\.[A-Za-z0-9]+)"')


def git(root, *args):
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, capture_output=True, text=True, errors="replace"
    ).stdout


def normalize(path):
    """Resolve `.` and `..` without touching the file system; None if it escapes."""
    out = []
    for part in PurePosixPath(path).parts:
        if part == "..":
            if not out:
                return None
            out.pop()
        elif part != ".":
            out.append(part)
    return "/".join(out)


def referenced(literal, crate, in_it=False):
    """Every repository path a literal in a crate's test file can mean."""
    bases = ("", "crates", f"crates/{crate}", f"crates/{crate}/tests")
    if in_it:
        bases = (*bases, f"crates/{crate}/tests/it")
    return {normalize(f"{base}/{literal}" if base else literal) for base in bases}


def iter_test_files(root):
    """Yield `(crate, stem, in_it, file_path)` for standalone and merged `tests/it/` files."""
    for crate_dir in sorted((root / "crates").iterdir()):
        tests_dir = crate_dir / "tests"
        if not tests_dir.is_dir():
            continue
        crate = crate_dir.name
        for file in sorted(tests_dir.glob("*.rs")):
            yield crate, file.stem, False, file
        it_dir = tests_dir / "it"
        if it_dir.is_dir():
            for file in sorted(it_dir.glob("*.rs")):
                if file.name == "main.rs":
                    continue
                yield crate, file.stem, True, file


def unit_filter(root, path):
    """A nextest filter for the unit tests of one source file's module, or None."""
    _, crate, _, *rest = path.split("/")
    if rest[0] == "bin" or not (root / path).is_file():
        return None
    kind = "lib" if (root / "crates" / crate / "src/lib.rs").is_file() and rest != ["main.rs"] else "bin"
    parts = [*rest[:-1], rest[-1].removesuffix(".rs")]
    if parts[-1] in ("mod", "lib", "main"):
        parts.pop()
    prefix = "::".join(parts or ["tests"])
    return f"(package({crate}) & kind({kind}) & test(/^{prefix}::/))"


def pick(root, base, head):
    changed = git(root, "diff", "--no-renames", "--name-only", base, head).split("\n")
    changed = {p for p in changed if p}
    sources = {p for p in changed if re.match(r"crates/[^/]+/src/", p)}

    picks = {}
    for crate, stem, in_it, file in iter_test_files(root):
        path = file.relative_to(root).as_posix()
        text = file.read_text(errors="replace")
        literals = set(LITERAL.findall(text))
        paths = set().union(*(referenced(x, crate, in_it=in_it) for x in literals)) if literals else set()
        own_trees = (
            (f"crates/{crate}/tests/it/{stem}/", f"crates/{crate}/tests/{stem}/")
            if in_it
            else (f"crates/{crate}/tests/{stem}/",)
        )
        hits = sorted(paths & changed)
        helpers = [h for h in hits if h.startswith(f"crates/{crate}/tests/")]
        if path in changed or any(any(p.startswith(t) for t in own_trees) for p in changed):
            why = ("edited", "this change edits it")
        elif helpers:
            why = ("helper", helpers[0])
        elif hits:
            why = ("reads", hits[0])
        elif sources and stem.endswith("_guard"):
            why = ("guard", "scans source trees")
        else:
            continue
        picks[(crate, stem, in_it)] = why

    ranked = sorted(picks, key=lambda k: (ORDER.index(picks[k][0]), k))
    units = {p: f for p in sorted(sources) if p.endswith(".rs") and (f := unit_filter(root, p))}
    return ranked[:MAX_FILES], ranked[MAX_FILES:], picks, units


def main():
    parser = argparse.ArgumentParser(description="Pick the tests a pull request most likely breaks.")
    parser.add_argument("base")
    parser.add_argument("head")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args()

    kept, dropped, picks, units = pick(args.root, args.base, args.head)
    for key in kept:
        crate, name, in_it = key
        rule, detail = picks[key]
        label = f"{crate}::it::{name}" if in_it else f"{crate}::{name}"
        print(f"{rule:8} {label}  ({detail})", file=sys.stderr)
    for path in units:
        print(f"unit     {path}", file=sys.stderr)
    if dropped:
        names = " ".join(f"{c}::it::{n}" if it else f"{c}::{n}" for c, n, it in dropped)
        print(f"over the {MAX_FILES}-file limit, left to the shards: {names}", file=sys.stderr)

    filters = [
        f"(binary_id({crate}::it) & test(/^{name}::/))" if in_it else f"binary_id({crate}::{name})"
        for crate, name, in_it in kept
    ] + list(units.values())
    if not filters:
        print("no likely tests; the shards still run everything", file=sys.stderr)
        return
    out = []
    test_targets = sorted({"it" if in_it else name for _, name, in_it in kept})
    for name in test_targets:
        out += ["--test", name]
    if any("kind(lib)" in f for f in units.values()):
        out.append("--lib")
    if any("kind(bin)" in f for f in units.values()):
        out.append("--bins")
    print("\n".join([*out, "-E", " | ".join(filters)]))


if __name__ == "__main__":
    main()

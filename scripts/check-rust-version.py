#!/usr/bin/env python3
"""Check that CI and release builds all name the same exact Rust version.

Every `dtolnay/rust-toolchain` step in .github/workflows/ must set `toolchain:`
to one X.Y.Z version, the same in every step. Without it the action installs
the newest stable, so a Rust release changes CI and the release compiler with no
commit. Only the `msrv` step may differ: it takes its version from Cargo.toml.
The container images that build ua must name the same X.Y.Z: a floating tag
such as `rust:1.100-trixie` moves to a new patch release with no commit.

    scripts/check-rust-version.py              # check this repository
    scripts/check-rust-version.py --self-test
"""

import pathlib
import re
import sys

ACTION = re.compile(r"^(\s*)-?\s*uses:\s*['\"]?dtolnay/rust-toolchain@")
TOOLCHAIN = re.compile(r"^\s+toolchain:\s*(.+?)\s*(?:#.*)?$")
MSRV = "${{ steps.msrv.outputs.toolchain }}"
IMAGES = {
    "deploy/docker/Dockerfile": re.compile(r"^FROM rust:(\d+(?:\.\d+)*)", re.M),
    "deploy/cloudbuild/ci.yaml": re.compile(r"^\s*_RUST_IMAGE: rust:(\d+(?:\.\d+)*)", re.M),
}


def step_toolchains(text):
    """Yield (line number, `toolchain:` value or None) for each action step."""
    lines = text.splitlines()
    for number, line in enumerate(lines):
        if not ACTION.match(line):
            continue
        # The step starts at the nearest `- ` at or above this line and ends at
        # the next line indented no deeper than that dash.
        start = number
        while not re.match(r"\s*- ", lines[start]):
            start -= 1
        dash = len(lines[start]) - len(lines[start].lstrip())
        value = None
        for offset, inner in enumerate(lines[start:]):
            indent = len(inner) - len(inner.lstrip())
            if offset and inner.strip() and indent <= dash:
                break
            if found := TOOLCHAIN.match(inner):
                value = found[1].strip("'\"")
        yield number + 1, value


def problems(workflows, images):
    """Return (errors, version) for {path: text} maps."""
    errors, versions = [], {}
    for path, text in workflows.items():
        for line, value in step_toolchains(text):
            where = f"{path}:{line}"
            if value == MSRV:
                continue
            if value is None or not re.fullmatch(r"\d+\.\d+\.\d+", value):
                errors.append(f"{where}: set `toolchain:` to an exact X.Y.Z version (found {value})")
            else:
                versions.setdefault(value, []).append(where)
    if len(versions) > 1:
        errors += [f"{', '.join(at)}: Rust {v}; all steps must agree" for v, at in versions.items()]
    if not versions and not errors:
        errors.append("no pinned rust-toolchain step found in .github/workflows")
    if len(versions) != 1:
        return errors, None
    version = next(iter(versions))
    for path, text in images.items():
        found = IMAGES[path].search(text)
        if not found or found[1] != version:
            errors.append(f"{path}: Rust image is {found and found[1]}, CI uses {version}")
    return errors, version


def self_test():
    def step(value):
        with_block = f"        with:\n          toolchain: {value}\n" if value else ""
        return f"      - uses: dtolnay/rust-toolchain@abc # stable\n{with_block}      - run: x\n"

    docker, build = IMAGES
    images = {docker: "FROM rust:1.90.1-trixie AS b\n", build: "  _RUST_IMAGE: rust:1.90.1-trixie@x\n"}
    floating = {**images, docker: "FROM rust:1.90-trixie AS b\n"}
    old_patch = {**images, build: "  _RUST_IMAGE: rust:1.90.0-trixie@x\n"}
    later = "      - uses: dtolnay/rust-toolchain@abc\n      - uses: other@x\n        with:\n          toolchain: 1.90.1\n"
    named = "      - name: Rust\n        uses: dtolnay/rust-toolchain@abc\n        with:\n          toolchain: 1.90.1\n"
    cases = [
        ("same version", step("1.90.1") * 2, images, True),
        ("msrv step", step("1.90.1") + step(MSRV), images, True),
        ("named step", named, images, True),
        ("no version", step("1.90.1") + step(None), images, False),
        ("version belongs to the next step", step("1.90.1") + later, images, False),
        ("floating", step("stable"), images, False),
        ("two versions", step("1.90.1") + step("1.91.0"), images, False),
        ("old image", step("1.91.0"), images, False),
        ("floating image tag", step("1.90.1"), floating, False),
        ("image on an older patch", step("1.90.1"), old_patch, False),
        ("no steps", "      - run: x\n", images, False),
    ]
    failed = [n for n, text, img, ok in cases if (not problems({"w.yml": text}, img)[0]) != ok]
    for name in failed:
        print(f"self-test failed: {name}", file=sys.stderr)
    print(f"rust-version self-test: {len(cases) - len(failed)}/{len(cases)} ok")
    return 1 if failed else 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    root = pathlib.Path(__file__).resolve().parent.parent
    found = sorted(p for p in (root / ".github/workflows").iterdir() if p.suffix in {".yml", ".yaml"})
    workflows = {str(p.relative_to(root)): p.read_text() for p in found}
    errors, version = problems(workflows, {p: (root / p).read_text() for p in IMAGES})
    for error in errors:
        print(f"::error::{error}", file=sys.stderr)
    if not errors:
        print(f"rust-version: every workflow builds with Rust {version}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

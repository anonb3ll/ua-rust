# Evidence bundle test vectors

Vectors for [the evidence bundle spec](../SPEC.md), version 1.0.

- `bundles/<name>/` is one bundle directory.
- `trust/*.json` are trust files (spec §4.4). Every vector names the one to
  verify with; `null` means no trust at all.
- `expected.json` lists every vector: `name`, `description`, `rule` (the
  spec section it exercises), `trust`, and the `exit` and `reason` a core
  verifier must produce. `reason` is `null` for exit 0.

The `valid-*` bundles verify. Every other bundle starts from a valid one,
breaks exactly one rule, and is then re-sealed (file digests, counts,
manifest digest, `manifest.sig` and, where the change needs it, the
checkpoint and receipt ids) so that no earlier rule fails first. Exit codes:
`0` verified, `1` refused, `2` cannot verify (spec §9.2).

The files are byte-exact; `.gitattributes` keeps git from rewriting line
endings, which would break every digest.

## Keys

All keys are test keys derived from fixed seeds, published here on purpose.
Never use them for anything else.

| Key | Ed25519 seed | Use |
|---|---|---|
| `k-fixture-1` | 32 bytes of `0x42` | Checkpoint and manifest signatures (in `trust/trust.json`) |
| `k-unknown-99` | 32 bytes of `0x99` | A key no trust file holds |
| git anchor key | 32 bytes of `0x5a` | Signs anchor commits (pinned in `trust/trust.json`) |
| other git key | 32 bytes of `0x77` | An anchor signer nobody pinned |

## Running them

With the standalone verifier:

```sh
cargo run -p ua-verify -- spec/evidence/vectors/bundles/valid-hub \
  --trust-file spec/evidence/vectors/trust/trust.json
```

The repository runs every vector against both verifiers:
`cargo test -p ua-verify --test it vectors::` and
`cargo test -p ua-store --test it spec_vectors::`.

## Regenerating

The vectors are built from the reference exporter's fixtures
(`crates/ua-store/tests/fixtures/evidence_bundles/`, `good_hub` and
`good_org`), converted to bundle formats v2 and v3, by an ignored test:

```sh
cargo test -p ua-verify --test it vectors::regenerate_vectors -- --ignored
```

Signing is deterministic, so regenerating unchanged inputs leaves every
file as it is.

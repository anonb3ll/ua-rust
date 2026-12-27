# Check an evidence bundle

`ua-verify` checks an evidence bundle exported from a `ua` hub. It is one small
program. It needs no hub, no account and no network, and it shares no code with
the hub that wrote the bundle.

This guide is also the `README.md` inside the download.

## Get it

Each release has one archive per platform, `ua-verify-<target>.tar.gz`, on the
[releases page](https://github.com/anonb3ll/ua-rust/releases):

| Your computer | `<target>` |
|---|---|
| Linux, x86-64 | `x86_64-unknown-linux-gnu` |
| Linux, ARM64 | `aarch64-unknown-linux-gnu` |
| macOS, Apple silicon | `aarch64-apple-darwin` |

Download the archive and `SHA256SUMS` from the same release, then check and
unpack it:

```sh
target=x86_64-unknown-linux-gnu
base=https://github.com/anonb3ll/ua-rust/releases/latest/download
curl -fLO "$base/ua-verify-$target.tar.gz" -O "$base/SHA256SUMS"
grep " ua-verify-$target.tar.gz\$" SHA256SUMS | sha256sum -c   # macOS: shasum -a 256 -c
tar -xzf "ua-verify-$target.tar.gz"
cd "ua-verify-$target"
./ua-verify --version
```

To check where the archive was built as well, use the GitHub CLI:

```sh
gh attestation verify "ua-verify-$target.tar.gz" -R anonb3ll/ua-rust
```

With Rust installed, you can build it from source instead:

```sh
cargo install --locked --git https://github.com/anonb3ll/ua-rust ua-verify
```

## Try the samples

The archive holds two sample bundles and the trust file for both. Their keys
are published test keys, so use them for nothing else.

```sh
./ua-verify samples/valid --trust-file samples/trust.json     # verified (exit 0)
./ua-verify samples/altered --trust-file samples/trust.json   # refused (exit 1)
```

One row of `samples/altered` was changed after it was recorded, and the bundle
was signed again. The verifier still finds the row.

## Check a real bundle

Get two things from the organization that sent the bundle:

- the bundle, a directory with `manifest.json` in it;
- its public key and key id, **by another route than the bundle**. A key that
  arrives with the bundle proves nothing, because whoever altered the bundle
  could have replaced the key too.

```sh
./ua-verify path/to/bundle --anchor-key-id <key id> --anchor-key <64 hex characters>
```

If you keep checking bundles from the same organization, put the key in a trust
file and pass `--trust-file`. `samples/trust.json` shows the format. Add
`--json` for the full verdict.

## Read the result

| Exit | Meaning |
|---|---|
| `0` | Verified: the bundle is intact, and the key you trust signed it. |
| `1` | Refused: something was altered, removed or signed by a revoked key. The reason is printed. |
| `2` | Cannot verify: a file, a signature or a trusted key is missing. This is not a pass. |

## What a pass doesn't tell you

- **The hub's statements are still the hub's.** The check shows that the record
  is unchanged since it was signed. It can't show that what the hub recorded
  was true, or what happened outside the hub.
- **Some rows are withheld.** A row with private content is replaced by its
  hash. You can see that the row exists, not what it says. `--json` gives the
  count as `redacted_events`.
- **The end of the record isn't proven.** A bundle can stop early. Compare it
  with a later signed checkpoint if you hold one.
- **Some checks are left out.** The output lists them after `not checked`. For
  example, `ua-verify` doesn't follow an artifact back to its task. The hub's
  own `ua evidence verify --bundle` runs those checks.

The rules behind each check are in the
[bundle specification](https://github.com/anonb3ll/ua-rust/blob/main/spec/evidence/SPEC.md).

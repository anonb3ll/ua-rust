# Changelog fragments

Do not edit `CHANGELOG.md` in a pull request. Add your entries to a fragment
here instead: `changelog.d/<task-id>.md`, named after the task the change
belongs to (for example `2953.md`). One landing then no longer conflicts with
every other open pull request.

## Format

A fragment holds one or more CHANGELOG bullet entries, written exactly as they
will read in the `[Unreleased]` section of `CHANGELOG.md`:

- Each entry starts with `- ` and continues with a two-space indent.
- Wrap at 80 columns or less.
- Name the task, as the existing entries do: `Hub inbox routes (task #2919):`.
- No blank lines between entries.

Entries go under `### Added` by default. To file them elsewhere, put a
`### <Section>` line before them, naming one of the headings `[Unreleased]`
already has (`Added`, `Fixed`, `Changed`, `Behaviour changes`, `Security`).
A fragment may use several sections:

```markdown
### Fixed

- `ua backup --dir` keeps the newest snapshot when the directory is full
  (task #1234).

### Security

- The login page sets `Cache-Control: no-store` (task #1234).
```

`README.md` is the only file here that is not a fragment. A later pull request
for the same task edits that task's fragment.

## Checking and folding

```sh
scripts/changelog-compile.sh --check   # validate the fragments, change nothing
scripts/changelog-compile.sh           # fold them in (release time only)
```

`--check` fails when a fragment is empty, its name is not a task id, its
entries do not start with a `- ` bullet, or a `### ` line names a section
`[Unreleased]` does not have. The `vocab` CI job runs
`scripts/changelog-gate.sh`, which runs that check and fails a pull request
that edits `CHANGELOG.md` directly, unless it is a release compile (it deletes every
fragment and leaves none) or its number is in
`scripts/changelog-grandfathered.txt`.

Folding runs by hand when a release is cut (`docs/operations.md`, section 9).
It takes the fragments in ascending task-id order and puts each fragment's
entries at the top of their section, so the newest task reads first, as the
file does today. It deletes the fragments it folded, so a second run adds
nothing.

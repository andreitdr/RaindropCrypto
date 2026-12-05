# CI & releases

Two GitHub Actions workflows live in [`.github/workflows/`](../.github/workflows).

## `ci.yml` — build and test

Runs on every push to `main` and `internal`, and as the first stage of `release.yml`
(`workflow_call`). A newer push cancels a run still in progress. Both jobs use
`dtolnay/rust-toolchain@stable` and `Swatinem/rust-cache@v2`.

| Job | Does |
|---|---|
| `build` | `cargo build --workspace --all-targets --locked` on `ubuntu-latest`, `macos-latest` and `windows-latest` (`fail-fast: false`; Windows gets Strawberry Perl, NASM and a short `CARGO_TARGET_DIR` for the vendored OpenSSL) |
| `test` | after `build`: `cargo test --workspace --locked` |

`--locked` means `Cargo.lock` is authoritative: a dependency bump has to be committed, it cannot
happen on the runner. `test` runs on `ubuntu-latest` only. Android and iOS are not built here — the
client's CI compiles this workspace for both through its build hook, with the same lints. What the tests
cover is in [Testing & building](testing.md).

**Warnings are errors.** `Cargo.toml`'s `[workspace.lints.rust]` sets `warnings = "deny"`, and every
crate opts in with `[lints] workspace = true`, so a warning fails `cargo build` locally, on every CI
platform, and inside the client's build hook (crates.io dependencies are exempt: cargo caps their
lints). A failing `build` stops `release.yml`, so **no release is published while any platform has a
compilation error or a warning**. Fix the warning; do not `#[allow]` it to get a build through unless
the code is right and the lint is wrong, and then say why in a comment next to the `allow`.

Clippy and `cargo fmt` are **not** run in CI; run them before pushing:

```bash
cargo clippy --all-targets && cargo fmt --all
```

## `release.yml` — package and publish

Triggered by a pushed version tag matching `v[0-9]+.[0-9]+.[0-9]+` (a release, tagged on `main`) or
`v[0-9]+.[0-9]+.[0-9]+-beta.[0-9]+` (a [beta](#betas), tagged on `internal`).

1. **`ci`** — reruns `ci.yml` against the tagged commit; any compilation error or warning on any
   platform stops the release here.
2. **`package`** — on `ubuntu-latest` and `macos-latest`: `cargo build --release --locked -p
   raindrop_crypto_ffi`, then tars whatever of `libraindrop_crypto_ffi.{so,dylib,a}` exists into
   `RaindropCrypto-<version>-<linux|macos>.tar.gz`.
3. **`release`** — reads the changelog from the annotated tag (its message minus the subject line,
   written there by `release.sh`) and runs `gh release create <tag> dist/* --verify-tag
   --notes-file notes.md`, so the changelog becomes the release notes. A lightweight tag pushed by
   hand carries none, and the release falls back to `--generate-notes`.

These artefacts are a convenience for anything that wants a prebuilt library. **The Flutter client
does not use them**: it compiles this workspace from source through
[`native/raindrop_crypto_builder`](../../RaindropClient/docs/crypto.md#building), from the sibling
checkout — on CI, from this repository's current `main` (for the client's `main` and release tags)
or `internal` (otherwise, including beta tags) rather than a matching tag.

Each project is tagged in its own repository, and the workflow comments point at a `release.sh` in
the folder that holds all three checkouts. That script is not part of this repository. Every release
it makes carries a changelog: drafted from the commit subjects since the previous tag (editable before
tagging) or taken from `--notes-dir DIR/<Repo>.md`. Tagging by hand
(`git tag vYY.M.P && git push origin vYY.M.P`, or a `-beta.N` tag) triggers the same workflow; use an annotated tag
(`git tag -a vYY.M.P --cleanup=verbatim -F notes`) to keep the changelog.

Versions are dates, **YY.M.P**, tagged `vYY.M.P`: the year's last two digits, the month (January is
1) and a patch number counting that month's releases from 0. The first release in November 2026 is
`v26.11.0`, the next `v26.11.1`, the first in January 2027 `v27.1.0`. `release.sh` works the version
out from the date and gives every repository the same one. The releases and tags from before this
scheme (`v1.0.0` to `v2.2.1`, and `v0.2.2.2`) were deleted.

## Betas

`internal` is the base branch: changes go there, and `main` only receives `internal` when releasing.
`release.sh` picks the kind of release from the branch the checkouts are on:

| On | Tag | GitHub release |
|---|---|---|
| `internal` | `vYY.M.P-beta.N` | Pre-release "YY.M.P Beta N", for testers only |
| `main` (after merging `internal`) | `vYY.M.P` | The release |

A beta is of the next version. `N` counts from 1 and starts again after each release, or when the
month changes; beta tags do not use up a patch number. The workflow publishes it as a pre-release
that is never marked as the latest release, with a warning above the notes that it is for testers
only and not ready for production. A beta's drafted changelog starts from the previous release or
beta, a release's from the previous release.

All the repositories, including RaindropProto (which is not tagged), must be on the same branch,
clean and in sync with origin, so a beta cannot be tagged until `internal` is pushed.

## What CI does not do

- No crates.io publish: both crates are `publish = false`.
- No Windows or Android artefacts (see [Roadmap](roadmap.md)).
- No clippy, rustfmt, audit or coverage gate (compiler warnings *are* a gate, see above).
- No PR trigger: `push` to `main` and `internal` only.

## Related

- [Testing & building](testing.md) — the toolchain, the commands, what the tests cover.
- The client's [crypto doc](../../RaindropClient/docs/crypto.md) — how the app compiles this crate,
  and the `flutter_rust_bridge` version pin the three places must agree on.
- The other projects' pipelines: [RaindropServer](../../RaindropServer/docs/ci-and-releases.md),
  [RaindropClient](../../RaindropClient/docs/ci-and-releases.md).

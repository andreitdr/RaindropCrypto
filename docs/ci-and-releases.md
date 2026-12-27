# CI & releases

What the two GitHub Actions workflows in [`.github/workflows/`](../.github/workflows) do, how a release or a beta is
made, and why the client does not use the libraries a release publishes.

## Contents

- [`ci.yml`: build and test](#ciyml-build-and-test)
  - [Jobs](#jobs)
  - [Warnings are errors](#warnings-are-errors)
  - [Before pushing](#before-pushing)
- [`release.yml`: package and publish](#releaseyml-package-and-publish)
  - [Stages](#stages)
  - [Who uses the artefacts](#who-uses-the-artefacts)
- [Making a release](#making-a-release)
  - [`release.sh`](#releasesh)
  - [Version numbers](#version-numbers)
  - [Betas](#betas)
- [What CI does not do](#what-ci-does-not-do)
- [Related](#related)

## `ci.yml`: build and test

It runs on every push to `main` and `internal`, and as the first stage of `release.yml` (`workflow_call`). A newer push
cancels a run still in progress.

### Jobs

Both jobs use `dtolnay/rust-toolchain@stable` and `Swatinem/rust-cache@v2`.

| Job | Runs on | Does |
|---|---|---|
| `build` | `ubuntu-latest`, `macos-latest`, `windows-latest` (`fail-fast: false`) | `cargo build --workspace --all-targets --locked` |
| `test` | `ubuntu-latest`, after `build` | `cargo test --workspace --locked` |

On Windows the vendored OpenSSL needs Strawberry Perl, NASM and a short `CARGO_TARGET_DIR`, which the job sets up.

`--locked` makes `Cargo.lock` authoritative. A dependency bump has to be committed; it cannot happen on the runner.

Android and iOS are not built here. The client's CI compiles this workspace for both through its build hook, with the
same lints. What the tests cover is in [Testing & building](testing.md).

### Warnings are errors

`[workspace.lints.rust]` in `Cargo.toml` sets `warnings = "deny"`, and every crate opts in with
`[lints] workspace = true`. A warning therefore fails `cargo build` locally, on every CI platform and inside the
client's build hook. Dependencies from crates.io are exempt, because cargo caps their lints.

A failing `build` stops `release.yml`, so **no release is published while any platform has a compilation error or a
warning**. Fix the warning. Do not `#[allow]` it to get a build through unless the code is right and the lint is
wrong, and then say why in a comment next to the `allow`.

### Before pushing

CI runs neither Clippy nor `cargo fmt`, so run them yourself:

```bash
cargo clippy --all-targets && cargo fmt --all
```

Then undo the formatter's change to the generated `frb_generated.rs`; see
[Testing and building](testing.md#building).

## `release.yml`: package and publish

A pushed version tag starts it:

| Tag | What it is |
|---|---|
| `v[0-9]+.[0-9]+.[0-9]+` | A release, tagged on `main` |
| `v[0-9]+.[0-9]+.[0-9]+-beta.[0-9]+` | A [beta](#betas), tagged on `internal` |

### Stages

1. **`ci`** reruns `ci.yml` against the tagged commit. Any compilation error or warning on any platform stops the
   release here.
2. **`package`** runs on `ubuntu-latest` and `macos-latest`. It runs
   `cargo build --release --locked -p raindrop_crypto_ffi`, then tars whichever of
   `libraindrop_crypto_ffi.{so,dylib,a}` exist into `RaindropCrypto-<version>-<linux|macos>.tar.gz`.
3. **`release`** reads the changelog from the annotated tag (its message minus the subject line, written there by
   `release.sh`) and runs `gh release create <tag> dist/* --verify-tag --notes-file notes.md`, so the changelog becomes
   the release notes. A lightweight tag pushed by hand carries none, and the release falls back to `--generate-notes`.

### Who uses the artefacts

They are a convenience for anything that wants a prebuilt library. **The Flutter client does not use them.** It
compiles this workspace from source through
[`native/raindrop_crypto_builder`](../../RaindropClient/docs/crypto.md#building), from the sibling checkout. On CI that
checkout is not a matching tag: it is this repository's current `main` for the client's `main` and release tags, and
its current `internal` for everything else, beta tags included.

## Making a release

### `release.sh`

Each project is tagged in its own repository by a `release.sh` in the folder that holds the checkouts side by side.
That script is not part of this repository.

Every release it makes carries a changelog. It is drafted from the commit subjects since the previous tag, and can be
edited before tagging, or it is taken from `--notes-dir DIR/<Repo>.md`.

All the repositories have to be on the same branch, clean and in sync with origin. That includes RaindropProto, which
is not tagged. So a beta cannot be tagged until `internal` is pushed.

Tagging by hand (`git tag vYY.M.P && git push origin vYY.M.P`, or a `-beta.N` tag) starts the same workflow. Use an
annotated tag (`git tag -a vYY.M.P --cleanup=verbatim -F notes`) to keep the changelog.

### Version numbers

Versions are dates, **YY.M.P**, tagged `vYY.M.P`: the year's last two digits, the month (January is 1), and a patch
number counting that month's releases from 0. The first release in November 2026 is `v26.11.0`, the next `v26.11.1`,
the first in January 2027 `v27.1.0`. `release.sh` works the version out from the date and gives every repository the
same one.

The releases and tags from before this scheme (`v1.0.0` to `v2.2.1`, and `v0.2.2.2`) were deleted.

### Betas

`internal` is the base branch: changes go there, and `main` only receives `internal` when releasing. `release.sh` picks
the kind of release from the branch the checkouts are on:

| On | Tag | GitHub release |
|---|---|---|
| `internal` | `vYY.M.P-beta.N` | Pre-release "YY.M.P Beta N", for testers only |
| `main` (after merging `internal`) | `vYY.M.P` | The release |

A beta is of the next version. `N` counts from 1 and starts again after each release, or when the month changes. Beta
tags do not use up a patch number.

The workflow publishes a beta as a pre-release that is never marked as the latest release, with a warning above the
notes that it is for testers only and not ready for production. A beta's drafted changelog starts from the previous
release or beta, and a release's from the previous release.

## What CI does not do

- It publishes nothing to crates.io: all three crates are `publish = false`.
- It makes no Windows or Android artefacts (see [Roadmap](roadmap.md)).
- It has no Clippy, rustfmt, audit or coverage gate. Compiler warnings *are* a gate, as above.
- It has no PR trigger, only `push` to `main` and `internal`.

## Related

- [Testing & building](testing.md): the toolchain, the commands, what the tests cover.
- The client's [crypto doc](../../RaindropClient/docs/crypto.md): how the app compiles this crate. The
  `flutter_rust_bridge` version everything must agree on is in [Flutter bridge](flutter-bridge.md#the-version-pin).
- The other projects' pipelines: [RaindropServer](../../RaindropServer/docs/ci-and-releases.md),
  [RaindropClient](../../RaindropClient/docs/ci-and-releases.md).

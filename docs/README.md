# RaindropCrypto documentation

RaindropCrypto is the end-to-end encryption core of Raindrop, a decentralised, self-hosted chat platform. It is written
in Rust on **MLS** (RFC 9420) through OpenMLS, and runs entirely on clients. The
[server](../../RaindropServer/docs/README.md) never holds a private key and never links this code.

The repository also holds the client's [camera effects](video-effects.md). They have nothing to do with encryption, but
they are Rust that has to be built for the client's platforms, and this workspace's build already does that.

These pages describe the code as it is today, one area per page. If you are new to it, start with the
[Architecture overview](architecture-overview.md). The [Roadmap](roadmap.md) says what is and is not built.

## The four Raindrop projects

Raindrop is four repositories, checked out side by side in one folder:

| Project | What it is | Its docs |
|---|---|---|
| **RaindropCrypto** (this one) | The end-to-end encryption core: Rust, MLS over OpenMLS, no networking | You are here |
| [RaindropServer](../../RaindropServer/README.md) | The self-hosted .NET backend. It carries bytes it cannot read: ciphertext, group state, the sealed root and vault, pairing blobs | [Server docs](../../RaindropServer/docs/README.md), [its E2EE side](../../RaindropServer/docs/e2ee.md) |
| [RaindropClient](../../RaindropClient/README.md) | The Flutter app and the only caller of this code. It compiles `raindrop_crypto_ffi` into itself | [Client docs](../../RaindropClient/docs/README.md), [its crypto page](../../RaindropClient/docs/crypto.md) |
| [RaindropProto](../../RaindropProto/README.md) | The gRPC services and protobuf messages the client and server exchange. This code does not use it | [Proto docs](../../RaindropProto/docs/README.md) |

This core shares byte formats with the server, not code. A change to a format in [Wire contracts](wire-contracts.md) has to
be made at the same time in every project that reads it.

## Contents

### Getting started

- [Architecture overview](architecture-overview.md): the three crates, every module of the core, and what it leaves to its
  caller.
  - [What the core does, and does not do](architecture-overview.md#what-the-core-does-and-does-not-do)
  - [Modules](architecture-overview.md#modules)
  - [How a `Session` is used](architecture-overview.md#how-a-session-is-used)
  - [Errors](architecture-overview.md#errors)
- [Testing & building](testing.md): the toolchain, the commands, and what the tests cover.
  - [Building](testing.md#building)
  - [Multi-device tests](testing.md#multi-device-tests)
  - [Testing from the client](testing.md#testing-from-the-client)

### Identity and devices

- [Identity & trust](identity-and-trust.md): user identity keys, the certificates that tie devices to them, and how both are
  checked.
  - [Credential validation](identity-and-trust.md#credential-validation)
  - [Changed identity keys](identity-and-trust.md#changed-identity-keys), and pinning
  - [Safety numbers](identity-and-trust.md#safety-numbers)
  - [Session binding](identity-and-trust.md#session-binding)
- [Root identity, vault and pairing](root-identity.md): the one root secret behind a person's accounts, and what is derived
  and sealed from it.
  - [The root secret](root-identity.md#the-root-secret)
  - [Signing in](root-identity.md#signing-in) without a password
  - [Recovery](root-identity.md#recovery), [the vault](root-identity.md#the-vault) and [the app PIN](root-identity.md#the-app-pin)
  - [Pairing a device](root-identity.md#pairing-a-device)
  - [Replacing the identity](root-identity.md#replacing-the-identity) after a theft
- [Device sync](device-sync.md): how one person's paired devices keep each other's message history the same.
  - [Comparing two stores](device-sync.md#comparing-two-stores-syncrs): the log, and the offer, want, records and apply steps
  - [The encrypted connection](device-sync.md#the-encrypted-connection-channelrs), over Noise
  - [What does not follow](device-sync.md#what-does-not-follow)
  - [Limits](device-sync.md#limits)

### Messages and data

- [Groups & messages](groups-and-messages.md): MLS groups, and encrypting and receiving messages in them.
  - [Key packages](groups-and-messages.md#key-packages)
  - [Commits and epochs](groups-and-messages.md#commits-and-epochs)
  - [Joining](groups-and-messages.md#joining)
  - [Sending and receiving](groups-and-messages.md#sending-and-receiving), and
    [why there is a message cache](groups-and-messages.md#why-there-is-a-message-cache)
  - [Exported secrets](groups-and-messages.md#exported-secrets)
- [Attachments](attachments.md): how a shared file is encrypted, with a key of its own.
  - [Format: `raindrop/attachment/v1`](attachments.md#format-raindropattachmentv1), in chunks
  - [The length contract](attachments.md#the-length-contract) with the server
- [Local store](local-store.md): the encrypted SQLCipher database each device keeps per server profile.
  - [Opening it](local-store.md#opening-it)
  - [Tables](local-store.md#tables)
  - [Messages](local-store.md#messages), including [forgetting on time](local-store.md#forgetting-on-time)
  - [The search index](local-store.md#the-search-index)

### Interfaces

- [Wire contracts](wire-contracts.md): every byte format the client or server also reads, and what has to change together.
  - [Certificates and signatures](wire-contracts.md#certificates-and-signatures)
  - [Sealed data the server stores or relays](wire-contracts.md#sealed-data-the-server-stores-or-relays)
  - [Between a person's own devices](wire-contracts.md#between-a-persons-own-devices)
- [Flutter bridge](flutter-bridge.md): `raindrop_crypto_ffi`, the functions and types Dart sees.
  - [`CryptoSession`](flutter-bridge.md#cryptosession)
  - [Why the bridge types are flat](flutter-bridge.md#why-the-bridge-types-are-flat)
  - [Errors](flutter-bridge.md#errors), by kind
  - [Building and regenerating](flutter-bridge.md#building-and-regenerating), and
    [the version pin](flutter-bridge.md#the-version-pin)

### Camera effects

- [Camera effects](video-effects.md): background blur and background replacement for a camera in a call.
  - [The three surfaces](video-effects.md#the-three-surfaces) the client reaches them through
  - [The frame pipeline](video-effects.md#the-frame-pipeline): the I420 frame, [two clocks](video-effects.md#two-clocks) and
    [the mask](video-effects.md#the-mask)
  - [The degradation ladder](video-effects.md#the-degradation-ladder)
  - [Segmentation](video-effects.md#segmentation)

### Maintenance

- [CI & releases](ci-and-releases.md): the GitHub Actions workflows, and how a release or beta is made.
  - [`ci.yml`](ci-and-releases.md#ciyml-build-and-test)
  - [`release.yml`](ci-and-releases.md#releaseyml-package-and-publish), and
    [who uses the artefacts](ci-and-releases.md#who-uses-the-artefacts) (not the client)
  - [Making a release](ci-and-releases.md#making-a-release)
- [Dependency advisories](dependency-advisories.md): known advisories against `Cargo.lock` that no update can fix yet.
  - [Why each is still here](dependency-advisories.md#why-each-is-still-here)

### Status

- [Roadmap](roadmap.md): what the core does today, what is missing, and what will not be built.
  - [Implemented](roadmap.md#implemented)
  - [Not implemented yet](roadmap.md#not-implemented-yet)
  - [Deliberately not planned](roadmap.md#deliberately-not-planned)

## Quick facts

- **Stack:** Rust (edition 2024) in a Cargo workspace of three crates. OpenMLS 0.9, RustCrypto primitives, SQLCipher via
  `rusqlite`, flutter_rust_bridge 2.13.0.
- **Ciphersuite:** `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`, in the constant `CIPHERSUITE`.
- **Shape:** one `Session` per server profile on a device, and one MLS group per channel at a time. The group id is the
  channel's UUID, followed by a generation once the channel's group has been replaced.
- **No networking:** the core produces and consumes bytes, and the caller delivers them.
- **Who uses it:** [RaindropClient](../../RaindropClient/docs/crypto.md) compiles the bridge crate into the app.
  [RaindropServer](../../RaindropServer/docs/e2ee.md) reads some of the formats in [Wire contracts](wire-contracts.md) and
  has none of this code.
- **Implemented:**
  - device identities and certificates, credential validation with identity pinning, safety numbers, session-binding
    signatures and message attestations
  - the root identity with its recovery key, vault and pairing, and replacing the identity with the recovery words
  - MLS groups (add, remove, self-update, welcome, external join, merging or discarding a commit), message encryption and
    decryption, and exported secrets for call keys
  - the encrypted store with its message cache and search index, forgetting messages on time, and device sync
  - the chunked attachment format, sealed member profiles, and the camera effects
- **In use end to end:** the client drives each channel's MLS group through the server's
  [delivery service](../../RaindropServer/docs/e2ee.md#the-delivery-service), so encrypted messages, files and calls reach
  users today.
- **Not implemented yet:** injecting a custom `CredentialValidator` into a `Session`
  ([the validator seam](identity-and-trust.md#the-validator-seam)), a second ciphersuite, and a size cap on the message
  cache. The [Roadmap](roadmap.md#not-implemented-yet) has the full list.

## Keeping these docs current

Update the page in the same change as the feature: a new `Session` method, a changed byte format, a new error kind, a new
bridge function. Docs that no longer match the code mislead people, which is worse than having none. If a change fits no
page, add one and link it from [Contents](#contents).

- **Byte formats.** If a change touches a format in [Wire contracts](wire-contracts.md), also update the server's
  [E2EE page](../../RaindropServer/docs/e2ee.md) and the client's [crypto page](../../RaindropClient/docs/crypto.md).
- **Roadmap.** When something moves between implemented and not, move it in the [Roadmap](roadmap.md) in the same change.
  A gap that crosses a project boundary also goes in the other project's roadmap
  ([RaindropServer](../../RaindropServer/docs/roadmap.md), [RaindropClient](../../RaindropClient/docs/roadmap.md)).

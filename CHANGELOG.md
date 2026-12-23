# Changelog

## 2.4.4 (2026-12-23)

Dependencies. No change to the API or its behaviour.

- **`kxco-post-quantum` peer floor moves from `^1.13.0` to `^1.16.2`**, and the development floor from `^1.15.0`. 1.16.1 refuses to sign with a `pqKid` that is not its key's fingerprint, and 1.16.2 takes `@noble/post-quantum` 0.8.1 through the NIST ACVP gate. With the peer floor raised, the CLI can no longer be installed beside an older core.
- **`kxco-pq-attest` floor moves from `^2.3.1` to `^2.3.3`**, the release with the same core floor.
- **`fast-check` 4.11.1 to 5.0.1 (development only).** In 5.0, `fc.assert` returns a promise and the default export is gone. `test/property.test.js` now imports the namespace and awaits every assertion; without that, a property that failed would have passed unnoticed. The harness self-test, which requires a false property to fail, now awaits the rejection.
- **CI.** `github/codeql-action/upload-sarif` moves to its current pinned commit.

## 2.4.3 (2026-12-20)

Dependencies. No source file changed and the API is the same.

- `kxco-pq-attest` dependency floor moves from `^2.3.0` to `^2.3.1`.
- `kxco-post-quantum` development dependency floor moves from `^1.13.0` to `^1.15.0`. The peer dependency floor stays at `^1.13.0`.
- Development dependency fast-check 4.11.0 to 4.11.1.

## 2.4.2 (2026-10-29)

Dependencies. No source file changed and the API is the same.

- `kxco-pq-attest` dependency floor moves from `^2.1.0` to `^2.3.0`.
- `kxco-post-quantum` peer dependency floor moves from `^1.6.0` to `^1.13.0`, the current release.
- `kxco-post-quantum` development dependency floor moves from `^1.6.0` to `^1.13.0`.

## 2.4.1 (2026-10-25)

Documentation, the locked dependencies and the workflow actions. No source
file changed and the API is the same.

The README says `--relay` and `--identity-file` anchor a key rotation on
Armature, where it said the KXCO chain.

The lockfile installs `kxco-pq-attest` 2.3.0, where 2.4.0 locked 2.1.1, and
with it `@noble/post-quantum` 0.7.1 and `@noble/curves`, `@noble/ciphers` and
`@noble/hashes` 2.4.0. The declared range, `^2.1.0`, is unchanged, so an
install from npm resolves its dependencies as before. The development
dependency `kxco-post-quantum` is locked at 1.11.1, where it was 1.7.8.

The workflows pin newer actions: `actions/setup-node` 7.1.0,
`actions/upload-artifact` 7.0.2, `ossf/scorecard-action` 2.5.0 and a newer
commit of `github/codeql-action/upload-sarif`.

## 2.4.0 (2026-10-09)

Runtime support. No change to the API or its behaviour.

**Node.js 22.12 or later is required.** `engines.node` moves from `>=20.19`
to `>=22.12`. Node 20 reached end of life on 30 April 2026. 22.12 is the
first Node 22 release that loads ES modules through `require()` without a
flag, the same property the 20.19 floor provided.

**CI tests every change on Node 22, 24 and 26.** It tested Node 20, 22 and 24 before.

**Releases are built on Node 26**, where they were built on Node 22.
Node 26 ships npm 11.20, which already carries Trusted Publishing, so the
release job no longer downloads npm 11 separately.

## 2.3.0 (2026-10-07)

**ML-DSA-87 is the default for `keygen`.**

`kxco-pq keygen` without `--algorithm` now derives an ML-DSA-87 keypair. Per
FIPS 204, the secret key is 4896 bytes, the public key 2592 bytes and each
signature 4627 bytes. `attest sign` signs with the set of the secret key it is
given, so a key from `keygen` signs ML-DSA-87 envelopes.

To keep the old behaviour, pass `--algorithm ml-dsa-65` to `keygen`. The same
master and info label then give the same ML-DSA-65 keypair, and the same kid,
as earlier versions did.

Existing keys are unaffected. A key's length decides its set in every command,
so key files already on disk sign, verify and fingerprint as before. `rotate`
keeps the outgoing key's set for the new key unless `--algorithm` names one. A
rotation from an ML-DSA-65 key still gives an ML-DSA-65 key.
`--algorithm ml-dsa-87` moves it to ML-DSA-87, with the handoff signed by the
old key. Manifests and attestations made by earlier versions verify unchanged.

The `kxco-pq-attest` floor is now ^2.1.0, the first release that signs
ML-DSA-87 envelopes, so `attest sign` works with the new default key.

## 2.2.1

Documentation. No source change.

The package description, the opening of the README and the keywords now say
what 2.2.0 already does: `keygen` and `rotate` make ML-DSA-87 keys as well as
ML-DSA-65 ones. `ml-dsa-87` joins the keywords.

## 2.2.0
**ML-DSA-87 keys throughout.** `keygen --algorithm ml-dsa-87` derives an
ML-DSA-87 keypair; ML-DSA-65 stays the default. `fingerprint` accepts an
ML-DSA-87 public key. `rotate` reads the outgoing key's set from its secret key
and keeps that set for the new key unless `--algorithm` names one. The manifest
is signed with the outgoing key, and its set is recorded in `signature.alg`,
inside the RFC 8785 signed bytes. The well-known document's `algorithm` names the
new key's set, and the retiring key's entry carries its own when a rotation
changes it. With `--relay`, the identity's secret key decides the set its intent
is signed with.

The key decides the algorithm on verification too: `verifyRotationManifest`
verifies under the set the outgoing public key belongs to and refuses a manifest
whose `signature.alg` names the other set (`wrong_alg`). Manifests signed by
earlier versions verify unchanged, and a test verifies one built by 2.1.3.

The `kxco-post-quantum` peer and development floor is now ^1.6.0.

## 2.1.3

Rotation manifests are canonicalised in RFC 8785 key order, integer-like keys
included, and a `__proto__` member is signed like any other key. Manifests with
the published fields keep their exact bytes.

## 2.1.2

Documentation. No source change.

A NOTICE file names the copyright owner, Knightsbridge Financial Ltd, trading
as KXCO, and ships in the package, so anyone who redistributes it carries the
attribution, as section 4(d) of the Apache License requires.

## 2.1.1

Documentation. No source change.

**The npm page leads with what the package proves.** The first screen now says
what the tool does from a terminal: recoverable deterministic keys, rotation in
one signed command, offline operation unless `--relay` is passed, and the
evidence underneath it, alongside the migration dates set by NIST, Executive
Order 14412, OMB M-26-15 and the UK NCSC.

A family table maps every KXCO package to the job it does, and a new For
institutions section sets out the operated services and how to reach us. The
evidence documents are unchanged and linked from the page.

A new quick start takes a fresh install from master secret to a verified
attestation in four commands. The rotation examples chain from `keygen`, and
on-chain rotation names what it needs: `kxco-pq-chain` installed alongside the
CLI, and `KXCO_LICENCE_KEY` set. The `attest sign` section lists the version 2
envelope fields, and the Knightsbridge Law link points at knightsbridgelaw.com.

## 2.1.0

**A secret passed on the command line now says so.** Every hex flag already
accepted `@path` and read the value from a file; that is now the documented form
and the literal form warns:

```
KxcoSecretOnCommandLine: master was given on the command line. It is now in your
shell history and was readable from the process table while this ran. Pass
--master @/path/to/file instead.
```

It applies to `--master`, `--new-master`, `--old-secret` and `--secret-key`, and
not to public keys, where a literal is fine. The README's `keygen` example now
shows `@./master.hex`.

An argument is recorded in shell history and readable from the process table by
every other user on the machine while a command runs. The safe path existed; it
was not the one the documentation demonstrated.

**ASSESSMENT.md rewritten** to lead with what the tool does — deterministic
recoverable keys, rotation as one auditable command with an on-chain receipt,
offline unless `--relay` is passed — rather than with its handling constraints.

## 2.0.1

Documentation and a dependency refresh. No source change.

**ASSESSMENT.md.** Where this package's boundary falls, what cryptographic
agility it has beyond what the primitives provide, and what constrains its
lifecycle. It references the `kxco-post-quantum` evidence rather than restating
it, because a second copy of a conformance claim invites the reader to count it
twice.

**An evidence bundle.** `npm run evidence` records identity, this package's own
tests, its SBOM, registry signature verification, and the `kxco-post-quantum`
version actually installed rather than the range declared.

**`kxco-post-quantum` refreshed to 1.7.2**, from 1.6.0 in the previous
lockfile. Within the existing range, so no declared dependency changed. Tests
pass unchanged.

## 2.0.0

**Breaking: `attest sign` now emits version 2 envelopes.**

The CLI was pinned to `kxco-pq-attest@^1.1.4` and emitted version 1. It now
takes `^2.0.0` and emits version 2, which is a different output shape:
`signature` becomes `sig`, `alg` and `verifyModeHint` are added, and — the
reason the version exists — the on-chain anchor moves INSIDE the signed
message, so a transaction hash can no longer be stapled onto a valid envelope.

`attest verify` reads both versions, so envelopes this CLI produced before
today keep verifying with no flag and no migration.

Major rather than patch because the file a user's pipeline parses changes
shape. Leaving the pin at 1.x would have kept the old output but frozen the
CLI on the weaker format and put two copies of `kxco-pq-attest` in any tree
that also uses `kxco-pq-sdk`.

## 1.2.7

### Corrected

The README claimed `@noble/post-quantum` was audited by Cure53 in 2024.
It is maintainer-audited (v0.6.1, April 2026), not Cure53-audited.

The other Noble packages were audited separately and at different dates, and
none of those engagements reached the post-quantum package:

| Package | Audited by |
|---|---|
| `@noble/post-quantum` | maintainer-audited |
| `@noble/hashes` | Cure53, Jan 2022, v1.0.0 |
| `@noble/curves` | Trail of Bits Feb 2023; Kudelski Sep 2023; Cure53 Sep 2024 |
| `@noble/ciphers` | Cure53, Sep 2024, v1.0.0 |

Dates from `kxco-post-quantum/audit/dependency-review.json`, which is generated
by `audit/run-audit.mjs` rather than written by hand.

Documentation only. No code changed and no behaviour changed.

## 1.2.5

Released to carry an npm provenance attestation. **No functional change**: no
source file is touched and the dependency set is identical to the previous
version.

Earlier releases of this package have no attestation, and provenance attaches to
a version rather than to a package, so it cannot be applied retroactively. The
publish workflow now declares `id-token: write`, publishes with `--provenance`
instead of `--no-provenance`, and authenticates through an npm Trusted Publisher
binding. Verify with `npm view kxco-pq-cli dist.attestations`.

## 1.0.0 — 2026-05-24

Stable release.



## 0.1.5 — 2026-05-24

Maintenance release. No breaking changes.



## 0.1.4 — 2026-05-24

Maintenance release. No breaking changes.



## 0.1.3 — 2026-05-24

Maintenance release. No breaking changes.



## 0.1.2 â€” 2026-05-24

Fix bin entry that was being stripped during publish (removed `./` prefix).

## 0.1.1 â€” 2026-05-24

Maintenance release. No breaking changes.

## 0.1.0 â€” 2026-05-22

Initial release.

### Added
- `kxco-pq keygen` â€” derive ML-DSA-65 keypair from master secret + label via HKDF
- `kxco-pq fingerprint` â€” compute 16-hex KID from a public key hex string or file
- `kxco-pq rotate` â€” generate signed rotation manifest + well-known JSON for key transitions
- RFC 8785 JCS-canonical signing of rotation manifests using the old identity key
- `--master` / `--new-master` / `--old-secret` accept inline 64-hex or `@/path/to/file`
- Output: `secret-key.hex`, `public-key.hex`, `kid.txt` (keygen + rotate)
- Output: `well-known.json`, `manifest.json` (rotate only)
- Deterministic keygen matches `kxco-post-quantum` library derivation pattern
- 20+ tests: JCS canonicalisation, manifest signing, keygen, fingerprint, rotate

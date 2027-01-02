# Changelog

All notable changes to this project will be documented in this file.

## Changelog History

### Why are there skipped version numbers?

Some versions are omitted because certain CI/CD deployment iterations included minor tooling or deployment‑only adjustments that did not affect application behaviour or source code.

Missing versions simply reflect internal deployment‑related patches.

From 0.27 on, releases follow [RELEASES.md](RELEASES.md): new entries go under
`## Unreleased` on `main`, and the release tooling closes that section under
`## 0.27.0 (date)` when the release is cut and when it goes GA.

---

## Unreleased

### Added

- **Hybrid and post-quantum registries.** When the registry's own DID document
  has the effective posture `hybrid` or `pq`, every reply, errors included,
  carries a proof set: one proof by its classical key and one by its ML-DSA-65
  key. Such a registry refuses a caller whose document publishes an ML-DSA key
  under `authentication` and who does not sign with it (`proofInvalid`, with a
  message saying what is missing) and logs the caller's DID; a `pq` one also
  refuses a caller that publishes none there. **Every caller that publishes an
  ML-DSA key under `authentication` must sign with both keys before the
  registry goes hybrid.** A registry whose document
  declares no posture, or `classical`, signs and verifies as before. A registry
  with a DID and no signing key holds its callers to its document's posture too,
  also with a host's own verifier; with no document in its configuration it
  answers tasks that need a proof `unavailable` until it has read the published
  one, so its DID must resolve, or the host sets `didcomm_config.did_document`.
  After a longer network fault at startup that can last up to about five minutes
  once the network is back. A document the server builds from its own profile
  (`DID_DOCUMENT` unset) counts as read and is `classical`: the published posture
  applies from the first successful read, and `TR_MIN_CRYPTO_POSTURE`, set to that
  posture, closes the gap. A document that lowers the posture is logged as a warning with the old and
  the new value. See
  [Cryptographic posture and signing keys](README.md#cryptographic-posture-and-signing-keys).
- **A lowest cryptographic posture.** `TR_MIN_CRYPTO_POSTURE` (`classical`,
  `hybrid` or `pq`; for a host, `ServerConfig::min_crypto_posture`) is the least
  the registry acts on, whatever its DID document says now or later: a changed
  document can raise the posture and cannot lower it below this. Unset, the
  document alone decides, as before. An unknown value stops the start, and so
  does a minimum above `classical` on a registry without a DID. It covers the
  registry's replies too: while its document lists no ML-DSA-65 key it holds,
  they go out unsigned and `/health` is `degraded`. It holds from the start,
  before the published document has been read.
- `EntityId`, `AuthorityId`, `Action` and `Resource` implement `FromStr`, with
  the same checks as `parse`.
- **`/health` says when replies go out unsigned.** `replySigning` is
  `unavailable`, and `status` `degraded`, while the registry does not hold the
  signing keys its DID document asks for; `ok` otherwise.
- **The registry follows a change of its keys step by step** (`vta` feature). It listens to
  its VTA for `vta/contexts/secrets/changed/0.2`, fetches the keys at once, and confirms
  each step with `vta/contexts/secrets/adopted/0.2` once it is true: `loaded` with a proof
  of each new key, `switched`, `retired` and `revoked`. A key the VTA revokes is destroyed
  at once. A new ML-KEM-1024 key is used but cannot be proved yet, nor can the switch to
  an X25519 key that the DID document does not list first: an administrator confirms
  these at the VTA. It also confirms `switched` when it had the release without the old
  signing key before it heard of the switch, as after a restart at that moment. When it
  cannot listen, or the VTA's DID does not resolve, it logs a warning and tries again after
  30 seconds, then at growing intervals of up to five minutes. About every 15 minutes the
  log can say that the registry does not hear of key changes, with
  `authentication token expired`: the mediator closed the connection, and the registry
  listens again after 30 seconds. That is harmless. If the log does not say soon after that
  the registry listens, check the VTA and the mediator. After a change of a signing key
  `/health` shows `"didDocumentKeys": "missing"` for about a day, until the VTA takes the
  old key out of the DID document. `status` stays `OK`, and there is nothing to do. See
  [Identity from a VTA](README.md#identity-from-a-vta-vta).
- **`TR_VTA_TRANSPORTS` says how the VTA may be reached** (`vta` feature): any of
  `tsp`, `didcomm` and `rest`, all three by default. It applies to the startup
  fetch and to `registry/did/rotate`. With `rest` left out the registry never
  calls the VTA's REST API and needs no VTA URL. An unknown name, a blank value,
  or `rest` alone without a VTA URL stops the registry at startup.
  `trust-registry setup --from` follows it too, and writes it to `env_out`; for
  its one exception see [VTA_SETUP.md](VTA_SETUP.md).
- **The log says how the VTA was reached** (`vta` feature), at startup and for each
  rotation, and which transport was passed over: a warning when that led to REST.
  The standalone registry shows these lines whatever `RUST_LOG` is; their target
  is `vta_transport`.
- **The registry follows new versions of its own DID document without a
  restart** (`did:webvh` and `did:scid`): posture, signing keys among those held,
  `/.well-known/did.json` and the transport check. An older version, one of
  another history and one that cannot be verified change nothing. For a DID method
  that proves no version (`did:web`), a signing key that a document lists again after
  one had left it out is logged as a warning. The newest
  version is kept in `TR_OWN_DOCUMENT_STATE` (new; for a host,
  `ServerConfig::own_document_state_path`, `own-document.json` in the data
  directory of `TrustRegistryConfig::embedded`), which must survive a restart. A
  damaged file stops the start. `/health` has `didDocument` and
  `didDocumentKeys`. A host can supply the document itself
  (`TrustRegistryBuilder::own_document_source`) and watch it
  (`TrustRegistry::own_document`). See
  [Following the DID document](README.md#following-the-did-document).
- **The registry receives at its old mediator while it moves to another.** It
  receives at both at the same time, whether the move begins with
  `MEDIATOR_DID` or with a new version of its `did:webvh` or `did:scid` document,
  and closes the old connection 8 days after it left that mediator, once it is
  connected at the new one. A restart meanwhile goes on with the move. `/health`
  lists the `mediators` while there is more than one. A write that waited there
  longer than it may be old (5 minutes by default) is received and refused. With REST
  off, the process ends when the listeners at all mediators have failed since one
  last worked. See
  [Moving to another mediator](README.md#moving-to-another-mediator).

- **A host can change the registry's private keys while it runs**, with
  `TrustRegistry::held_keys` and the new module `held_keys`. The reply signer and
  the mediator connections the registry opened take up the change without a
  restart; `HeldKeys::taken_up` waits until all have. A change that would leave the
  registry without a key its DID document lists is refused. Of two keys with one id
  a connection uses only one.
- **New private keys from the VTA need no restart** (`vta` feature, `did:webvh` and
  `did:scid`). When the followed DID document lists a key the registry does not hold,
  or holds only ahead of its use, the registry fetches its keys with
  `vta/contexts/secrets/2.0`, reads the document again, checks them against it, writes
  them to the offline cache and uses them. A replaced key decrypts until the date the
  VTA gives. A release that lacks a key the document lists destroys nothing, and one
  older than the last is not used. See
  [Identity from a VTA](README.md#identity-from-a-vta-vta).

- **`/health` shows when the VTA refuses the registry's keys.** `vtaKeys` is
  `refused` and `warning` says what to check, `TR_VTA_CONTEXT_ID` first, while
  `status` stays `OK`: the registry goes on with the keys it holds. The log names
  the context that was asked and, when it is another, the one the keys came from.
  Before, a wrong context showed only as a missing right in the log.
  When the registry keeps its keys without using them, because the context is not that
  of its DID, `detail` says so and no longer that its keys are withdrawn.
  A refusal over REST, asked there because neither TSP nor DIDComm reached the VTA,
  counts as a VTA that was not reached: a credential with `context-secrets-release`
  alone gets no keys over REST.
- **`/health` warns when the VTA offline cache cannot be written**, also at a start
  that has nothing to write (for a cloud secret store only once a write has failed).
  A withdrawal of the keys could then not be recorded. Make the cache writable before
  the next restart.

### Changed

- **The registry gives up its keys when the VTA withdraws them** (`vta` feature). On the
  VTA's signed answer that the context has no DID whose keys may be used, the registry
  stops signing, closes its mediator connections and destroys the keys in memory and
  in the offline cache. Writes are then `unavailable`, and so are reads at
  `/trust-tasks` under a posture above classical. New keys at the VTA bring it back,
  and so do the old ones when the context had only lost its DID. A key that the DID
  document marks as `revoked` is destroyed at once and for good; the others stay.
  A wrong `TR_VTA_CONTEXT_ID` can now stop the registry: when the VTA answers with a
  proof that the context has no DID whose keys may be used, the registry does not use
  its keys until the VTA releases them, where it went on with the kept keys before.
  **Before you upgrade**, check at the VTA that the setting names the context of the
  registry's DID. `/health` and the log name the setting.
  See [Identity from a VTA](README.md#identity-from-a-vta-vta).
- **The startup fetch uses `vta/contexts/secrets/2.0`** when the VTA serves it, and
  1.0 otherwise. With 2.0 the right `context-secrets-release` is enough; an
  administrator entry with `key-export` serves as before. A start with an answer that
  has no key to sign with, or none to decrypt with, goes on with the kept keys if they
  have one. The offline cache keeps the state of each key, and a cache that an
  earlier release left in the profile bundle's slot is no longer read once the new one
  is written. A key there that the registry no longer uses is not destroyed but locked
  away, under `lockedAway`; the log names it.
- **Breaking:** `messaging::service::start_managed_delivery` and `build_messaging`
  take the relationship store ready made, opened by the new
  `messaging::service::SharedRelationships`, which also runs its maintenance:
  connections at several mediators share it. They take the keys as
  `held_keys::HeldKeys`, and `start_managed_delivery` also the registry's own
  document.
- A changed `MEDIATOR_DID` no longer gives up the mediator before at once: the
  registry receives there for 8 more days, if this release has run with it.
- **Breaking:** `ServerConfig` has the field `own_document_state_path`;
  `transport_capability::CHECK_TIMEOUT` and `RECHECK_INTERVAL` are gone: the transport check runs on each document read,
  every five minutes.
- **The registry's DID document chooses its signing keys, by role.** A key
  signs replies only when the document lists it under `authentication` (and
  `keyRoles.operational`, when there are key roles) and it is neither revoked
  nor expired; it used to be the profile's first signing key. The published
  document is read at startup and every five minutes. A registry holding no
  listed key sends its replies unsigned and logs an error, where it used to
  sign with a key no requester accepts.
- `ReplySigner::verification_method` returns `Option<String>`, and
  `trust_tasks::build_verifier_for` builds the verifier that follows the
  registry's posture.
- **A profile that names an ML-DSA did:key's method by the earlier fragment
  (`did:key:u…#u…`) signs as `did:key:u…#vm`**, the only id a resolved
  document lists.
- **The VTA is reached over TSP, then DIDComm, then REST** (`vta` feature).
  Startup used DIDComm, then REST, and `registry/did/rotate` only REST, so
  rotation failed at a VTA without a public REST API. When a VTA's document names
  a TSP mediator that does not answer, a start takes up to about 10 seconds
  longer (15 without a VTA URL), then goes on over DIDComm.
- **`registry/did/rotate` no longer repeats a rotation whose reply was lost.** Once
  the VTA has been asked, no failure is retryable except its rate limit: a lost
  reply used to be, and the retry rotated the keys again. Only an answer the VTA
  is certain to give before it changes anything is reported as a refusal; any
  other failure, an internal error of the VTA included, says that the keys may
  have been rotated. It answers within 20 seconds; a rotation still running then
  goes on, and the answer says so. A registry process runs one rotation of its DID
  at a time and refuses a second; one whose caller has gone is not started. A
  refused credential, or a VTA offering no allowed transport, is not retryable.
  Rotations are remembered in memory: if the process dies between asking the VTA
  and recording the answer, the same request sent again can rotate again.

### Fixed

- **A wrong `TR_VTA_CONTEXT_ID` no longer gives the registry another service's DID.**
  When the context had another DID, and the registry's credential could read it, a
  restart took over that DID and its keys, and wrote them over its own in the offline
  cache. The registry now takes only the keys of its own DID: the one the new `TR_DID`
  names or, without it, that of the keys in its cache. On a mismatch it keeps its keys
  without using them, and `/health` and the log name the setting to correct. Set
  `TR_DID`, which `trust-registry setup` now writes, so that this holds without a cache
  too. **To change the registry's DID on purpose, set `TR_DID` to the new one**; giving
  the context another DID at the VTA is no longer enough. **Before an update, check one
  thing: is the DID of the context in `TR_VTA_CONTEXT_ID` the DID the registry has now?**
  If it is, no step is needed: without `TR_DID` a registry with a cache goes on as before.
  If it is not, and the registry's credential can read that context, the registry starts
  and does not use its keys until you correct `TR_VTA_CONTEXT_ID` or set `TR_DID`. One
  that has already taken over another service's DID needs `TR_DID` to get back. With
  `TR_DID` set and the keys of another DID in the cache, it does not use those, says so,
  and gets its own back as soon as the VTA answers. For hosts of the library,
  `VtaConfig` has the new field `did`.
- **A writer that signs with a key it has just published is accepted.** While
  the registry held an older copy of the writer's DID document it answered
  `proofInvalid`, which a writer takes as final. It now resolves the DID once more
  before it refuses, at most once every 30 seconds for a DID.
- **A change of a signing key no longer stops when the registry has several, or when the
  new one is of another algorithm** (`vta` feature). With two signing keys of one type in
  use and one of them replaced, or with an Ed25519 key replaced by an ML-DSA-65 key, the
  registry took the VTA's release for incomplete, kept every key and never confirmed
  `switched`. It now counts the signing keys that are missing against the new ones the
  VTA's notice names, whatever their type and over the whole change. When more are missing,
  no further key goes. It does not confirm `switched` while it still signs any reply with a
  key that the change may replace. When it cannot sign as its DID document asks without a
  key of the old algorithm, it keeps the old key and says so in the log. A registry that
  was already stopped at such a `switch` does not go on by itself after the update: have an
  administrator confirm the step at the VTA (`pnm did-mgmt key-changes advance`).
  pnm's `key-changes rotate` replaces all keys of a role; it cannot choose one. See
  [Identity from a VTA](README.md#identity-from-a-vta-vta) for how to do that by hand.
  Keep an Ed25519 and an X25519 key, whatever keys you add. Without either, the registry
  can neither send nor open TSP messages. Without the Ed25519 key it also cannot sign its
  requests to the mediator; a mediator refuses them by default, and a private registry then
  does not serve DIDComm after its next start.
- **A caller whose DID cannot be resolved for the moment is told to retry
  again.** Since trust-tasks-proof 0.50 a timeout or an unreachable DID host was
  answered `proofInvalid`, which a caller takes as final; it is `unavailable`
  again. A DID that does not exist or is deactivated stays `proofInvalid`.
- **The connection to the VTA is closed after a rotation, whatever its outcome.**
- **A signed DIDComm message is accepted only when it is signed with one of the
  sender's authentication keys** (security, `affinidi-messaging-sdk` 0.59.4). Any other
  key in the sender's DID document, such as one meant only for `assertionMethod`, was
  accepted too.
- **A reply to the registry's own mediator is delivered** (`affinidi-messaging-sdk`
  0.59.3). It was wrapped in a forward naming that mediator as its own next hop,
  which the mediator refuses. The TRQL DIDComm client gets the same fix.
- **A post-quantum client reachable over both DIDComm and TSP is accepted**
  (`affinidi-did-resolver-cache-sdk` 0.11.5). Its `did:peer:2` carries an ML-KEM
  key and an `MLKEM768-X25519` key, and was refused as over the resolver's
  1000-byte size limit.
- **A VTA-managed identity with post-quantum keys loads** (`vta` feature). One
  hybrid TSP (`mlkem768x25519`), ML-KEM-1024 or ML-DSA key in the VTA's bundle
  used to make the registry refuse the whole identity at startup. All are now
  loaded, each by its declared key type: the hybrid TSP and ML-KEM keys open
  what peers seal to them, and the ML-DSA key signs replies to ML-DSA-signed
  requests. The DID document the registry builds itself does not list the
  hybrid TSP key; the VTA-published one does.
- **The DIDComm/TSP listener is started again when it stops.** A mediator that
  was down when the registry started, or a connection lost for good, used to
  leave the registry read-only until it was restarted. With REST enabled, the
  registry now starts the listener again after 1 second, doubling to 60, and
  `/health` stays `degraded` until it is connected. With `ENABLE_REST=false` the
  process still exits with a failure, for its supervisor to restart; a
  connection lent by a host is still the host's to restore.
- `registry/did/rotate`: a rotation the VTA refuses (`heldElsewhere`) is no
  longer reported as retryable, and says what to do. After a successful one the
  registry logs that it must be restarted to load the new keys.

### Breaking

- `trust-registry`: `configs::vta::startup_profile_json` is replaced by
  `startup_profile`, which takes the `VtaSecretCache` by value and returns a
  `ProfileConfig` without secrets and the `VtaKeys`, which have them
  (`VtaKeys::secrets`), for the new field `DidcommConfig::vta_keys`. A
  hybrid TSP key has no serialised private form, so a profile passed on as JSON lost
  it. `VtaSecretCache` no longer implements `SecretCache`.
- `trust-registry`: `configs::ServerConfig` has a new public field,
  `min_crypto_posture` (`Option<CryptoPosture>`, default `None`: the DID
  document alone decides). A host that lists every field adds it; one that uses
  `..Default::default()` or `TrustRegistryConfig::embedded` changes nothing.
- `trust-registry`: `configs::vta::VtaConfig` has a new public field,
  `transports`; `configs::vta::rotate_did` takes a `reference` identifying the
  request, and `RotateError` has a new public field, `outcome_unknown`.
- `trust-registry`: `ReplySigner::for_config` returns a signer for a registry
  with a DID and no signing key, whose `can_sign` is `false`; it returned `None`.
  `None` now means the registry has no DID.
- **Dependencies in the public API moved**: affinidi-tdk 0.65,
  affinidi-messaging-sdk 0.63, trust-tasks-rs 0.49 and its bindings, vta-sdk
  0.125, vti-secrets 0.74. A refusal is now a `trust-task-error/0.7` document
  (`/0.6` before), with the same payload: a client that compares the whole type
  with one version must accept any `trust-task-error` version. A Trust Task's `proof` may now be a proof set: a
  write is accepted only when every member is by the issuer, has the
  `authentication` purpose, and verifies.
- **chrono is gone from this workspace** (RUSTSEC-2026-0543, chrono
  unmaintained; affinidi/affinidi-tdk-rs#1176). Instants in the public API
  are `std::time::SystemTime`, spans `std::time::Duration`, and the clock is
  read with `affinidi_time::now()`. Every timestamp keeps its text: stored
  records, persisted state and wire members are written as chrono wrote them
  (RFC 3339 in UTC, `Z`, with none, 3, 6 or 9 fractional digits), and what
  an earlier release stored reads back unchanged (tested for trust records,
  the CSV file, capability state and the fjall replay record).
  - `trust-registry`:
    - `domain::TrustRecord::valid_from()` / `valid_until()`:
      `Option<DateTime<Utc>>` → `Option<SystemTime>`;
      `TrustRecordBuilder::valid_from` / `valid_until` take
      `Option<SystemTime>`; `TrustRecord::validity_at(SystemTime, Duration)`
      (was `(DateTime<Utc>, chrono::Duration)`).
    - `domain::VALIDITY_START_LEEWAY`: `chrono::Duration` → `Duration`.
    - `domain::Evaluation::instant`: `DateTime<Utc>` → `SystemTime`;
      `Evaluation::of(record, Option<SystemTime>, SystemTime)`.
    - `trust_tasks::handler::WRITE_ACCEPTANCE_WINDOW`: `chrono::TimeDelta`
      → `Duration`.
    - `capabilities::CapabilityState::enabled_at`: `DateTime<Utc>` →
      `SystemTime`.
    - `audit::model::AuditLog::proof_created` / `timestamp`,
      `audit::audit_logger::EmitInput::proof_created` / `timestamp`:
      `DateTime<Utc>` → `SystemTime`; `AuditLogBuilder::proof` takes
      `Option<SystemTime>`. Audit lines are unchanged (`+00:00`, as
      chrono's `to_rfc3339` wrote them).
    - `http::handlers::trqp::AnswerFields::valid_from` / `valid_until`:
      `Option<DateTime<Utc>>` → `Option<SystemTime>`.
    - The generated `specs` types (and the `trust_tasks::payloads`
      re-exports): every `format: date-time` member is
      `affinidi_time::Rfc3339Timestamp` (was `DateTime<Utc>`), as
      trust-tasks-build 0.4 generates it.
    - New: `domain::rfc3339`, `domain::rfc3339_secs` and
      `domain::wire_timestamp`, the one place instants become RFC 3339
      text. `wire_timestamp` clamps an instant RFC 3339 cannot write (a
      year outside 0000–9999, which only a hand-built record can hold) to
      the nearest one it can, so a validity bound is never dropped.
  - `trql-client`:
    - `AuthorizationAnswer::evaluated_at` / `RecognitionAnswer::evaluated_at`:
      `DateTime<Utc>` → `SystemTime`; `as_of`: `Option<DateTime<Utc>>` →
      `Option<SystemTime>`.
    - `TrqpQuery::time`: `Option<DateTime<Utc>>` → `Option<SystemTime>`;
      `TrqpQuery::at` takes a `SystemTime`. A time RFC 3339 cannot write is
      refused as `TrqlError::Config` before anything is sent.
    - `TrqlError::Rejected::retry_after`: `Option<DateTime<Utc>>` →
      `Option<SystemTime>`.
    - The `payloads::v0_1` / `v0_2` types: date-time members are
      `affinidi_time::Rfc3339Timestamp`.
  - The `issuedAt` trql-client stamps on a request is now written in whole
    seconds
    (`trust_tasks_rs::issued_at_now()`, as the TDK and the other Trust Task
    libraries stamp it), rounded down. Readers accept any RFC 3339
    precision; nothing else on the wire changes.
- **Dependencies move to the chrono-free TDK generation**: `affinidi-tdk`
  0.53 → 0.55, `affinidi-messaging-sdk` 0.54 → 0.55 (0.55.1),
  `affinidi-data-integrity` 0.10 → 0.11, `affinidi-did-resolver-cache-sdk`
  0.10 → 0.11 (0.11.1), `trust-tasks-rs` 0.45 → 0.46, `trust-tasks-build`
  0.3 → 0.4, `trust-tasks-proof` 0.46 → 0.48, `trust-tasks-https` 0.46 →
  0.47, `trust-tasks-tsp` 0.46 → 0.48, `trust-tasks-didcomm` 0.47 → 0.48,
  `didwebvh-rs` 0.8 → 0.10 (0.10.1, `dev-tools`), `vta-sdk` 0.102 → 0.110,
  `vti-secrets` 0.51 → 0.59 (with `vti-common` 0.78 → 0.86, `vti-specs`
  0.30, and through them `affinidi-did-webs` 0.17 / `affinidi-vc` 0.4 on
  the same affinidi-tdk 0.55), and (test only)
  `affinidi-messaging-test-mediator` 0.60 → 0.63. New:
  `affinidi-time` 0.1. Types from `affinidi-tdk`, `affinidi-messaging-sdk`
  and `trust-tasks-rs` cross the public API of `trust-registry` and
  `trql-client`, so an embedder moves with them. affinidi-tdk stays on the
  0.55 line (not 0.56) to match the VTI crates; every build, the default
  one and `--all-features`, has one affinidi-tdk, one resolver cache (with
  `ml-dsa`) and one affinidi-data-integrity.
  - No build of this workspace compiles chrono, with any features:
    vta-sdk 0.110, vti-common 0.86, vti-secrets 0.59 and the test mediator
    0.63 no longer depend on it. The RUSTSEC-2026-0543 ignore is removed
    from deny.toml; cargo-audit keeps it, because Cargo.lock still lists
    chrono as serde_with's optional (never enabled) dependency. The
    RUSTSEC-2026-0542 (humantime) ignore is removed, as nothing here
    depends on humantime.

- **`trust-tasks-rs` 0.44 → 0.45** (0.45.4), with `trust-tasks-proof` 0.44 →
  0.46 (0.46.1), `trust-tasks-https` 0.45 → 0.46, `trust-tasks-tsp` 0.45 →
  0.46 and `trust-tasks-didcomm` 0.46 → 0.47; `affinidi-data-integrity` floor
  0.10.1 → 0.10.2. `trust-tasks-rs` types cross the public API of
  `trust-registry` and `trql-client`, so an embedder moves with them. No call
  site changed: 0.45 removed only `DiscoveryRegistry::require_ext`, which
  nothing here calls, and now refuses an empty, oversized or non-ASCII
  document `id`. The bindings' majors only follow it.
  - `trust-tasks-rs` 0.44 stays in the graph beside 0.45 for `vta-sdk` 0.102
    / `vti-common` 0.78 (the `vta` and `secrets-*` features) and, in tests,
    `affinidi-messaging-test-mediator` 0.60: no published `vti-common`
    resolves `trust-tasks-rs` 0.45 yet (it pins `trust-tasks-capability-client`
    0.44). No `trust-tasks-rs` type passes between them and the registry.
    That 0.44 line moved 0.44.7 → 0.44.9 in the lockfile (as the 0.44 copy
    those crates resolve; 0.44.8 and 0.44.9 add specifications and
    deprecation attributes only).
- **Registry replies signed with an ML-DSA-44 key are now base64url (`u`)
  encoded** (`mldsa44-jcs-2024`, affinidi-data-integrity 0.10.2; they were
  base58btc). A requester on trust-tasks-proof ≤ 0.46.0, including current
  VTI `vta-sdk` / `vti-common` on the trust-tasks-rs 0.44 line, refuses
  such a reply until it upgrades to trust-tasks-proof ≥ 0.46.1: it fails
  closed (the reply is rejected, never accepted unverified). Ed25519,
  P-256, ML-DSA-65 (already `u`) and ML-DSA-87 (`z`) replies are unchanged.

- **Dependencies move to the TDK 0.53 generation vta-sdk 0.102 declares
  (affinidi-crypto 0.5)**: `vta-sdk` 0.94 → 0.102, `vti-secrets` 0.43 → 0.51
  (vti-common 0.78), `affinidi-tdk` 0.50 → 0.53, `affinidi-messaging-sdk`
  0.51 → 0.54, `affinidi-did-common` 0.5 → 0.6 (with affinidi-data-integrity
  0.10, affinidi-secrets-resolver 0.7, affinidi-did-resolver-cache-sdk 0.10),
  `trust-tasks-rs` and `trust-tasks-proof` 0.41 → 0.44, `trust-tasks-https`
  and `trust-tasks-tsp` 0.45, `trust-tasks-didcomm` 0.46, `trust-tasks-build`
  0.2.2 → 0.3.1, `didwebvh-rs` 0.8.5, and (test only)
  `affinidi-messaging-test-mediator` 0.60. `cargo tree -d` lists no duplicate
  `affinidi-*`, `trust-tasks-*`, `vta-*`, `vti-*` or `didwebvh-rs` crate.
  Types from `affinidi-tdk`, `affinidi-messaging-sdk` and `trust-tasks-rs`
  cross the public API of `trust-registry` and `trql-client`, so an embedder
  moves with them.
- **Generated payload types keep member presence** (trust-tasks-build 0.3,
  trust-tasks-tf #1385). An optional array or object member is now an
  `Option` (absent and `[]` / `{}` stay apart), and an optional member that
  admits `null` is an `Option<Option<_>>`. This reaches the types
  `trql-client` and `trust-registry` re-export: `CapabilityManifest`'s
  `consentClass`, `externalAdapters` and `lifecycleHooks`, the
  `governance/capability/enable` `config`, a `registry/record/*` record's
  `context`, and `registry/record/query` 0.1's `nextCursor`. The wire is
  unchanged: the registry still leaves an empty record `context` and a
  last page's `nextCursor` out rather than writing `{}` or `null`, and still
  treats an empty enable `config` as none.
- The ignored `mediator_e2e` suite runs against the
  `ghcr.io/affinidi/messaging-mediator:v0.60.0` image.
- **Removed from the public API of `trust-registry`** (nothing in the
  workspace or its known consumers called them):
  `didcomm::transport_capability::report_at_startup` (the background check
  `TrustRegistry` starts already resolves and reports the published document,
  at startup and every 15 minutes), `RegistryHealth::mark_writes_unknown`,
  `TaskHandler::target_authority`, the `DID_ROTATE` type-URI constant in
  `trust_tasks::payloads` (use `DidRotateRequest::TYPE_URI`),
  `RegistryVerifier::is_did_key_only` (`/health` reports it as `verifier`),
  `didcomm::did_document::build_verification_methods` (use
  `build_verification_methods_for`), `ProblemReport::with_escalate_to` (the
  `escalate_to` field stays public),
  `didcomm::handlers::trqp::QUERY_AUTHORIZATION_RESPONSE_MESSAGE_TYPE`,
  `TrustRecordQuery::from_ids`, `TrustRecord::with_recognized` and
  `ClaimToken::from_stored`.
- **A private registry no longer answers REST queries for anyone** (see
  Security). An operator running `ACL_MODE=ExplicitAllow` with REST on must
  set `JWT_ISSUER` and `JWT_AUDIENCE` for REST callers to keep
  being answered, and those callers must then send
  `Authorization: Bearer <JWT>`; until then `POST /authorization`,
  `POST /recognition` and `POST /trust-tasks` answer `403`. For an embedder,
  `ServerConfig` has a new public field, `query_access` (default
  `QueryAccess::Public`, so a registry built from
  `TrustRegistryConfig::embedded` is unchanged), with the new types
  `configs::QueryAccess` and `configs::JwtQueryAuth` (both
  `#[non_exhaustive]`; build one with `JwtQueryAuth::new` and set its
  audience with `with_audience`, which is required). A config that is private
  over DIDComm (`acl_mode` `ExplicitAllow`, the messaging SDK's default) with
  REST on and `query_access` left `Public` answers REST queries for anyone;
  `build()` logs a warning for it.
  `ACL_MODE` is now read even with `ENABLE_DIDCOMM=false`: an invalid value,
  ignored before, stops startup, and `ExplicitAllow` left in `.env` from an
  earlier setup makes a REST-only registry refuse every query until
  `JWT_ISSUER` is set or the mode is removed. `CORS_ALLOWED_ORIGINS=*` stops
  startup when REST queries need a bearer token.
  `http::error::AppError` is now `#[non_exhaustive]` and has three new
  variants: `Unauthorized`, `Forbidden` and `ServiceUnavailable`.

### Added

- **Hybrid post-quantum DIDComm.** A profile with an ML-KEM-768 or
  ML-KEM-1024 key opts the registry in to the hybrid envelope (X25519 and
  ML-KEM together): the DID document lists its ML-KEM keys under
  `keyAgreement` after the classical key, and its `DIDCommMessaging` service
  accepts `didcomm/v2;env=pq-hybrid` ahead of `didcomm/v2`. A peer whose
  document opts in too, the mediator included (affinidi-messaging-mediator
  0.61 and later, once given an ML-KEM key), then encrypts to the registry
  that way, to its strongest ML-KEM key (`ECDH-1PU+MLKEM1024+A256KW` from
  affinidi-messaging-sdk 0.55.2, `ECDH-1PU+MLKEM768+A256KW` otherwise), and
  the registry answers in kind; everyone else keeps standard DIDComm v2.1.
  Logging in to a mediator that opts in is hybrid too, so that mediator must
  open hybrid envelopes on `/authenticate`. The registry logs
  `post_quantum=true` on the `new message` line of a message whose every
  layer was hybrid, and says at startup that its document opts in. An ML-KEM
  key without a classical key-agreement key beside it stops startup. Without
  one the DID document is unchanged. `didcomm::did_document` has the new
  `PQ_HYBRID_ACCEPT`, `DIDCOMM_V2_ACCEPT` and `pq_hybrid_key`, and
  `key_purpose` maps ML-KEM-768 and ML-KEM-1024 to `KeyAgreement` (they were
  refused).
- **`setup-trust-registry --post-quantum`** gives a new did:web, did:webvh or
  did:scid an ML-DSA-87 key (`#key-3`), an ML-KEM-768 key (`#key-4`) and an
  ML-KEM-1024 key (`#key-5`) beside the Ed25519 / X25519 pair, so its document
  opts in to hybrid DIDComm: peers on affinidi-messaging-sdk 0.55.2 or later
  use ML-KEM-1024, older ones ML-KEM-768. Refused with `--did-method peer`:
  such a did:peer is longer than DID resolvers accept.
- **Trust Task replies follow the request's signature.** A Trust Task whose
  proof names an ML-DSA suite (any parameter set) is answered with the
  profile's ML-DSA key, of the same parameter set when the profile holds one,
  else its first (ML-DSA-87, `mldsa87-jcs-2024`, for a `--post-quantum`
  profile); any other, signed with Ed25519 or P-256 or unsigned, with its
  first Ed25519 or P-256 key. The suite is read before the proof is checked:
  it only chooses how the requester's own reply is signed. A requester that
  cannot verify ML-DSA gets an ML-DSA reply only from a profile with no
  Ed25519 or P-256 key. A classical profile signs every reply as before. A
  profile that listed an ML-DSA key before its classical one used to sign
  every reply with ML-DSA; it now does so only for ML-DSA-signed requests.
  The registry logs at startup which keys sign replies, and each signed
  reply at `debug` (`Trust Task reply signed`, with `cryptosuite` and
  `request_cryptosuite`). `TaskHandler::seal_reply_answering` and
  `ReplySigner::sign_answering` are new; `seal_reply` and `sign` sign as for
  an unsigned request.
- **`test-client` can sign Trust Tasks with ML-DSA.** `TEST_CLIENT_SIGNING_KEY`
  names the admin key that signs every Trust Task (`key-3`, the ML-DSA-87 key
  of a `--post-quantum` identity, signs `mldsa87-jcs-2024`); unset, the first
  Ed25519 or P-256 key signs, as before. A key the identity lacks, or one that
  cannot sign, stops the client. It also prints the suite of each Trust Task
  and the envelope of each reply: hybrid post-quantum (ML-KEM + X25519) on
  every layer, or not hybrid on every layer.
- **The registry logs each verified Trust Task proof** (`Trust Task proof
  verified`, with `task`, `cryptosuite` and `verification_method`), so which
  writers sign post-quantum is visible.

- **`trust-registry --version` / `-V`.** Prints `trust-registry <version>` and
  exits 0 without starting the server, as `setup-trust-registry --version`
  already did. Every other invocation is unchanged.

### Security

- **did:scid admins' version floors survive a restart.** The resolver refuses
  a did:scid log older than one it has verified, but kept that in memory, so
  after a restart an admin's former host could serve the log from before a
  key rotation, and the rotated-out key would sign writes again. The registry
  now keeps the floor of each did:scid admin in `TR_SCID_FLOOR_STATE`
  (`ServerConfig::scid_floor_state_path`; default `scid-floors.json` beside the
  capability state file, or the one in `./.trust-registry/` when only that
  exists, and `scid-floors.json` in the data directory of
  `TrustRegistryConfig::embedded`). It seeds the floors, and the
  sources of admin DIDs configured with `?src=`, into the verifier's resolver
  before it verifies anything, writes each newer version or new source back,
  and refuses to start when the file is damaged or cannot be read, and says
  what to do. Without a file it starts as the first time. A host that builds the
  verifier itself uses the new `build_verifier_with_floors`; `build_verifier`
  keeps no floors.

- **A write's own `expiresAt` no longer keeps it acceptable past the write
  window**: the registry accepted a write until its `expiresAt`, up to 30
  days, but remembers accepted write ids for only about 7 minutes, so a
  captured write could be replayed once its id was dropped, for example to
  undo a later revocation. A write's `expiresAt` is now clamped to the same
  5-minute window as its `issuedAt`.

- **p521 0.14.1 (RUSTSEC-2026-0662).** The lock moves from 0.14.0, whose
  prehash signing APIs can leak the private key, to the fixed release, with
  ecdsa 0.17.1. serde moves from the yanked 1.0.229 to 1.0.230.
- **curve25519-dalek 5.1.0 (RUSTSEC-2026-0620).** The lock moves from 5.0.0,
  which `vta-sdk`, `ed25519-dalek`, `hpke` and `x25519-dalek` pull in, to the
  fixed release. pin-project-lite moves from the yanked 0.2.17 to 0.2.19.
  Both were failing the `audit` job on every branch.
- **`ACL_MODE=ExplicitAllow` now protects the REST query routes, not only
  DIDComm and TSP.** The mode was applied at the mediator only, so a private
  registry still answered `POST /authorization`, `POST /recognition` and the
  `POST /trust-tasks` queries for anyone who could reach its port. A private
  registry now refuses them (`403`), or, with `JWT_ISSUER`, answers only
  callers that send `Authorization: Bearer <JWT>`. The token must be signed by
  one of the issuer's published keys (from its OpenID Connect discovery
  document, or `JWT_JWKS_URL`), with an asymmetric algorithm only. It must
  carry that `iss`, the `JWT_AUDIENCE` `aud` (required: an issuer without an
  audience stops startup), an `exp` that has not passed and no `nbf` in
  the future; anything else is answered `401`, and every token `503` while the
  issuer's keys cannot be had (never fetched, or not for 24 hours). `ACL_MODE`
  is read for this even with DIDComm off. A public registry (`ExplicitDeny`,
  the default) answers REST queries as before. `/.well-known/did.json` and the
  health endpoints stay public. With explicit `CORS_ALLOWED_ORIGINS`, browsers
  may now send the `authorization` header. The README says which channels
  `ACL_MODE` covers: [REST queries in private
  mode](README.md#rest-queries-in-private-mode).

### Added

- **ML-DSA proofs in the W3C encoding; ML-DSA keys of every DID method.**
  With affinidi-data-integrity 0.10.2 and trust-tasks-proof 0.46.1 (see
  Breaking), this lifts the limits the entries below pinned:
  - Writes: an `mldsa44-*` proof verifies with a base64url (`u`)
    `proofValue`, as W3C Quantum-Resistant Cryptosuites v1.0 and
    affinidi-data-integrity ≥ 0.10.2 sign it, or a base58btc (`z`) one, as
    affinidi-data-integrity ≤ 0.10.1 signed it. An `mldsa65-jcs-2024` write
    by an ML-DSA-65 key now verifies (`u`). `mldsa65-*` stays `u`-only and
    `mldsa87-jcs-2024` `z`-only: a proof in the other base is refused before
    any key is resolved.
  - A `did:web` / `did:webvh` writer's ML-DSA-44, -65 or -87 key, published
    as a Multikey or an RFC 9964 AKP `publicKeyJwk`, verifies:
    `CachedDidResolver` maps the ML-DSA keys. An ML-DSA `did:key` writer now
    resolves through the registry's resolver cache like every other DID; the
    registry's own offline `did:key` path for ML-DSA is removed.
  - Replies: an ML-DSA-44 key signs `mldsa44-jcs-2024` with a base64url
    `proofValue` (it was base58btc). A requester verifying with
    trust-tasks-proof ≥ 0.46.1 admits ML-DSA-44, -65 and -87 replies; one on
    ≤ 0.46.0 refuses ML-DSA-44 and ML-DSA-65 replies. Ed25519 and P-256
    proofs (base58btc) are unchanged.
- **ML-DSA (FIPS 204) keys.** `trust-registry` now builds
  `trust-tasks-proof` with `ml-dsa`, which compiles the ML-DSA key types and
  the `mldsa44-*-2024` Data Integrity suites into the TDK crates it uses.
  - The registry's DID document publishes ML-DSA-44, -65 and -87 keys from
    its profile as Multikeys (multicodecs 0x1210 / 0x1211 / 0x1212) under
    `authentication` and `assertionMethod`, never `keyAgreement`.
  - A write signed `mldsa44-jcs-2024` by an ML-DSA-44 `did:key` verifies,
    through the resolver-backed verifier as through the degraded `did:key`
    one: an ML-DSA `did:key` is resolved offline, since the resolver cache
    cannot resolve one yet.
  - A profile whose first signing key is ML-DSA-44 signs replies
    `mldsa44-jcs-2024`. ML-DSA-65 and ML-DSA-87 keys sign no reply and are
    passed over for the profile's next signing key.
  - Refused, as before: `mldsa65-*` proofs (affinidi-data-integrity 0.10 does
    not implement the suite), any `mldsa87-*` proof (the W3C
    Quantum-Resistant Cryptosuites define none), a proof whose suite does not
    match its key's type or parameter set, and an ML-DSA key of a `did:web` /
    `did:webvh` writer (trust-tasks-proof 0.44's resolver maps no ML-DSA
    multicodec).

  An embedder matching exhaustively on `KeyType` sees its three `MlDsa*`
  variants once this crate is in its build.
- **ML-DSA-65 and ML-DSA-87 sign and verify under their own suites.** The
  TDK floors move to affinidi-data-integrity 0.10.1 (`mldsa65-jcs-2024`,
  `mldsa65-rdfc-2024`, and `mldsa87-jcs-2024`, a TDK-defined suite: ML-DSA-87,
  JCS, SHA-512, base58btc), affinidi-secrets-resolver 0.7.2, affinidi-crypto
  0.5.2, affinidi-did-common 0.6.2 and affinidi-messaging-sdk 0.54.5.
  - Replies: an ML-DSA-65 key signs `mldsa65-jcs-2024` and an ML-DSA-87 key
    `mldsa87-jcs-2024`; neither is passed over any more. The suite is the
    key's; nothing else chooses it.
  - Writes: an `mldsa87-jcs-2024` proof by an ML-DSA-87 `did:key` verifies.
    A proof under another parameter set's suite is refused in every pairing.
  - Profile secrets: an ML-DSA key may be given as an RFC 9964 AKP
    `privateKeyJwk`; it is published as the same Multikey and signs replies
    like a generated one.
  - Still refused, until a trust-tasks-proof release lifts them (each pinned
    by a test that fails when it does): an `mldsa65-jcs-2024` write, whose
    base64url `proofValue` trust-tasks-proof's verifier (≤ 0.46) does not
    admit — so a requester verifying through it refuses an ML-DSA-65 reply
    too — and an ML-DSA key of a `did:web` / `did:webvh` writer, Multikey or
    AKP `publicKeyJwk` alike, since `CachedDidResolver` maps no ML-DSA
    multicodec. An ML-DSA `did:key` still resolves through the registry's
    offline bridge: affinidi-did-common 0.6.2's `did:key` resolution refuses
    the ML-DSA multicodecs too.
- **ML-DSA `did:key` and `did:peer` senders resolve.** `trust-registry` turns
  on affinidi-did-resolver-cache-sdk's `ml-dsa` feature (0.10.4, over
  affinidi-did-common 0.6.3) on the resolver cache affinidi-tdk re-exports.
  An ML-DSA `did:key` or `did:peer:0`, and a `did:peer:2` with an ML-DSA key
  under purpose `V`, resolve locally; the cache's 1000-byte
  `max_did_size_in_bytes` does not count **one** ML-DSA key the DID carries
  (such a DID is 1804 characters or more) and still counts every other byte,
  so a `did:peer:2` with two ML-DSA keys is refused as oversized before it is
  parsed, and a write naming it is refused `proofInvalid`.
  - Security: 0.10.4 fixes a denial of service in 0.10.3's `ml-dsa` feature
    (no registry release turned it on). 0.10.3 left up to `max_did_parts`
    ML-DSA keys of a `did:peer:2` uncounted, and any 2592 bytes are a valid
    ML-DSA-87 key, so an unauthenticated sender could make the registry
    decode and cache a DID of about 35 KB (a document of about 1.5 MB, about
    50 ms of decoding) for every distinct DID it sent, before any signature or
    authcrypt tag was checked. 0.10.4 also bounds the DID document cache in
    bytes (32 MiB by default) as well as entries.
  - A DIDComm message signed with an ML-DSA key and authcrypted, from a
    `did:peer:2` holding that key and an X25519 key, now unpacks and verifies
    (before, the sender's DID was refused as oversized).
  - Trust Task writes: the resolver cache now resolves an ML-DSA `did:key`,
    but trust-tasks-proof 0.44's `CachedDidResolver` still maps no ML-DSA
    multicodec, so the offline `did:key` bridge stays (pinned by a test that
    fails when it can go). A `did:web` / `did:webvh` writer's ML-DSA key is
    still refused.

### Changed

- **Test mediator 0.66** (`test-trust-registry`): the first mediator on didwebvh-rs
  0.11, so the test graph no longer carries didwebvh-rs 0.10 beside 0.11.
- **didwebvh-rs 0.11, vta-sdk 0.111 and vti-secrets 0.60.** The VTI release
  built on didwebvh-rs 0.11 moves together with it. A did:webvh log whose
  `parameters.method` is unknown is now refused (it was read as
  `did:webvh:1.0`), and every proof of a proof set is verified. The lockfile
  takes vta-signing 0.3.1, which vta-sdk 0.111 needs.
- **`affinidi-messaging-sdk` 0.55.1 → 0.55.4**, with
  `affinidi-messaging-didcomm` 0.17.3 and `affinidi-did-authentication`
  0.6.1; `affinidi-secrets-resolver` floor 0.7.2 → 0.7.4. The hybrid envelope
  uses a recipient's ML-KEM-1024 key when it publishes one, and logging in to
  a mediator is hybrid when both DID documents opt in (see Added). Nothing
  changes for a classical registry or mediator.
- **did:key verification methods follow w3c-ccg/did-key-spec#78.** Moves to
  affinidi-did-common 0.6.5, affinidi-data-integrity 0.11.1, didwebvh-rs
  0.10.2 and trust-tasks-proof 0.48.1: an ML-DSA or SLH-DSA did:key is `did:key:u…#vm`, a base58btc (`z`)
  one is refused, and a Data Integrity proof naming a did:key method under any
  other fragment is refused. The registry's own did:keys are Ed25519, whose
  `did:key:z…#z…` form is unchanged.

- **A mediator reconnect is logged when it completes.** The delivery-layer
  receive path logged only `the mediator connection dropped; reconnecting`,
  so a drop that had already recovered read as an open outage. It now also
  logs, at `info`, `the mediator connection is back after <duration>;
  receiving again`. `/health` is unchanged: it already followed the
  connection back to `ok`.

- **TDK floors: affinidi-did-resolver-cache-sdk 0.10.4 and affinidi-did-common
  0.6.3; affinidi-tsp 0.6.1 in the lockfile.** affinidi-did-resolver-cache-sdk
  0.10.4 also moves the lockfile to affinidi-did-webs 0.16, affinidi-keri 0.9,
  did-scid 0.6.2 and didwebvh-rs 0.8.6.
  - affinidi-data-integrity 0.10.2 and its base64url `mldsa44-*` encoding
    came in together with trust-tasks-proof 0.46.1 (see **ML-DSA proofs in
    the W3C encoding** under Added).
- **The transient-resolution warning logs the verification method escaped.**
  The sender's `verificationMethod` and the resolver's message are logged as
  Debug-formatted fields, so a control character in them cannot start a
  forged log line (CWE-117).

## 0.32.0 (2026-11-25)


### Breaking

- **Capability enablement is shared by replicas on Redis or DynamoDB
  (#298).** The default capability store now comes from the repository
  (`TrustRecordAdminRepository::capability_store`, new, default `None`): the
  Redis adapter keeps the state in the hash `CAP#enablements`, the DynamoDB
  adapter in the partition `PK = CAP#enablements` of the records' table; CSV,
  in-memory and fjall keep the `TR_CAPABILITY_STATE` file. Each replica
  re-reads the shared state before it authorises or serves a capability or
  `governance/capability/*` task (refusing it as `unavailable` when the state
  cannot be read) and every `TR_CAPABILITY_REFRESH_SECS` (new, default 5) in
  the background; enable and disable write one enablement with a
  compare-and-swap on its revision, so concurrent changes on two replicas lose
  no update. Every store call is abandoned after 10 s (`STORE_TIMEOUT`), and
  the DynamoDB capability store's own client copy gets SDK request timeouts
  (3 s per attempt, 8 s per operation; the records' and dedup client is
  unchanged); callers waiting on a stalled store share the read that stalls
  and its failure, so they all fail within about one timeout. API:
  `CapabilityStateStore` is now async and per enablement
  (`load`, `put(key, expected_revision, state) -> Put`, `is_shared`, which
  defaults to `true`; `save` is gone); `CapabilitySet::new` is async;
  `CapabilityState` has `revision` and `changeId` members (the latter lets a
  change recognise its own write when a DynamoDB SDK retry of a landed
  attempt reports a conflict); `CapabilityError` is `Clone`; `MemoryCapabilityStore` is
  `Clone` (clones share one state) and reports itself shared; `ServerConfig`
  has `capability_refresh_interval`. New: `CapabilitySet::refresh`,
  `spawn_refresher`, `join_refresher` (`ServerHandle::join` awaits it),
  `serves`, `import_state_file`, `STORE_TIMEOUT`,
  `TaskHandler::with_capability_refresh`, and the `RedisCapabilityStore` /
  `DynamoDbCapabilityStore` types. **Upgrade:** a `TR_CAPABILITY_STATE` file
  is merged into the shared state (writing only enablements it has never
  held) and renamed to `<file>.imported` once that has fully succeeded; a
  failed write fails startup and the next start retries. With several
  replicas, each one's file is merged on its first start, so enablements any
  of them had are carried over, and where two files disagree on one
  enablement the first replica to start wins (check `governance/capability/list`
  after the upgrade). **Downgrade:** an earlier release reads only the file. Rename
  `<file>.imported` back to restore the state as it was at the upgrade;
  changes made since live only in Redis/DynamoDB (`HGETALL CAP#enablements`,
  or a `Query` of `PK = CAP#enablements`) and must be re-applied by hand. The
  state file now carries `revision` and `changeId` members per enablement,
  which earlier releases ignore.

- **Dependencies move to the TDK 0.50 generation vta-sdk 0.94 declares, and
  the graph holds one trust-tasks copy**: `vta-sdk` 0.92 → 0.94,
  `vti-secrets` 0.41 → 0.43 (vti-common 0.70), `affinidi-tdk` 0.49 → 0.50,
  `affinidi-messaging-sdk` 0.50 → 0.51, the `trust-tasks-*` runtime crates
  0.41.2, `trust-tasks-build` 0.2.2, and (test only)
  `affinidi-messaging-test-mediator` 0.56. affinidi-messaging-sdk 0.51 is on
  trust-tasks 0.41, so the trust-tasks-rs / -proof 0.40 copies leave the
  graph; `cargo tree -d` lists no duplicate `affinidi-*`, `trust-tasks-*`,
  `vta-*` or `vti-*` crate. Types from `affinidi-tdk`,
  `affinidi-messaging-sdk` and `trust-tasks-rs` cross the public API of
  `trust-registry` and `trql-client`, so an embedder moves with them; this is
  also the first published `trql-client` off trust-tasks 0.37 (0.31.0 still
  declares `^0.37.2`). The ignored `mediator_e2e` suite runs against the
  multi-arch `ghcr.io/affinidi/messaging-mediator:v0.56.0` image.

- **Dependencies move to the TDK 0.49 generation vta-sdk 0.92 declares
  (affinidi-crypto 0.4)**: `vta-sdk` 0.90 → 0.92, `vti-secrets` 0.39 → 0.41
  (vti-common 0.68), `affinidi-tdk` 0.45 → 0.49, `affinidi-messaging-sdk`
  0.47 → 0.50, `affinidi-messaging-core` 0.1.15, `affinidi-did-common` 0.4 →
  0.5 (with affinidi-data-integrity 0.9, affinidi-secrets-resolver 0.6,
  affinidi-did-resolver-cache-sdk 0.9, affinidi-encoding 0.2), the
  `trust-tasks-*` runtime crates 0.39 → 0.41, `trust-tasks-build` 0.2.1, and
  (test only) `affinidi-messaging-test-mediator` 0.55. Types from
  `affinidi-tdk`, `affinidi-messaging-sdk` and `trust-tasks-rs` cross the
  public API of `trust-registry` and `trql-client`, so an embedder moves with
  them. affinidi-messaging-sdk 0.50 still requires trust-tasks-rs 0.40, so the
  graph carries that copy alongside 0.41 until the SDK moves; no trust-tasks
  type crosses between the SDK and the registry, so the two do not meet.
  `trql-client` no longer depends on `affinidi-messaging-sdk` directly: its
  `tsp` feature gets the SDK's `tsp` through `affinidi-tdk/tsp`. The
  `registry/*` 0.1 wire handlers stay, for clients that still send them.
  CI builds and lints with Rust 1.100.0 (MSRV stays 1.95). The ignored
  `mediator_e2e` suite runs against the multi-arch mediator image
  `ghcr.io/affinidi/messaging-mediator:v0.55.0` from GHCR, where the
  mediator's `publish-images` workflow always publishes (the ECR Public mirror
  it replaces is optional and has no 0.55 image); v0.33.1 there was arm64
  only, so it failed on amd64 runners with `exec format error`. It passes
  `--allow-plaintext-file`, which that `mediator-setup` needs for a file
  secret store in a `container` deployment, and runs the mediator container
  as the user that wrote its owner-only config (the 0.55 image runs as
  uid 10001, which cannot read it), with the config directory also mounted
  at `/etc/mediator/conf`, where a `container` deployment's config names its
  secrets file, and with `security.network_mode=open`, since a `container`
  deployment is now closed by default and the registry and test clients
  self-register.

- **Dependencies move to the family vta-sdk 0.90 declares (affinidi-crypto
  0.3)**: `vta-sdk` 0.80 → 0.90, `vti-secrets` 0.29 → 0.39 (vti-common 0.66;
  its `SecretsConfig`/`SecretBackend` are in `configs::secret_store`'s public
  signatures, so an embedder naming them needs vti-secrets 0.39),
  `affinidi-tdk` 0.37 → 0.45, `affinidi-messaging-sdk` 0.45 → 0.47.2,
  `affinidi-messaging-core` 0.1.14, `affinidi-did-common` 0.4.7, the
  `trust-tasks-*` runtime crates 0.37 → 0.39, `trust-tasks-build` 0.1 → 0.2,
  and (test only) `affinidi-messaging-test-mediator` 0.53. Types from
  `affinidi-tdk`, `affinidi-messaging-sdk` and `trust-tasks-rs` cross the
  public API of `trust-registry` and `trql-client`, so an embedder moves with
  them. The three caps an intermediate step needed (`affinidi-did-common`
  `<0.4.7`, `affinidi-messaging-didcomm` `<0.15.14`,
  `affinidi-secrets-resolver` `<0.5.18`) are gone, and so are the direct
  `affinidi-messaging-didcomm` / `affinidi-secrets-resolver` dependencies that
  carried them: a resolve without our lockfile (an embedder, `cargo install`)
  lands on one affinidi-crypto (0.3), one affinidi-tdk, one messaging SDK and
  one trust-tasks-rs. Every other dependency is at its latest release.
  - A DID profile secret whose JWK public key is not its private key's is now
    refused when the profile is read (affinidi-secrets-resolver 0.5.19), not
    when the DID document is built; either way the registry does not start.
    The registry's own re-derivation for JWK-loaded P-256/secp256k1 keys is
    removed, since the resolver now loads them in the form it publishes.
  - **Upgrade note: proxy URLs for the mediator websocket.** With
    affinidi-messaging-sdk 0.47 (from 0.46.1), an `HTTPS_PROXY` / `ALL_PROXY`
    whose scheme is `https://` or a non-HTTP one such as `socks5://` is
    refused when the mediator websocket connects; it used to be sent a
    plaintext `CONNECT`. A deployment that names a plain HTTP proxy as
    `HTTPS_PROXY=https://proxy:3128` loses its mediator connection after
    upgrading: write it as `http://proxy:3128`. A percent-escaped proxy
    password is now sent decoded.
  - Write proofs from a DID that names `localhost` or a private-network host
    are refused before resolution, and each resolution has a 10 s deadline
    (trust-tasks-proof 0.38 `CachedDidResolver`). The registry's DID resolver
    already refused such hosts (`HostPolicy::PublicOnly`), so only the
    message changes; a resolution that times out is `proofInvalid`, as any
    other resolver failure already was.
- **TRQP identifiers are validated wherever a client supplies one** (#210).
  `EntityId`, `AuthorityId`, `Action` and `Resource` gain `parse` and
  `TryFrom<String>`/`TryFrom<&str>` (non-empty, at most
  `MAX_IDENTIFIER_BYTES` = 2048 bytes, RFC 3986) and lose `Default`. A
  `registry/record/put` with an invalid identifier, and a
  `registry/recognition`/`registry/authorization` query with one, are refused
  as `malformedRequest`, as the HTTP endpoints already refused it with `400`;
  so is a `git-trust/grant` whose subject or resource is invalid, and a DIDComm
  `trqp/1.0` query answers it with its bad-request problem report. `parse`
  normalises a did:scid entity or authority exactly as `new` does. `new` and
  `Deserialize` skip the rules, for values already stored: records written
  before them are still read, listed and deleted (and git-trust revoked) by
  their exact key.
- **HTTP TRQP answer shapes** (#209, #247, #252): `http::handlers::trqp::OutputDto`
  is replaced by `AuthorizationAnswer` / `RecognitionAnswer` (the queried flag
  is a `bool`), `InputDto` holds plain strings, and the answers' `context` is
  the stored one (the request context is no longer merged in). `AppError`'s
  `BadRequest` carries `detail`, `NotFound` carries `detail`, `Internal` drops
  `details`, and `UnsupportedMediaType` is new.
- **`DidcommConfig::did_document` is `Option<serde_json::Value>`** (#251),
  parsed once at load; `None` means no document is published. A
  `DID_DOCUMENT` that is valid JSON but not an object now stops startup.
- **`POST /trust-tasks` answers `404` on a registry with no DID** (#211):
  REST-only (`ENABLE_DIDCOMM=false`) and `TrustRegistryConfig::embedded`
  without a profile. It used to answer with `"issuer": ""` and no proof, and
  reject any document that named a recipient. The TRQP endpoints are
  unaffected.
- **`setup-trust-registry` has no default `--did-method`.** With
  `--mediator-did` it needs one of three identity modes: `--did-method`
  (new DID), `--tr-did` with `--tr-did-secret-file` (existing DID; each now
  requires the other), or `--profile` alone (existing profile: loaded and
  validated, no key generated, which the old default made unreachable). The
  DIDComm options without `--mediator-did` are refused. Add
  `--did-method=peer` to keep the old behaviour (#220).
- **`setup-trust-registry` creates test identities only with
  `--with-test-identities`** (or `--test-in-pipeline`, now a switch that also
  accepts `=true`). It no longer opens two test accounts on the mediator and
  writes `.env.test` on every DIDComm setup (#222).
- **`generate-secrets` is removed.** It was an undocumented near-copy of
  `setup-trust-registry` that generated a differently shaped DID;
  `setup-trust-registry --with-test-identities` covers what it did (#258).
- **`didcomm::did_document::build_did_document` and
  `build_verification_methods` return `Result`, and `build_public_jwk` is
  removed.** A secret that cannot be published is an error rather than a
  `"publicKeyJwk": {}` entry; the registry stops at startup with it (#204).
- **`setup-trust-registry --profile` takes a location only** (`file://`,
  `aws_secrets://`, `aws_parameter_store://`). An inline JSON profile or
  `string://<JSON>` is refused without being repeated: it put private keys on
  the command line and the command echoed them. Save the profile to an
  owner-only file, or use `--tr-did` / `--tr-did-secret-file`.
- **`trust-registry setup --from` no longer replaces an existing `env_out`**
  unless given `--force`, which backs it up first (#223).
- **`messaging` (feature `tsp`) no longer uses `affinidi-messaging-delivery`.**
  `messaging::outbox_store` (`FjallOutboxStore`) and `MessagingStore::outbox`
  are removed; `build_messaging` takes no outbox keyspace;
  `RegistryMessaging` has a `transport` (the SDK's `DidCommTransport`) instead
  of a `service`; `run_inbound_loop` is replaced by a crate-private receive
  loop. New `messaging::service::start_shared_delivery`.
- **`tsp::process_tsp_frame` and `tsp::FrameOutcome` are removed**: TSP is
  received only on the delivery-layer path now, which unpacks in the SDK.
  `tsp::dispatch_tsp_application` returns `Result<tsp::TspDispatch, String>`
  (`Err`: not a Trust Task envelope; `TspDispatch::Retryable`: a
  `retryable` refusal that could not be sent, so the frame stays queued).
- **`DIDCommError::UnreachableDidDocument` carries the URL that was tried**
  (`https://{domain}/.well-known/did.json`, or `https://{domain}/{path}/did.json`
  for a `did:web` with a path).
- **Trust Task refusals carry the codes the task specifications declare**
  (#195), instead of `taskFailed` with the code spelled in the message:
  `registry/record/put:alreadyExists` / `:notFound` (a strict put),
  `registry/record/delete:notFound`, `registry/record/query:notFound` (a fully
  keyed query), `governance/capability/enable:unknownCapability`,
  `:alreadyEnabled`, `:configInvalid` (was `malformedRequest`),
  `governance/capability/disable:notEnabled`, `git-trust/grant:alreadyGranted`
  and `git-trust/revoke:notGranted`, each with the specification's
  `retryable: false`. A client matching `taskFailed` or the old
  `already_granted:` / `not_enabled:` message prefixes must match the code.
  The codes hang off the descriptor table:
  `trust_tasks::descriptor::{TaskError, TaskDescriptor::errors,
  TaskDescriptor::error_code, spec_error}`.
- **Capability enablement is per authority** (#197). The state is keyed by
  `capabilities::EnablementKey` (capability, authority): several communities
  may each enable `git-trust` under their own authority, and a grant, revoke or
  disable acts on the enablement of the authority the issuer may act for. An
  issuer that may act for several enabled authorities names one in the
  request's `ext."com.affinidi.trust-registry".authority`; without it the
  request is refused as `malformedRequest`. `governance/capability/list`
  returns one entry per enablement, with
  `ext."com.affinidi.trust-registry".entries[i]` naming the capability and
  authority of `capabilities[i]`. Rust API: `CapabilitySet::disable` and
  `snapshot` take the authority; `configured_authority` is replaced by
  `authorities`; `list` returns `ListedCapability`; `CapabilitySnapshot` gains
  `tasks`; `CapabilityStateStore` loads and saves `CapabilityStates`;
  `CapabilityState` has no `delegate`; `CapabilityError::UnknownCapability`
  carries a message and there is a new `AuthorityRequired`. The live admin
  dispatcher serves a capability's tasks only while one authority has it
  enabled; the `TaskHandler` dispatches through the chosen enablement's own.
  The `TR_CAPABILITY_STATE` file of earlier releases (one slot per capability)
  is read and migrated, and is written in the new format
  (`{"format": 2, "enablements": [...]}`) on the next enable or disable.
  **Downgrade:** an earlier release refuses to start on a format-2 file. The
  file is rewritten only by the first enable or disable after the upgrade, so
  back it up before that (or before upgrading) and restore the backup to go
  back; otherwise convert it by hand to `{"<capability>": {<state>}}`, keeping
  one enablement per capability. A format-2 entry whose `authority` is not
  its config's (normalised) `authority` is refused at load.
- **`governance/capability/enable` checks what it is given** (#235): a version
  other than the built-in manifest's is `unknownCapability`; `delegate` is
  refused as `configInvalid`, since the registry has no delegation mechanism
  (`CapabilitySet::enable` refuses it for every caller); a `manifest` that is
  not the built-in one is `configInvalid`.
- **did:scid references are normalised** (#236): `EntityId::new` and
  `AuthorityId::new` drop a did:scid `?src=` locator, so records, record keys,
  queries, the capability authority and the replay-record key all use the bare
  DID, and a write addressed to the registry's did:scid with a locator is
  accepted. A record an earlier release stored with a locator is still reached
  by the spelling it was stored under: TRQP queries on every transport (the
  `registry/*` tasks, `POST /recognition` / `/authorization` and DIDComm
  `trqp/1.0`, through the new `storage::repository::find_either_spelling`),
  keyed fetches, deletes, and `git-trust/grant` / `revoke` (whose legacy
  state may name the authority with its locator) fall back to it. A query or
  delete by the bare DID does not find such a record: a bare-DID delete
  answers `registry/record/delete:notFound`, which vtc-service treats as
  done. Re-put it to move it to the bare DID. The CSV backend normalises as it
  loads, so its located rows are re-keyed in memory, and a file holding both
  spellings of one key keeps one of them. New `domain::normalise_reference`,
  `TrustRecordQuery::normalised` and `EntityId::as_written` /
  `AuthorityId::as_written`.
- **`configs::vta::rotate_did` returns `RotateError`** (`reason`,
  `transient`) instead of a `String`.
- **`server::start()` returns `std::process::ExitCode`** instead of never
  returning: success after a SIGTERM/Ctrl-C stop, failure when startup fails
  or a server task ends on its own. A `main` that called `start().await`
  returns its value.
- **`ServerHandle::join` returns `Result<(), BoxError>`**: `Err` when a task
  ended without a shutdown request, failed, panicked, or had to be aborted
  after its grace period. `ServerHandle::shutdown` still returns `()` and logs
  a failure.
- **`trust_tasks::build_verifier` takes `(&Arc<RegistryHealth>,
  &CancellationToken)`** and retries a DID resolver that could not be built
  (see Fixed).
- **`didcomm::transport_capability::report_at_startup` takes a
  `&DidcommConfig`** and returns a `health::TransportState`.
- **`health::WriteStatus` is `#[non_exhaustive]`** and has `Starting` and
  `Unknown`; `RegistryHealth` no longer derives `Debug` field-by-field (its
  `Debug` prints the `/health` body).
- **Removed from the public API:** `SharedData` (now crate-private, as is the
  `http::handlers` module and `http::application_routes`; mount
  `TrustRegistry::router()` instead, nesting it under any prefix),
  `SharedData::service_start_timestamp`, the `api_prefix` parameter of
  `application_routes`, and `TrustRecordError::MissingTimeRequested` /
  `MissingTimeEvaluated` (never constructed). `BoxError` is one crate-level
  alias, `trust_registry::BoxError`.
- **The registry refuses to start when `ADMIN_DIDS` lists the test client's
  former sample DID** (`did:peer:2.Vz6Mkpun7x…`), whose private keys were
  committed to this repository; anyone could make its proofs. `.env.example`
  listed it, so a `.env` copied from it must drop it. New
  `configs::didcomm::check_admin_dids_not_published` and
  `PUBLISHED_SAMPLE_ADMIN_DIDS`.
- **`setup-trust-registry --tr-did-secret <json>` is replaced by
  `--tr-did-secret-file <path>`** (`-e`; `-` reads standard input), so the
  keys stay out of shell history and the process list.
- **`didcomm::handlers::HandlerContext` has no `sender_did`**, and its
  `authenticated_sender` is a `String`: protocol handlers are called only for
  a message whose sender the envelope authenticated, and answer that sender.
- **`AuditLog` and `EmitInput` are `#[non_exhaustive]`** and have new public
  fields (`AuditLog::authenticated_sender` and `sequence`,
  `EmitInput::authenticated_sender` and `sequence`). Code outside this crate
  can no longer build them with struct literals or match them exhaustively;
  build an `AuditLog` with `AuditLogBuilder`. Released as part of 0.32.0.
- **`BaseAuditLogger` no longer numbers entries**; it renders the `sequence`
  the entry carries, which `BoundedAuditLogger` assigns.
- **The audit entry model is typed** (#248). `AuditLogBuilder::new` takes the
  `AuditOperation` (there is no `Default` and no `.operation()`), so an entry
  can no longer default to a successful `READ`. `AuditLog::extra` /
  `EmitInput::extra` (a string carrying an `audit.error=` / `audit.reason=`
  prefix) is replaced by `reason: Option<AuditReason>` (`code`, `message`),
  rendered as `error` for a `FAILURE` and as `reason` otherwise;
  `build_failure` / `build_unauthorized` take `impl Into<AuditReason>` (a
  string still works). The unrendered `target` field is gone from `AuditLog`
  and `EmitInput`. New `AuditLog::role` / `EmitInput::role` (`AuditRole`) and
  `AuditLogBuilder::role`; `EmitInput::status` is an `AuditStatus`, not a
  string. `AUDIT_ROLE_ADMIN` is defined once (in `audit::model`, re-exported
  from `audit::audit_logger`), with a new `AUDIT_ROLE_UNPROVEN`.
  `AuditOperation`, `AuditStatus` and `AuditRole` are `#[non_exhaustive]`,
  and gain `AuditOperation::Summary` and `AuditStatus::{Replayed,
  DuplicateInFlight}`.
- **`dedup::execute_once` returns `dedup::Once`** (`outcome` plus a
  `Disposition`: `Executed`, `Replayed`, `InFlight`, `NotClaimed`) instead of
  the bare outcome (#241). `dedup::dispatch_idempotent`, which production
  never called, is now test-only.
- **`trust_tasks::payloads::v2` is renamed `camel`** (it holds 0.2 of some
  tasks and 0.3 of others), and the unused re-exports
  `RecordPutResponseMessage` and `SpecTrustRecord` are removed (#238).
- **`trql-client`: `HttpsTransportConfig` is `#[non_exhaustive]`** and has
  new public fields (`allow_insecure_http`, `max_response_bytes`,
  `allow_non_public_addresses`). Build it with `HttpsTransportConfig::new`
  and set fields on the value; struct literals no longer compile.
- **`trql-client`: `HttpsTransport` connects only to public addresses by
  default.** It refuses loopback, private, link-local, shared, multicast and
  other non-public addresses: an IP literal in the URL is refused by
  `HttpsTransport::new`, and a host name is refused at connect time if any
  address it resolves to is not public. It also connects directly, ignoring
  proxy settings from the environment. **A client of a registry on a private
  network, on this machine (`localhost`, `127.0.0.1`) or behind a proxy must
  set `HttpsTransportConfig::allow_non_public_addresses = true`**; set it only
  for a URL you configured, not one taken from a DID document you do not
  control.
- **`didcomm::listener::MessageHandler::handle` has no default body, and
  `DefaultHandler` is gone.** The default logged every decrypted message at
  `info`. Implementations must say what they do, and their result now
  decides delivery: `Ok` acks the message at the mediator, `Err` leaves it
  queued for a bounded redelivery.
- **`didcomm::handlers::ProtocolHandler` declares `handles(&self, type) ->
  bool`** instead of `get_supported_inbound_message_types`. `BaseHandler` is
  no longer generic (`BaseHandler::build_from_arc` still takes the
  repository). `HandlerContext` has no `pthid`, and `didcomm::get_parent_thread_id`
  is removed: the value fell back to the thread id and was not a parent
  thread.
- **The unused DIDComm senders are removed or replaced:**
  `didcomm::problem_report::send_problem_report` and
  `didcomm::transport::send_response` (both could address a reply to any
  DID) are removed; `transport::build_response` is now `build_reply`, and
  `build_problem_report` takes the report by reference and no `pthid`. Every
  reply now goes through one sender that only answers the authenticated
  sender.

- **Configuration is strict: a value that does not parse stops startup with an
  error naming the variable**, where it used to be replaced by a default or
  reported without the variable's name. A configuration that started before
  may now refuse to (#214, #215, #217, #219, #255):
  - `TR_STORAGE_BACKEND`: anything but `csv`, `dynamodb`/`ddb`, `redis` or
    `fjall` (case-insensitive) is an error; it used to select the CSV file.
    Unset still means `csv`.
  - `FILE_STORAGE_UPDATE_INTERVAL_SEC`: must be a positive whole number; `0`
    (which spun the CSV sync task) and non-numbers are errors.
    `FileStorage::try_new` also refuses `0`.
  - `AUDIT_LOG_FORMAT`: anything but `json` or `text` is an error; it used to
    become `json`.
  - `DID_CHECK_MAX_ATTEMPTS`, `DID_CHECK_INITIAL_DELAY_SECS`,
    `DID_CHECK_MAX_DELAY_SECS`: must be positive whole numbers, with the
    maximum delay at least the initial one; bad values used to fall back to
    the defaults. `DidDocumentRetryConfig::default()` now matches the
    environment defaults (maximum delay `20`, was `30`).
  - `TR_SECRETS_ALLOW_PLAINTEXT`: must be `true` or `false` (anything else
    used to mean `false`); `VAULT_SKIP_VERIFY` / `TR_SECRETS_VAULT_SKIP_VERIFY`:
    one of `true`/`false`, `1`/`0`, `yes`/`no` (anything else used to mean
    `false`). `DDB_USE_TEST_CREDENTIALS` (new) is `true`/`false`.
  - `PROFILE_CONFIG`, `DID_DOCUMENT`, `TR_VTA_CREDENTIAL`: a value that starts
    like a URI (`<scheme>:`) with a scheme other than `string://`, `file://`,
    `aws_secrets://` or `aws_parameter_store://` is an error naming the
    variable; it used to be taken as the literal value. Inline JSON is still
    the value itself. `DID_DOCUMENT` must now be JSON.
- **DynamoDB: the region is no longer forced to `ap-southeast-1`.** With
  `AWS_REGION` unset the AWS SDK resolves it (`AWS_DEFAULT_REGION`, the
  profile, instance metadata); a deployment that relied on the old default
  must set `AWS_REGION=ap-southeast-1`. **Test credentials are used only with
  `DDB_USE_TEST_CREDENTIALS=true`**, never because the endpoint URL contains
  `local`; DynamoDB Local / LocalStack setups without real credentials must
  set it. `DYNAMODB_ENDPOINT` is the endpoint variable; `AWS_ENDPOINT` is
  deprecated (still read, with a warning) and both set to different values
  is an error. `DynamoDbStorageConfig` has a new public field
  `use_test_credentials` (#215).
- **Secret-store selection agrees with `vti-secrets` and refuses ambiguous or
  half-configured setups** (#217):
  - `TR_SECRETS_AZURE_SECRET_NAME` without `TR_SECRETS_AZURE_VAULT_URL` (or
    the reverse), `TR_SECRETS_VAULT_SECRET_PATH` without a Vault address (or
    the reverse), and `TR_SECRETS_GCP_SECRET_NAME` without
    `TR_SECRETS_GCP_PROJECT` are errors naming the missing variable; they
    used to land the profile in another store (the keyring) or fail with a
    message about plaintext.
  - Setting the activating variables of more than one backend is an error
    unless `TR_SECRETS_BACKEND` (new) names one; it used to pick by priority.
  - `VAULT_ADDR`, `VAULT_TOKEN`, `VAULT_NAMESPACE` and `VAULT_SKIP_VERIFY` are
    honoured only when Vault is requested (`TR_SECRETS_VAULT_SECRET_PATH` or
    `TR_SECRETS_BACKEND=vault`); an ambient `VAULT_ADDR` no longer selects
    Vault or breaks another backend.
  - `secret_store::secrets_config_from_env` returns `Result`, and
    `backend_selected` follows the same rule as `vti_secrets::create_seed_store`
    (Azure is selected by its vault URL, Vault by its address).
    `setup-trust-registry` refuses to provision into the read-only
    `TR_SECRETS_SEED`.
- **The VTA offline cache has its own slot in the secret store** (#218): the
  configured secret name (Vault path, Kubernetes `Secret` name, keyring
  service) with `-vta-cache` appended, or `<TR_SECRETS_DATA_DIR>/vta-cache/`
  for the plaintext file. It no longer overwrites a provisioned profile
  bundle. A cache an earlier release wrote to the unsuffixed slot is still
  read; grant the registry access to the new name. `VtaSecretCache` is now
  built with `VtaSecretCache::new(config, data_dir)`, `startup_profile_json`
  takes the `VtaConfig` and the cache, and `rotate_did` takes the
  `Option<&VtaConfig>` it rotates through as its first argument.
- **Environment reads moved inside the `Configs` boundary** (#257).
  `DidcommConfig` has new public fields `messaging_store_path`
  (`TR_MESSAGING_STORE_PATH`, else `<TR_SECRETS_DATA_DIR>/messaging`),
  `relationship_limits` (`tsp`; the `TR_TSP_*` bounds, so a bad value now
  stops startup instead of the listener) and `vta` (`vta`; the credential
  `did/rotate` uses, loaded once instead of re-read from `TR_VTA_*` on every
  rotation). An embedded registry is unaffected by those variables;
  `TrustRegistryConfig::embedded` puts the messaging store under its data
  directory.
- **`.env.example` starts with `ENABLE_DIDCOMM=false`** and no sample
  `PROFILE_CONFIG` (the old one was not valid JSON), so a copy of it starts;
  `setup-trust-registry` now writes `ENABLE_DIDCOMM` to `.env` (#259).
- **`trql-client`: `TrqlError`, `TransportKind`, `TrqpQuery`,
  `ServiceCapabilities`, `TransportChoice`, `DidcommTransportConfig` and
  `TspTransportConfig` are `#[non_exhaustive]`**, so new variants, fields and
  options are no longer breaking. Outside the crate, a `match` on `TrqlError`
  or `TransportKind` needs a wildcard arm, and these structs can no longer be
  built with struct literals: use `TrqpQuery::new` with `at`/`locator`,
  `TransportChoice::new(kind, endpoint)`, `ServiceCapabilities::default()`
  with `with_tsp`/`with_didcomm`/`with_https` (or `from_document`), and
  `DidcommTransportConfig::new()` / `TspTransportConfig::new()` with
  `with_reply_timeout`. `TrqlError` variants can still be constructed.
- **`trql-client`: the build-script-generated `specs` module is private.**
  The request/response types stay public as `trql_client::payloads::{v0_1,
  v0_2}`.
- **`trql-client`: an answer to `TrqpQuery::at(time)` must be for that
  time.** A reply whose `asOf` (0.1: `time_requested`) is absent or names
  another instant is refused as `TrqlError::AnswerMismatch` instead of being
  returned, so a registry that ignores `context.time` can no longer pass off
  a "now" answer as an "as of then" one.
- **`trql-client`: over HTTPS, an error status never yields an answer.** A
  non-2xx reply whose body is a Trust Task document other than
  `trust-task-error` (for example a `#response` granting the query under a
  `403` or `502`) is now `TrqlError::Contract` instead of being accepted. A
  2xx reply carrying a `trust-task-error` is, as before,
  `TrqlError::Rejected`.
- **`trql-client`: a DIDComm or TSP query fails fast when the reply stream is
  down.** Once the transport's polls have failed, or its mediator websocket
  has been disconnected (mediator unreachable, credentials rejected), for 10
  seconds without a break, in-flight and new queries fail with
  `TrqlError::Transport` ("inbound stream unavailable: …") instead of
  `TrqlError::Timeout` after the reply window; it clears once polls succeed
  with the websocket connected. A stopped reply-routing task is reported as
  `TrqlError::Transport` ("reply demux task stopped") instead of a timeout.
  `TrqlError::Timeout::waited_secs` rounds up, so a sub-second window no
  longer reports 0.
- **`trql-client`: an `asOf` echo written more coarsely than the asked time**
  (whole seconds, milliseconds) matches the asked time truncated to that
  precision; any other difference is an `AnswerMismatch`.
- **`trql-client`: the DIDComm transport deletes every inbound message it
  cannot use** from the mediator (late or unsolicited replies, replies from a
  party other than the one addressed, malformed envelopes, and other DIDComm
  message types), as the TSP transport already did. A routed reply is still
  deleted only after its query holds it. The transport's profile must not be
  shared with another consumer, as its documentation already required.
- **The `trqp` crate is no longer published** (`publish = false`). It was a
  placeholder whose binary printed a greeting. The versions already on
  crates.io are left as they are.

- **Storage API cleanup.** `LocalStorage::save` (a second copy of `create`)
  is removed. `TrustRecordAdminRepository::read` has a default implementation
  in terms of `find_by_query`, and no adapter overrides it any more (an
  external implementation still may). The `is_enabled` fields of
  `FileStorageConfig`, `DynamoDbStorageConfig`, `RedisStorageConfig` and
  `FjallStorageConfig`, which nothing read, are removed. The unused
  `configs::server::ProfileConfig` is removed (`configs::ProfileConfig`, from
  `configs::didcomm`, is unchanged).
  `TrustStorageRepoFactory::create`, `RedisStorage::new` and
  `FjallStorage::new` return `Box<dyn Error + Send + Sync>`, and the factory
  passes the backend's error through instead of flattening it to a string.
- **Repository error payloads are the storage key.** Every adapter reports a
  duplicate create as `RecordAlreadyExists(<key>)` and a missing record as
  `RecordNotFound(<key>)`, where `<key>` is `TR#<authority>#<action>#<resource>#<entity>`
  (new `RepositoryError::already_exists` / `not_found`). Messages read
  `Record already exists: TR#…` instead of `Record already exists: Record
  already exists: …`, and the CSV backend no longer uses its own
  `entity|authority|action|resource` format. These strings reach clients as
  the `TaskFailed` reason.
- **`MessageIdStore` claims carry a token** (#194): `Claim::Acquired` is
  `Claim::Acquired(ClaimToken)`, and `complete` and `release` take the token.
  They act only for the claim that still holds the id, so a claimant whose
  lease lapsed and was taken over cannot overwrite or free the new claim;
  `complete` then returns the new `DedupError::ClaimLost`. A host's own
  `MessageIdStore` must follow the new contract (the conformance suite states
  it).
- **`dedup::DEFAULT_IN_FLIGHT_TTL` is 2 minutes** (was 5), so a sender
  retrying a document whose claimant died gets a definite answer inside the
  5-minute acceptance window. `TR_DEDUP_IN_FLIGHT_LEASE_SEC` sets it.
- **`RedisStorage` holds a `ConnectionManager`** instead of an exclusively
  locked `MultiplexedConnection` (#212). The Redis backend now needs Redis 5
  or later.
- **Upgrade note, DynamoDB:** the record of accepted documents writes items
  with `PK = MID#<issuer>#<id>` in the records' table, with `PutItem`,
  `UpdateItem`, `DeleteItem` and `GetItem`. An IAM policy that restricts the
  registry to `dynamodb:LeadingKeys = TR`, or to the record actions only, must
  allow `MID#*` leading keys and those actions, or every write is refused as
  unavailable.
- **`execute_once` bounds an execution by the store's lease**
  (`MessageIdStore::in_flight_lease`, new, defaulted) less `LEASE_MARGIN`, and
  answers a copy whose claim was taken over with the stored outcome.

### Added

- **`/livez` and `/readyz` for Kubernetes probes.** `GET /livez` answers
  `200 {"status":"ok"}` while the process serves HTTP and checks nothing else;
  `GET /readyz` answers `200 {"status":"ready","storage":"ok"}`, or `503` with
  `"storage":"unavailable"` while the record store does not answer (the same
  cached probe `/health` reports). The write path does not affect readiness, so
  a mediator outage never drains the read path. Both are exempt from the
  request limits. `/health` is unchanged. API: `TrustRegistry::probe_router`
  (new, separate from `health_router` so a host with its own probes can leave
  it out) and `RegistryHealth::readiness`.
- **Release support policy and a generated release schedule (#272).**
  RELEASES.md and SECURITY.md state the commitment explicitly: the newest two
  GA minor releases (N and N-1) are supported, however short-lived — at the
  current cadence N-1 may be supported for only days, so track the latest GA —
  what "supported" means, and how a fix is delivered (backport label, then a
  patch release). The schedule table in RELEASES.md is now generated from the
  `v*` tags by `scripts/release_schedule.py` (with unit tests);
  `release-schedule.yml` regenerates it after every release tag and daily, and
  opens (or closes) the PR; the `release schedule` job in `checks.yaml` fails
  a PR into `main` that changes RELEASES.md or the generator and leaves the
  table not matching the tags. Its dates are UTC, which moves 0.29's
  RC/GA date and 0.27's end of life from 2026-10-29 to 2026-10-28 (the date
  0.29's changelog heading already carries).
- **`trql-client`: `trql_client::trust_tasks`** re-exports `TrustTask`,
  `TrustTaskCode` and `StandardCode`, so matching a rejection code or
  implementing `TrqlTransport` needs no direct `trust-tasks-rs` dependency.
- **`trql-client`: `with_*` setters on `HttpsTransportConfig`**
  (`with_timeout`, `with_connect_timeout`, `with_bearer_token`,
  `with_allow_insecure_http`, `with_max_response_bytes`,
  `with_allow_non_public_addresses`).
- **`trql-client`: `DidcommTransport::inbound_error` and
  `TspTransport::inbound_error`** report why the transport cannot receive
  replies (its inbound stream keeps failing, or its routing task stopped).
- **`trql-client` has its own README** on crates.io, and docs.rs renders all
  its features.
- **`test-trust-registry`: `TestTrustRegistryBuilder::did`** gives a
  REST-only registry a DID, so `trql-client` can query its
  `POST /trust-tasks`; **`TestTrustRegistryBuilder::tsp`** turns on its TSP
  binding under `spawn_with_mediator` (a `tsp` build alone never did, so the
  routed TSP test could not pass). New tests query the real registry through
  `trql-client` over HTTPS, DIDComm and TSP.
- **One conformance suite for every storage adapter** (#256, #213). The
  in-memory, CSV and fjall adapters run it always; Redis when
  `TR_TEST_REDIS_URL` is set, DynamoDB when `TR_TEST_DYNAMODB_ENDPOINT` is. It
  checks strict create, strict update and delete semantics, `read` and
  `find_by_query` agreement, field round trips, error variants and messages,
  corrupt-value handling, and that concurrent strict creates of one key
  (split across two handles where the backend allows) produce exactly one
  success.
- **`/health` reports each dependency** (additive fields; `status` stays
  `"OK"` when healthy and the response stays `200`): `storage`
  (`ok`/`unavailable`, a record-store lookup cached for five seconds),
  `verifier` (`ok`/`didKeyOnly`), `transports` (`ok`/`mismatch`/`unknown`,
  the advertised-vs-served check) and `givenUpMessages` (messages the DIDComm
  listener deleted after repeated failures). `writes` gains `starting` and
  `unknown`. `detail` joins the reasons for every degraded field. Monitors
  that compared the whole body must compare `status` (the bundled
  `test-trust-registry` smoke test did). See README, "Health".
- `RegistryHealth::report` (refreshes the storage probe), `mark_writes_ok`,
  `mark_writes_unknown`, `with_write_status`, `attach_storage`,
  `set_verifier_did_key_only`, `set_transports` and `given_up_messages`, so a
  host driving its own socket can report its write path.
- `trust_tasks::proof::RegistryVerifier` and `RESOLVER_UNAVAILABLE`;
  `transport_capability::findings_for`, `served_by` and `CHECK_TIMEOUT`;
  `server::LISTENER_SHUTDOWN_GRACE`; `transport_capability::RECHECK_INTERVAL`.
- **Audit entries for writes carry `document_digest`**, the SHA-256 (hex) of
  the canonical JSON of the whole signed document, proof included, so an
  archived copy of a request can be matched to its entry and its proof checked
  again. Once the proof has verified they also carry `verification_method`,
  the key that approved the write, and `proof_created`. New `AuditLog` fields
  and `AuditLogBuilder::{document_digest, proof}`; a verification method may
  run to 1024 characters.
- **`TrustRegistryBuilder::audit_logger`** lets a host send audit entries to
  its own store. The registry still applies its bound on unproven refusals in
  front of it, and still numbers the entries.
- **`TrustRegistryBuilder::require_audit_sink`** makes `build()` fail, rather
  than report, when the default audit logger's `tracing` target is not
  recorded.
- **Audit entries carry `seq`**, their position in the process's audit
  sequence starting at 1, assigned by `BoundedAuditLogger` (so a host's own
  logger gets it too); a lost entry shows as a gap. They also carry
  **`authenticated_sender`**, the sender the transport authenticated (DIDComm,
  TSP) when the document's proof was not verified;
  `AuditLogBuilder::authenticated_sender` sets it.
- **`BoundedLimits`** and `BoundedAuditLogger::with_limits` configure the
  budgets below.
- **`trust_tasks::descriptor`**: one table (`DESCRIPTORS`) of what the
  registry decides per task — write or not, proof required, replay record,
  execution, audit operation, payload spelling per version, where the record
  key and the authority are — which the handler, `is_write_slug` and
  `requires_proof` now read instead of separate matches on the slug (#237). A
  test holds it to the dispatchers both ways.
- **`trql-client`: `HttpsTransportConfig::allow_non_public_addresses`**
  opts out of the address check above (see Breaking). New constants
  `DEFAULT_MAX_RESPONSE_BYTES` and `MAX_ERROR_DETAIL_CHARS`.

- **`TR_SECRETS_BACKEND`** names the secret-store backend explicitly
  (`aws`, `gcp`, `azure`, `vault`, `kubernetes`, `config_seed`, `keyring`,
  `plaintext`), mapped to `vti_secrets::SecretsConfig::backend`; the selected
  backend is logged at startup (#217).
- **`DDB_USE_TEST_CREDENTIALS`** for DynamoDB Local / LocalStack (#215).
- The storage backend in use and its location are logged at startup (#214).
- `configs::loaders::load_setting`, `loaders::environment::{parse_env,
  positive_env, env_flag, non_empty_env}`, `configs::vta::VtaConfig` and
  `vta_cache_slot`, `secret_store::{selected_backend, backend_name,
  parse_secret_backend}`.
- **Durable records of accepted Trust Task documents** (R1.4, #194): Redis
  (`dedup::redis::RedisMessageIdStore`), DynamoDB
  (`dedup::dynamodb::DynamoDbMessageIdStore`) and fjall
  (`dedup::fjall::FjallMessageIdStore`) implementations of `MessageIdStore`.
  A redelivered or re-sent write is answered with its stored response after a
  restart, and on every replica sharing the Redis or table, instead of being
  executed again. `TrustRecordAdminRepository::message_id_store` hands out the
  backend's store and `TrustRegistryBuilder` uses it when no `dedup_store` is
  passed; CSV and in-memory keep the in-memory store, with the startup
  warning. See the README "Record of accepted documents" section.
- `TR_DEDUP_RETENTION_SEC`, `TR_DEDUP_IN_FLIGHT_LEASE_SEC`,
  `TR_DEDUP_MAX_ENTRIES` and `TR_DEDUP_MAX_ENTRIES_PER_ISSUER`
  (`configs::MessageIdStoreConfig`, `StorageConfig::message_id_config`). A
  retention outside 360 s (the acceptance window plus skew) to one day, a
  lease outside 60 s (the DIDComm handler timeout plus margins) to 299 s, or a
  zero bound stops startup naming the variable.
- `TrustRecordAdminRepository::list_matching(&TrustRecordFilter)` (#216): a
  filtered listing. Redis scans only the filter's key prefix (`SCAN MATCH`),
  DynamoDB queries `begins_with(SK, prefix)`, fjall scans the prefix, and CSV
  and in-memory copy only the matching records. The default lists and
  filters, so other implementations keep working.
- A `MessageIdStore` conformance suite (`dedup::conformance`) run against the
  in-memory and fjall stores always, and the Redis and DynamoDB stores when
  `TR_TEST_REDIS_URL` / `TR_TEST_DYNAMODB_ENDPOINT` are set.

### Changed

- **The `trust-registry` binary uses jemalloc as its global allocator.** With
  glibc malloc, memory freed after a burst of requests stayed resident, so RSS
  ratcheted up to its high-water mark and never came down — which looks like a
  leak on a memory graph. jemalloc (with `background_thread:true`,
  `dirty_decay_ms:5000`, `muzzy_decay_ms:5000`, exported as
  `_rjem_malloc_conf` since tikv-jemalloc-sys prefixes jemalloc's symbols) returns
  freed pages to the OS, so RSS tracks the live heap. It is behind the new
  default-on `jemalloc` feature of the `trust-registry` crate and installed
  only by the binary (`main.rs`), never the library, so a host embedding the
  registry keeps its own allocator. Not used on MSVC targets.

- **Release tooling dates `main`'s changelog heading at GA (#271).** The
  pipeline-rust actions move to `9f2e1cb` (pipeline-rust #100): a cut now
  closes `main`'s `## Unreleased` under `## x.y.0 (unreleased)`, and the GA
  prep, besides dating the release branch's heading, opens a
  `release-date/x.y` PR into `main` that rewrites that heading to the same
  `## x.y.0 (<GA date>)`. The local fallback `scripts/cut-release.py` writes
  the same placeholder (with unit tests in `scripts/test_release_lib.py`).
  RELEASES.md drops the "fix the heading by hand in the cut PR" and "follow-up
  PR with the GA date" steps: merge the `release-date/x.y` PR once the
  `vx.y.0` tag exists. Every pipeline-rust pin moves to the same commit.
- **No hand-built Trust Tasks.** The `registry/*` records map to and from
  the domain `TrustRecord` through `From<&TrustRecord>` /
  `TryFrom<&spec::TrustRecord>` implemented on the generated
  `registry/record/{put,query}` record types, replacing the hand-written
  `WireRecordV1`/`WireRecordV2` mirrors and their JSON round-trip; the
  `governance/capability/list` manifest is converted from the `enable` one
  field by field; the git-trust manifest and the list response's `ext` are
  built with the generated builders and `Ext`/`ExtKey`; the test client sends
  `registry/record/*` requests built from its own generated `specs` module
  (new `test-client/trust-tasks.lock`). Golden tests pin each version's wire
  JSON, which is unchanged.
- **The unused durable outbox is gone** (#201). A TSP-enabled registry opened
  a fjall `outbox` keyspace and ran three outbox loops that nothing ever sent
  through. Replies are sent once, synchronously, from the handler; a reply
  that cannot be sent is logged, and a client that retries a write with the
  same document id gets the recorded outcome replayed. An existing `outbox`
  keyspace in the messaging store is left as it is and no longer read.
- **One Trust Task handler per registry.** `TrustRegistry::task_handler()`,
  `query_task_handler()`, `route_didcomm_envelope` and the HTTP
  `/trust-tasks` route use clones of handlers built once in
  `TrustRegistryBuilder::build`, sharing their `registry/record/query` replay
  record and reply signer, instead of building a new one per call or per
  request (#249).
- The embedding and service wiring is no longer duplicated: `serve_registry`
  uses the registry's own `router()` and `health_router()`, and
  `RegistryParts` is gone (#250).
- The DynamoDB backend logs the table and region it uses (or that the AWS SDK
  default chain chooses the region) at startup.
- The VTA offline cache warns when it is served from the profile bundle's
  slot, which is no longer refreshed.
- **The offline sync runs once when the listener starts**, then every 30 s,
  so a backlog queued while the registry was down is drained at once. The
  pickup listener and the integration tests share one ATM bootstrap
  (`didcomm::PROFILE_ADD_TIMEOUT`, 10 s; `prepare_atm_and_profile` used 5 s).
  The listener uses the SDK's `atm.message_pickup()` accessor and no longer
  silences deprecation warnings.
- **`trust_tasks` has one implementation per task** (#238, #239). The record
  put, delete and query handlers are written once over a small per-version
  trait instead of once per version; `build_dispatcher` extends
  `build_query_dispatcher`; `new_id` and the reply helper are shared by the
  router and the capability handlers; and the capability and git-trust
  responses are built with their generated spec types (the JSON is
  unchanged). Module and item documentation in `trust_tasks`, `dedup` and
  `capabilities` describes the current pipeline.
- **Release builds use a `[profile.release]`**: `overflow-checks = true` (an
  integer overflow panics instead of wrapping), thin LTO, one codegen unit,
  debug info stripped (symbols kept, so backtraces still name functions).
  `panic` stays `unwind`, so a panicking request or listener task is caught at
  its `JoinHandle` rather than aborting the process. The profile applies to
  binaries built from this workspace (the service, its tools, the Docker
  image), not to hosts that depend on the published crates.
- **The workspace denies `unsafe` code** (`[workspace.lints.rust]`); the tests
  that set environment variables allow it locally. `clippy.toml` allows
  `unwrap()`/`expect()` in tests; service and tool code is held to the
  workspace's `unwrap_used`/`expect_used` lints under `-D warnings`.
- **`--cfg tracing_unstable` is no longer passed** (`.cargo/config.toml` is
  removed, and CI and the release workflow drop the flag). It only switches
  on `tracing`'s `valuable` support, which nothing in the dependency graph
  uses. The `[target.'cfg(coverage)']` table it sat next to never matched.
- **The `aws_secrets://` and `aws_parameter_store://` config loaders use the
  AWS SDK behaviour version `v2026_11_10`** (Retry Behavior 2.1: shorter
  backoff for non-throttling errors). `v2026_01_12` is deprecated in the
  `aws-smithy-runtime-api` the lockfile now resolves.
- **The Docker image is built for the platform it is packaged for.** The
  builder stage no longer runs on `$BUILDPLATFORM`, so a `buildx` build for
  another platform compiles that platform's binary (under emulation) instead
  of packaging the build host's. `docker-compose.yaml` no longer pins
  `linux/arm64`. The build uses `--locked` and BuildKit cache mounts for the
  cargo registry and `target/` (one per target platform).
- **CI lints every crate, feature combination, test and binary** (new `lint`
  job: `clippy --workspace --all-features --all-targets` and the feature
  combinations of `trust-registry`, `trql-client` and `test-trust-registry`
  under `-D warnings`, `cargo doc` under `RUSTDOCFLAGS=-D warnings`,
  `shellcheck`), checks the workspace on its declared `rust-version` (`msrv`),
  builds the Docker image and checks it answers `/health` (`docker`), runs
  the unit tests of each `trql-client` transport alone and of `trust-registry`
  without defaults and with each opt-in feature (`test-features`), and runs
  the `test-trust-registry` smoke test and builds its mediator tests. A new
  `ignored-tests.yml` runs the `#[ignore]`d suites daily and on demand:
  `mediator_e2e`, and every `test-trust-registry` mediator test
  (`--include-ignored`, against a Redis service).
- **The test client waits for the registry's answer to each request** (matched
  by thread id, 30 s timeout), says whether it was the expected `#response` or
  `trust-task-error`, and exits: `0` when every step answered as expected, `1`
  otherwise (and on missing or invalid configuration), `2` after generating a
  new identity. Its unused legacy modules (`sender`, `common`, the endless
  listener) and dependencies (`axum`, `axum-server`, `tower-http`,
  `async-trait`, `futures`, `once_cell`, `serde_derive`, `sha256`, `tracing`)
  are removed, and it no longer uses the SDK's deprecated `Protocols` API.
- **`scripts/cut-release.py` can be re-run after a failure.** It creates the
  label first, pushes `release/<x.y>` and `release-cut/<x.y>` in one
  `git push --atomic`, accepts an existing `release/<x.y>` that is its own cut
  commit, reuses an existing `release-cut/<x.y>` branch or open PR, does
  nothing once the cut PR is merged, and states its
  Python ≥ 3.11 requirement instead of failing on `import tomllib`. It closes
  `main`'s `## Unreleased` under `## <x.y>.0 (<date>)`, not `(release/<x.y>)`;
  the 0.27–0.31 headings on `main` now carry the dates their release branches
  give them. Unused helpers are removed from `scripts/release_lib.py`.
- **Contributor docs match the repository.** `COVERAGE.md` (a missing script
  and crates that do not exist) is removed; `testing/README.md` describes the
  real suites, their prerequisites and what CI runs; `CONTRIBUTING.md` gives
  the CI-equivalent checks, the changelog rule and the pre-merge checklist.
  The README states the declared `rust-version`, the current crate version in
  the embedding snippet, which features are on by default, an Ed25519/X25519
  `PROFILE_CONFIG` example, that `TR_STORAGE_BACKEND` defaults to `csv` (and
  accepts `ddb` or `dynamodb`), and that `context` is Base64 only in the CSV
  file.

- **The test client generates its own admin identity.** The repository no
  longer ships `test-client/conf/user_config.json`. On its first run the test
  client creates a new `did:peer` (Ed25519 signing, X25519 key agreement),
  saves it there owner-only (the path is ignored by git), prints the DID to
  add to `ADMIN_DIDS` and exits. `SERVICE_CONFIG_PATH` still points it at
  another file. `.env.example` leaves `ADMIN_DIDS` empty.
- **`setup-trust-registry` and `generate-secrets` write `.env` files
  owner-only** (0600 on Unix, also narrowing an existing file), with the
  variables sorted by name.
- **`setup-trust-registry` no longer prints a generated profile.** With
  `--profile file://<path>` it writes the profile there; with another
  location, to `./trust-registry-profile.json` for the operator to store and
  delete. Either file is created owner-only and never overwritten; the output
  shows the DID and key ids. `CLIENT_SECRETS` is shown as `<redacted>` in the
  "Environment Configuration" output.
- **With a secret-store backend configured, `setup-trust-registry` keeps the
  profile out of `.env`.** It writes the bundle to the backend and removes
  `PROFILE_CONFIG` from `.env`; a failed write stops it with an error (it
  used to warn and fall back to `.env`). Only a bundle the run has (generated,
  or from `--tr-did`) is written; a `--profile` location is no longer written
  to the backend as if it were the bundle.
- **`--test-in-pipeline` writes `.env.test`**, built from the tracked
  `.env.pipeline` template, instead of adding generated keys to
  `.env.pipeline` itself (also `generate-secrets` with `IN_PIPELINE=true`).
  CI copies `.env.test` to `.env`.
- **The container image runs as an unprivileged user and reports its
  health.** The runtime stage runs the registry as `trustregistry`
  (UID/GID 10001) with `/app` as its working and only writable directory;
  the sample data moved from `/usr/local/bin/sample-data/` to
  `/app/sample-data/`. A bind-mounted directory the registry writes to must be
  writable by that UID. A `HEALTHCHECK` probes `GET /health` on the port in
  `LISTEN_ADDRESS` (disable it for a registry run with `ENABLE_REST=false`).
  Both base images are pinned by digest.
- **`docker-compose.yaml` publishes ports on `127.0.0.1` only** (also
  `docker-compose.test.yaml` and the README's Redis example). LocalStack is
  in the `dynamodb` profile, so a plain `docker compose up` no longer starts
  it; it emulates only DynamoDB, without `DEBUG=1` or `restart: always`.
- **The dependency policy is enforced.** `deny.toml` now refuses crates from
  any registry other than crates.io and any git dependency (`[sources]`),
  refuses wildcard version requirements, reports duplicate crate versions as
  warnings and denies yanked crates when advisories are checked. `Unicode-3.0`
  is allowed outright instead of per crate. The root `audit.toml`, which
  `cargo audit` does not read, is removed; advisory ignores are set through
  the workflow's `auditIgnore` input.
- **`RUST_LOG` no longer controls the audit trail.** The standalone service
  writes the `audit` target through a layer of its own that is always on at
  `INFO`; `RUST_LOG` still filters every other line. `TrustRegistryBuilder::build`
  reports, to the log and to stderr, when the default audit logger is in use
  and the current subscriber does not record the `audit` target at `INFO`.
  New `audit::audit_logger::AUDIT_TARGET` and `BaseAuditLogger::sink_enabled`.
- **The bound on unproven refusals is per source, with a ceiling.**
  Unauthenticated callers (the HTTP surface, or a host transport that passes
  no sender) share 60 entries a minute. Each transport-authenticated sender
  has 16, for up to 64 senders a minute (senders beyond that share one more
  16), and all authenticated senders together at most 600. The summary of
  suppressed entries is recorded per source and names the reason codes, task
  types and the first few claimed issuers it counted.
- **A reason or error in an audit entry is capped at 1024 characters** (other
  values stay at 256), so summaries are not cut short.
- **Existing records keep working without a migration step.** A record whose
  identifiers contain neither `#` nor `%` has the same key as before. One that
  does (a fragment-bearing DID URL, a percent-encoded `did:web` port such as
  `did:web:host%3A8443`) is still read from its earlier key, checked against
  the query as above. It moves to its new key the next time it is updated;
  a delete removes every copy. An earlier-format key can be the same string
  as another record's new key: a write never acts on a key without checking
  whose record is there, and a record in the way is copied to its own new key
  first. Each write is planned from what it read and applied as one atomic
  unit that fails if any of those keys changed meanwhile, then re-planned: a
  fjall batch under a write lock, a `WATCH`ed Redis `MULTI`/`EXEC`, a
  DynamoDB `TransactWriteItems` with per-item conditions (its reads are now
  strongly consistent, and a cancelled transaction is re-planned after a
  short jittered back-off). A lookup reads the new and the earlier key at one
  point in time, so a record being moved never looks absent. A record found
  under a key that is neither its own nor its earlier one is never moved or
  overwritten; the write is refused. Listings show each record
  once, preferring the copy under its new key. A lookup that misses for
  identifiers containing `#` or `%` costs a second read.
- **Upgrade every replica that shares a store together.** Once a record with
  `#` or `%` in an identifier is written by this release it lives under its
  new key, which an older release does not read: an older replica would
  answer not-found for it, and a write from that replica could create a
  stale second copy (for example one that still says `authorized: true` after
  this release recorded a revocation). Do not run this release and an older
  one against the same Redis, DynamoDB table or fjall directory.
- **A write on the registry itself acts under the registry's own DID.**
  `registry/did/rotate`, enabling or disabling a capability whose config names
  no authority, and the tasks of a capability that writes no records are now
  bound to the registry's DID like any other authority, so only an admin that
  `ADMIN_AUTHORITIES` lists for that DID may make them. Before, any admin in
  `ADMIN_DIDS` could. **Operators who rotate the registry's DID must add
  `{"<admin DID>": ["<registry DID>"]}` to `ADMIN_AUTHORITIES`**; without it
  rotation answers `permissionDenied`. Enabling `git-trust` (which names its
  authority) is unchanged, and disabling a capability that is not enabled still
  answers `not_enabled`. A write task with no authority rule is now refused
  rather than run under none. `setup_trust_registry --operator-dids <admin>`
  writes the `ADMIN_AUTHORITIES` entry for the registry's DID.
- **Capability tasks are writes unless declared as reads.**
  `CapabilityDefinition` has a new `register_reads` member for a capability's
  read-only tasks. Every task `register` adds is handled as a write (proof,
  admin, authority, replay record, audit) and is no longer served on the
  read-only HTTP surface; only `register_reads` tasks are. `git-trust/grant` and
  `revoke` are no longer registered on that surface (they were refused there
  already). A host defining its own capability must set `register_reads`
  (`None` if it has no reads) and move any read-only task into it.
  `CapabilitySet::new` refuses a set that declares one of the registry's writes
  as a read, registers a task the registry itself serves, or registers one task
  in two capabilities. A capability must register the same tasks whatever its
  enablement state: enabling it with a state under which it registers another
  task is refused (`config_invalid`), and a persisted state that does leaves
  the capability unserved. Tasks in `register_reads` must not change state.
  New: `CapabilitySet::is_write`, `write_owner`, `TaskHandler::is_write` and
  `trust_tasks::proof::verify_proof`. `dedup::dispatch_idempotent` and
  `trust_tasks::verify_write_proof` take the capability set
  (`Option<&CapabilitySet>`) so they classify capability writes too.
- **The TSP relationship store is bounded.** It holds at most
  `TR_TSP_MAX_RELATIONSHIPS` relationships with non-admin peers (default
  10000) and records at most `TR_TSP_MAX_NEW_RELATIONSHIPS_PER_MINUTE` new ones
  a minute (default 60). When it is full, a new peer may only displace,
  oldest first, a relationship that never completed, or one idle for a
  quarter of the idle period (at least an hour); an established relationship
  in use is never displaced, and when nothing can be the new relationship is
  refused. Relationships with `ADMIN_DIDS` are exempt from both limits and
  never displaced. While the store is at its limit `/health` reports
  `"tspRelationships": "full"` and status `degraded`; the field appears once a
  TSP listener runs. Relationships are now stamped active when accepted and on
  every application message, and evicted once idle for
  `TR_TSP_RELATIONSHIP_IDLE_SECS` (default 7 days). Before, nothing stamped
  them, so the idle sweep never evicted any. Every relationship restored
  without a stamp, in any state, is stamped at startup and ages from then. A
  malformed value of any of these settings stops the TSP listener rather than
  lifting the bound. A failed accept now logs whether the relationship was
  recorded. `messaging::service::build_messaging` takes the opened
  `FjallRelationshipKv`, `start_managed_delivery` the health handle and
  `run_inbound_loop` the relationship store; `FjallRelationshipKv::new` is
  replaced by the async `FjallRelationshipKv::open`.
- **The HTTP server bounds requests and connections.** The standalone service
  reads a request body within `TR_HTTP_REQUEST_TIMEOUT_SECS` (default 10;
  else `408`) before the request takes one of `TR_HTTP_MAX_CONCURRENT_REQUESTS`
  (default 256) slots (beyond that, `503` with `Retry-After` at once), and
  answers a request not ready within the same timeout with `503`. `/health` is
  exempt from the slots. It holds at most `TR_HTTP_MAX_CONNECTIONS` (default
  1024) connections; a request's headers must be complete within
  `TR_HTTP_HEADER_TIMEOUT_SECS` (default 15) of the connection opening or of
  the next request's first byte, whatever bytes trickle in; a connection idle
  for `TR_HTTP_IDLE_TIMEOUT_SECS` (default 30) is closed, and one open for
  `TR_HTTP_MAX_CONNECTION_AGE_SECS` (default 300) is closed between requests
  (a request being answered may finish, up to twice the request timeout
  later). Request bodies
  are limited to `TR_HTTP_MAX_BODY_BYTES` (default 64 KiB, was axum's 2 MB),
  also on `TrustRegistry::router()`; a larger body is answered `413` (was a
  `400` on the TRQP routes), as a problem document on the TRQP routes and as
  `{"code": "malformedRequest", …}` on `/trust-tasks`. A malformed value of any
  of these stops startup. Answers carry `X-Content-Type-Options: nosniff` and
  `Cache-Control: no-store`. `ServerConfig` has a new `http_limits` member.
- **CORS is off unless configured.** With `CORS_ALLOWED_ORIGINS` unset or
  empty the standalone service applies no CORS layer, so browsers allow
  same-origin requests only; before, it allowed every origin. Set
  `CORS_ALLOWED_ORIGINS=*` to keep allowing every origin. Each listed entry
  must be an origin exactly as a browser sends it (`https://app.example.com`,
  no path or trailing `/`); an entry in another form, or `*` combined with
  origins, stops startup with an error naming it, where before it was dropped
  without notice. A listed origin may use `GET`, `POST` and `OPTIONS` with the
  `content-type` header (was any method and header). `setup-trust-registry`
  does not write the variable. New `configs::server::validate_cors_origins`.
- **`ACL_MODE` is parsed strictly.** `ExplicitDeny` and `ExplicitAllow` are
  matched case-insensitively after trimming; any other value stops startup,
  naming the variable. Before, every value other than exactly `ExplicitAllow`
  selected the public `ExplicitDeny`. Unset still means `ExplicitDeny`.
  `setup-trust-registry --acl-mode` accepts only the two names.
- **`/health` names the failure class, not the error.** `detail` says whether
  the DIDComm listener failed or panicked; the error itself is logged.
- **4xx HTTP answers are logged at `debug`**, not `warn`; 5xx stay at `error`.
- **Connection URLs are logged without their credentials.** The Redis URL
  (and a DynamoDB `AWS_ENDPOINT`) can carry a username and password; the
  "Connecting to Redis" line, the `Debug` form of `RedisStorageConfig` and
  `DynamoDbStorageConfig`, and `setup-trust-registry`'s output now show `***`
  in their place (and for `user` / `pass` query parameters). The `.env` file
  the setup tool writes still holds the real URL. A value that does not parse
  as a URL is shown as `<unparseable URL>`. New
  `configs::storage::redact_url_credentials`.
- **`setup-trust-registry` no longer prints the registry's profile bundle.**
  Its "Environment Configuration" output showed `PROFILE_CONFIG`, whose
  secrets include the private keys; it now shows
  `<redacted: written to .env>`. The `.env` file is unchanged.
- **The debug-level configuration dump is a field list.** `serve` logged the
  whole `TrustRegistryConfig` with `{:?}`; it now logs the listen address,
  storage backend, transports, registry and mediator DIDs and the number of
  admin DIDs.
- **`trql-client`'s `HttpsTransport` treats the registry URL as externally
  supplied.** `HttpsTransport::new` refuses a scheme other than `https`, plain
  `http` to a host other than `localhost` or a loopback address (set
  `allow_insecure_http` to allow it), and a URL with a username or password
  (`TrqlError::Config`). A redirect is no longer followed (reqwest followed
  up to 10); a `3xx` answer is a `TrqlError::Transport`. A reply body larger
  than `max_response_bytes` (default 64 KiB) is refused as a
  `TrqlError::Transport` without reading the rest. When a non-2xx body is not
  a Trust Task document, at most 256 characters of it are copied into the
  error. The `Debug` output of `HttpsTransportConfig` shows the bearer token
  as `***`, and `HttpsTransport` now implements `Debug` the same way. The
  `https` feature now enables `tokio` (already a dependency of `reqwest`).
- **DIDComm messages without an authenticated sender are not answered.**
  The TRQP and Trust Task handlers addressed, resolved and encrypted their
  reply to the message's `from` header (or to `anon` when it had none), which
  an anoncrypt or plaintext envelope does not bind to a key. The listener now
  drops such a message, at `debug`, before any handler runs, and replies go
  only to the sender the envelope authenticated. With the default unpack
  policy, which accepts authcrypt only, nothing changes; it matters for a host
  that lends the registry an ATM with a wider policy. Queries without a
  DIDComm identity use the REST TRQP endpoints.
- **The CSV file is replaced by rename on every write, so its directory must
  be writable by the registry, and it must not be bind-mounted on its own**
  (#190). The temporary file is created next to the CSV; a rename over a
  single-file bind mount fails (`EBUSY`), so mount the directory. A
  `FILE_STORAGE_PATH` that is a symbolic link becomes a regular file on the
  first write. The Docker image now creates `/app/sample-data` owned by the
  `trustregistry` user. Hand edits remain single-writer: an edit saved while
  the registry is writing can be lost (see the README's CSV section).
- **Redis reads run concurrently and reconnect** (#212). Reads share one
  auto-reconnecting `ConnectionManager`, cloned per operation, instead of
  taking an exclusive lock around one connection for every command; a
  dropped connection (Redis restart, failover, idle reset) is re-established
  rather than failing every later command until the registry restarts. Each
  write uses a connection of its own for its `WATCH`/`MULTI`/`EXEC`.
  Connection and response timeouts are 5 seconds (the response timeout was
  the crate's 500 ms default). A listing fetches each `SCAN` step with one
  `MGET` instead of one `GET` per key.
- **`registry/record/query` reads only what its filter can match** (#216):
  it calls `list_matching` instead of loading every record, so a query naming
  an authority costs that authority's records, not the whole store.
- **A write whose outcome could not be stored is retried**, then left to the
  in-flight lease; a handler that panics releases its claim at once (#194).
  The guarantee is documented in `dedup`: a document is executed again only
  when the registry stops between applying it and recording the outcome.

### Fixed

- **`url` 2.5.9 (RUSTSEC-2026-0592).** The lockfile moves `url` from 2.5.8
  to 2.5.9. In 2.5.8 `Url::origin()` recursed once per nested `blob:`
  prefix, so a crafted URL could overflow the stack and abort the process
  (GHSA-hrj5-67jp-wqp9).
- **A transient failure resolving a writer's DID no longer refuses the write
  as `proofInvalid` and deletes it** (#302, R1.6). Verifying a write's proof
  answered every resolver error but the degraded verifier's with
  `proofInvalid` (non-retryable), and the message was acked. A timeout
  (including trust-tasks-proof's 10 s deadline per resolution), a DID host
  that could not be reached (DNS, connect, TLS, reset), an upstream 5xx, 408
  or 429, or the resolver cache itself unavailable is now answered
  `unavailable` (retryable). A definitive answer (DID not found or
  deactivated, unsupported method, malformed DID, a host the host policy
  refuses, a key not listed under `authentication`, a bad signature) stays
  `proofInvalid`. trust-tasks-proof reports resolver errors as text, so the
  classification (`trust_tasks::proof::classify_resolver_error`) matches the
  0.39 / resolver-cache 0.8 forms conservatively: anything not known to be
  transient stays `proofInvalid`.
- **A retryable refusal is the sender's to retry; an undelivered one is
  kept** (R1.6, both receive paths). A refusal the framework marks
  `retryable` (storage unavailable, the same document in flight, the
  resolver unavailable, the transient resolution failure above) is sent, and
  once it has reached the sender the message is acked: the sender owns the
  retry. The registry no longer also retries it (TSP retained every
  retryable refusal): a sender such as vtc-service re-sends a refused write
  as a new document, and the replay record is per document id, so retrying
  the original too could apply the same mutation twice, or land it after a
  later write. Only a retryable refusal whose reply could not be sent leaves
  the message queued, under the listener's give-up bounds (5 attempts over
  at least 10 minutes), since the sender never learned it must retry; this
  is new on DIDComm, which acked every refusal. A write is applied at most
  once per document id; the replay record never keeps a retryable refusal as
  the answer. `trust_tasks::leave_queued` (and `is_final_answer`) state the
  rule, for hosts driving their own socket (`route_didcomm_envelope`).
- **A TSP-enabled registry answers DIDComm again.** With `ENABLE_TSP=true`
  the delivery crate's `MessagingService` started taking messages off the
  mediator socket as soon as it was built, before the registry subscribed;
  those it left unanswered and unacked until a reconnect, so DIDComm Trust
  Tasks timed out. The registry now drives the SDK's `DidCommTransport`
  itself and only takes messages off the socket when it is ready to handle
  them.
- **The TSP-enabled receive path acks a message only after handling it**
  (R1.6, #198). `MessagingService` acked (deleted at the mediator) each
  message as soon as it was in a 256-slot broadcast buffer, before the
  handler ran, so a crash, or a burst while handlers were slow, lost acked
  messages. The loop now follows the pickup listener's rules and shares its
  ledger: ack after handling, poison acked, a handler error, panic or 30 s
  timeout left queued, a message pushed again (on a reconnect) handled once,
  at most 32 handlers, and the next message taken off the socket only when a
  handler slot is free (beyond the frames the SDK caches ahead of the
  stream). A TSP Trust Task the registry refused as `retryable` (storage
  unavailable, an internal error) is acked once the refusal reached the
  sender, which owns the retry, and left queued only when it could not be
  sent (see the DIDComm entry above). A
  message left queued is offered again when the mediator next pushes the
  inbox.
- **The TSP-enabled receive path stops cleanly** (#200). On shutdown it
  waits for running handlers, deletes what they handled — and what it acked
  in the last minute — directly at the mediator (the SDK's background
  deletion queue is dropped by `graceful_shutdown`, so those acks were lost
  and the messages handled again after a restart), stops the
  relationship-maintenance sweep,
  shuts the ATM down (freeing the mediator's one-socket-per-DID slot) and
  closes the messaging store, so a registry rebuilt in the same process can
  connect and reopen it. If the mediator stream ends by itself it returns an
  error, so `/health` reports the listener down instead of "exited cleanly".
- **TSP over `DidCommSource::SharedAtm` works** (#202). It ran the pickup
  loop, which cannot record TSP relationship-control frames, so with the
  SDK's default §7.2.2 gating every TSP Trust Task from a peer was dropped.
  It now receives through a `DidCommTransport` over the lent connection;
  relationships are kept in the host ATM's relationship store.
- **The offline sync of a `--features tsp` build keeps a request's own
  message id** with `ENABLE_TSP=false`. It used the SDK's DIDComm-only fetch,
  which replaces the id with the mediator's, so a `trqp/1.0` request without
  a `thid` got its reply threaded on the mediator's id. A TSP frame it finds
  is acked as unservable.
- **The delivery ledger no longer forgets a live message through a stale
  position**: an id that expired and came back sat twice in the eviction
  order, and evicting the stale copy removed the live entry.
- **Inbound-path comments and `CLAUDE.md` describe the current delivery
  semantics** (#246, #269).
- **A git-trust subject can be granted again after a revoke** (#193): a grant
  over a revoked (retained) tuple authorizes it again; only an active grant is
  `alreadyGranted`. Revoking a grant that is already revoked answers
  `notGranted` instead of succeeding again.
- **A failed save of the capability state changes nothing** (#196): enable and
  disable save a changed copy first and only then replace the in-memory state
  and swap the dispatchers, so memory, disk and the dispatchers never
  disagree and the retry that `internalError` invites starts from the same
  state. The save runs off the async runtime, syncs the temporary file before
  renaming it and syncs the directory after.
- **Retry flags**: a repository validation error from `git-trust/grant` or
  `revoke` is `malformedRequest` (was the retryable `internalError`), and a
  `registry/did/rotate` that failed reaching the VTA or resolving the DID is a
  retryable `taskFailed`, so the replay record no longer keeps a transient
  failure as the document's answer (#195).
- **The `reason` of `governance/capability/disable` and `git-trust/revoke` is
  kept in the audit entry** of a success, as the specifications say (#235);
  new `AuditLogBuilder::build_success_with`.
- **`governance/capability/list` reads its `status` from the enum's variants**,
  not its `Debug` text (#235).
- **A TRQP answer's `message` follows the answer** (#208). A record inside its
  window that stores `authorized: false` (as after a git-trust revoke) or no
  value was answered `false` with the message "X authorized to …". The HTTP
  endpoints, the `registry/*` Trust Tasks and DIDComm `trqp/1.0` now share one
  decision, `Evaluation::answer`, for the boolean and the message.
- **The HTTP TRQP answers always carry the flag asked about** (#209, R3.4):
  `authorized` from `/authorization`, `recognized` from `/recognition`, as a
  boolean, `false` when the record stores `false` or nothing, as the Trust Task
  answers already did. A recognition-only record queried at `/authorization`
  answered `200` with no `authorized` member at all.
- **The HTTP TRQP answers return the record's stored `context`, as stored**
  (#247). The request's `context` was deep-merged over it, so a caller could
  make the registry's answer show context it never held. The request context
  is no longer merged or echoed, as on the Trust Task answers.
- **TRQP HTTP errors say what was wrong** (#252). A body the JSON extractor
  refuses gets its reason (such as the missing field) as `detail`, not a fixed
  sentence; a body not sent as `application/json` is `415`, an oversize body
  `413`.
- **`/.well-known/did.json` is parsed once, at startup** (#251). With no
  document configured (REST-only, embedded) it answers `404` instead of
  `200 {}`, and nothing is logged per request (the whole configured document
  was logged at warn on each failing request).
- **The standalone binary stops on SIGTERM and Ctrl-C** (#205). It installed
  no handler, so as PID 1 in the container it ignored `docker stop` until
  killed, and the graceful HTTP shutdown and the audit log's final flush
  never ran. It now drains, flushes and exits `0`, and exits non-zero (with
  one log line, not a panic) only when startup fails or a task ends on its
  own. It no longer calls `std::process::exit` on the normal path; a second
  signal during the drain exits at once with status 130.
- **`ServerHandle::shutdown` and `join` wait for every task** (#206): with
  REST on, the DIDComm listener's handle was dropped when the HTTP task ended,
  leaving it running. The tasks drain concurrently, each within its own bound
  (HTTP: the request time limit plus 5s; listener: 80s), and are then
  aborted. A listener still checking its DID document stops on shutdown.
- **A clean stop no longer loses the acks of messages handled just before
  it** (R1.6). Acks go through the SDK's background deletion handler, which
  closing the connection cancels without draining, so those messages were
  redelivered — and re-applied, the ledger and default dedup store being in
  memory — after a restart. On shutdown the pickup listener now sends the
  deletion of every message acked in the last minute directly, after its
  handlers drain, and then closes the mediator connection it opened (never a
  host's lent `SharedAtm` connection). On both receive paths (pickup and TSP
  delivery layer) that direct-delete flush is bounded at 20 seconds and the
  connection close at 10, so the listener stops within the server's 80-second
  shutdown grace.
- **`/health` no longer reports writes `ok` from boot** (#207, R6.1/R6.2/R6.5):
  `starting` until the listener's first round trip with the mediator, then
  driven by the periodic offline sync — `unavailable` after two failures in a
  row or five minutes without a success, `ok` again on recovery; a listener
  still `starting` five minutes after boot is `unavailable` too. The listener
  marks writes unavailable when it stops, whether or not the `ServerHandle`
  is awaited. With TSP enabled (the delivery-layer path, managed or on a
  host's `SharedAtm`), `writes` follows the transport's connection state —
  `ok` while connected, `unavailable` while it reconnects — and that path
  counts `givenUpMessages` too. A host-driven registry reports `unknown`, and
  the record store is probed.
- **A DID resolver that fails to build is retried** (#240). The registry used
  a `did:key`-only verifier for the life of the process and refused every
  other admin's write as `proofInvalid`. It now rebuilds the resolver in the
  background with backoff and swaps it in; meanwhile `/health` says
  `verifier: didKeyOnly` and such writes are answered `unavailable`
  (retryable).
- **The advertised-vs-served transport check runs for every configuration**
  (#244): REST-only (when a DID is configured) and host-driven registries too,
  in the background, at startup and every 15 minutes (each attempt limited to
  30 seconds), with the result on `/health`, so it never latches. A
  document advertising only the ToIP `TrustRegistry` type counts as
  advertising REST, and REST served without `TR_PUBLIC_URL` is no longer
  reported as unadvertised.
- `VtaSecretCache::load` tries the legacy slot when the cache's own slot
  cannot be read, instead of failing.
- **The DIDComm pickup listener deletes a message at the mediator only after
  handling it** (R1.6). The live stream pulled with `auto_delete = true` and
  the 30-second offline sync acked its whole batch as soon as the handlers
  were spawned, so a registry write in flight when the process stopped, or one
  whose handling failed, was lost. Both now pull without deleting and each
  message is acked by its own handler task once the handler returns. A
  handler error, a panic or a handler running past 30 s leaves the message
  queued. With `--features tsp`, an offline frame the SDK could not unpack
  (`(None, id)`) is no longer acked at once, since the SDK does not say
  whether the failure was transient: it is left queued and retried. A TSP
  frame on the pickup listener (which serves only a registry with TSP
  disabled) is acked and logged as unservable. Redelivery is bounded: a message that has
  failed 5 times over at least 10 minutes is deleted and logged at `error`.
- **A message the live stream and the offline sync both fetch is handled
  once** (R1.4). The listener remembers, by mediator message id, what is in
  flight and what it has handled (bounded, 30 minutes). A copy already being
  handled is skipped; a copy already handled whose ack did not land is acked
  again without being answered or applied again. Reads were answered once per
  fetch, and a failed `messages-received` ack had the same batch re-dispatched
  every 30 s.
- **The DIDComm pickup listener stops on shutdown and backs off on errors.**
  It returns `Ok(())` when the shutdown token is cancelled, after giving
  running handlers time to finish and ack. A receive error is retried with
  exponential backoff (250 ms to 5 s) instead of in a tight loop. The SDK's
  `ProfileError` (the profile's websocket has been torn down) ends the
  listener with an error, so `/health` reports writes unavailable, instead of
  being retried for the life of the process.
- **The pickup listener runs at most 32 handlers at once, each for at most
  30 s.** It waits for a free slot before taking the next message off the
  socket, so a burst stays queued at the mediator rather than in memory.
- **`trqp/1.0` DIDComm queries always get one correlated reply.** The
  response carries the request's `thid` (or its `id`); a record that does not
  exist is answered with `recognized` / `authorized` `false`, the queried
  identifiers, the times and a `message`, instead of `{}`; a body that is not
  a query gets an `e.p.msg.bad-request` problem report and a repository
  failure an `e.p.msg.internal-error` one, instead of no reply.
- **`DIDCOMM_PROTOCOLS.md` examples are real messages**: `type` instead of
  `type_`, valid JSON, the current `registry/record/*` task versions, the
  problem codes the registry sends and when, and what happens to an
  unauthenticated or unsupported message. A unit test now parses every
  example as a DIDComm message.
- **Audit entries say what happened** (#241, #248). Rendered audit lines
  change as follows:
  - `role` is `ADMIN` only when the `actor` is a proven admin; every other
    entry (a refusal before the issuer's proof verified, a summary) has
    `role: "UNPROVEN"`. Before, every entry said `ADMIN`.
  - A duplicate answered from the replay record is recorded with status
    `REPLAYED` (no `error`/`reason`), not as a second `SUCCESS` (or a second
    copy of the original refusal).
  - A duplicate that arrives while the original is still running is recorded
    with status `DUPLICATE_IN_FLIGHT` (no `error`), not as a `FAILURE` with
    `taskFailed: an identical document is currently being processed`. Its
    reply is unchanged: a retryable `taskFailed`.
  - The summary of refusals not recorded individually has the operation
    `SUMMARY`, not `UPDATE`.
  - Whether a reason is keyed `error` or `reason` now follows the status
    (`error` for `FAILURE`), instead of a prefix in the stored string.
- **A `registry/*` or `governance/*` task the registry does not describe is
  never served.** Before, a task in those families that a dispatcher
  registered but no rule named was served as an unauthenticated read; now it
  is answered `unsupportedType` without being dispatched, as an unregistered
  type always was.
- **The DID document the registry builds for itself (no `DID_DOCUMENT`)
  names its keys by their own ids and lists them by key type**: Ed25519,
  P-256 and secp256k1 under `authentication` and `assertionMethod`, X25519
  under `keyAgreement` (P-256 / secp256k1 too when the profile has no X25519
  key, as older profiles do), as `Multikey` with `publicKeyMultibase`. It used to
  invent `#key-0`, `#key-1`… by position and list every key under every
  relationship, so peers could not find the key the registry signed and
  authcrypted with. `setup-trust-registry` now publishes did:web / did:webvh
  documents from the same builder (`build_did_document_value`), including the
  DIDComm service's `{uri, accept, routingKeys}` endpoint (#204).
- **Re-running `setup-trust-registry` no longer replaces the registry's
  identity.** It refuses, before changing anything, to replace a non-empty
  `PROFILE_CONFIG`, `MEDIATOR_DID`, `ADMIN_DIDS`, `ACL_MODE` or
  `ADMIN_AUTHORITIES`, a bundle in the configured secret store, or
  `did.json` / `did.jsonl` / the profile file, and to set
  `ENABLE_DIDCOMM=false` over a DIDComm identity. `--force` replaces them
  after an owner-only backup of each. It never writes an empty value, writes
  only a bundle that parsed as a profile to a secret store, and does every
  check, key generation and mediator call before the first write (#191).
- **`setup-trust-registry` keeps a did:webvh's update and pre-rotation keys**
  in `did-update-keys.json` (0600); they were discarded, so the DID could never
  be updated (#221).
- **`setup-trust-registry` edits `.env` in place**: only the lines it sets
  change, comments and order are kept, and the file is replaced atomically.
  A failed mediator call for the test identities exits non-zero instead of
  printing success; the terminal is restored on every exit path; `fjall` is a
  storage backend option (`--fjall-path`); `--ddb-table-name` is required for
  `ddb` instead of defaulting to `test`; `--audit-log-format` accepts only
  `json` / `text`; and `ADMIN_DIDS` is left out when not given (#222).
- **The Docker first run after the Quickstart works.** `setup-trust-registry`
  writes `ENABLE_DIDCOMM=false` without a mediator (and `true` with one)
  instead of empty DIDComm variables, and the registry reads an empty
  `MEDIATOR_DID` / `PROFILE_CONFIG` as unset, naming `ENABLE_DIDCOMM=false` in
  the error. `docker-compose.test.yaml` no longer mounts a directory that does
  not exist, and the README's Redis compose example builds from
  `trust-registry/Dockerfile` (#230).
- **`trust-registry setup --from` never loses the admin credential.** It
  creates `credential_out` (and checks `env_out` is writable) before contacting
  the VTA, so a bad path fails while nothing is lost; after provisioning, a
  reply it cannot use or a credential it cannot write is saved to an
  owner-only recovery file whose path the error names. A failed `env_out`
  write is a warning, and the run reminds the operator to delete the spent
  setup key (#223).
- **`SECURITY.md` states which versions get security fixes** (N and N-1, per
  `RELEASES.md`), how fixes ship, and to report by email;
  `SETUP_COMMAND_REFERENCES.md`
  matches `--help` (`scid`, `--no-scid-alias`, `--non-interactive`, the
  `--didweb-url` form) and links the README for the environment reference
  (#272).
- **`trql-client`: a cancelled DIDComm or TSP query no longer leaks its
  waiter.** Dropping the future of a query in flight (a caller's own timeout,
  a `select!`, a disconnected HTTP client) left its entry in the transport's
  pending-reply map for the life of the transport; each exchange now holds a
  guard that removes the entry however it ends.
- **`trql-client`: document ids are random UUIDs in every build.** The
  default (HTTPS-only) build sent `urn:uuid:` followed by a clock-and-counter
  string that was neither a UUID nor random; `uuid` is now a regular
  dependency and every build sends `urn:uuid:<v4 UUID>`.
- **`trql-client`: inbound-stream failures are logged at `warn`/`error`**
  with capped exponential backoff, instead of at `debug` every 500 ms, and a
  TSP reply lost to a failed unpack says so.
- **`trql-client` documentation**: the examples compile as doctests (one
  passed a `Vec` where `select` takes a slice), the payload-types paragraph is
  on `payloads`, `SpecVersion` no longer implies 0.1 answers ignore a record's
  validity window, and the crate docs list every check made on a reply.
  "TRQL" is defined as only the crate's name (the protocol is TRQP), and the
  workspace drops `trql` as a crates.io keyword. The `trust-registry` crate
  has crate-level docs, and the README lists the workspace's crates.
- **`test-trust-registry` documentation** no longer calls `spawn_with_mediator`
  and the routed TSP round trip future work, explains running the routed
  tests (`--ignored`, a local Redis, direct delivery and a TSP relationship
  for TSP), and states that an admin DID may write only under its own
  authority.
- **`pin-utils` (RUSTSEC-2026-0441, unmaintained) is out of the dependency
  graph.** The lockfile moves `aws-smithy-runtime` to 1.16.2 and
  `aws-smithy-http` to 0.64.3, which no longer depend on it.
- **`testing/run_tests.sh` exits with the tests' status** (it returned the
  status of the final `docker compose down`), stops what it started on any
  exit, waits for `/health` and LocalStack by polling instead of fixed sleeps,
  and seeds DynamoDB in the layout the adapter reads (`PK` = `TR`, `SK` =
  `TR#<authority>#<action>#<resource>#<entity>`, with `record_type`).
  `--profile-configs` now overrides `.env.test` instead of being overwritten
  by it, and the documented `--storage-backend` option exists.
- **`trust-registry` builds its tests without default features**: the
  integration tests that need `standalone` or `storage-redis` declare it, so
  `cargo test --no-default-features` skips them instead of failing to compile.
- **Broken intra-doc links** in `trust-registry` (`cargo doc` with
  `-D warnings` now passes).

- **Records whose identifiers contain `#` no longer share a storage key.** The
  Redis, DynamoDB and fjall backends keyed a record by
  `TR#{authority}#{action}#{resource}#{entity}` with the identifiers joined as
  they were, so two records such as (`sign`, `repo#main`) and (`sign#repo`,
  `main`) mapped to one key: writing one replaced the other and a query for
  one could be answered with the other. Each identifier is now escaped before
  joining (`%` → `%25`, `#` → `%23`), so distinct records always get distinct
  keys. The CSV and in-memory backends were not affected.
- **A lookup only answers with the record it asked for.** After reading a key,
  the Redis, DynamoDB and fjall backends check that the stored record's four
  identifiers are the ones queried; anything else is treated as not found.
- **`trql-client`'s DIDComm and TSP transports only accept a reply from the
  registry the query was sent to.** A reply was matched to its query by
  `threadId` alone, whoever sent it. Each waiting query now records the DID it
  was addressed to (the request's `recipient`), and a reply completes it only
  if the transport authenticated that DID as the sender: over DIDComm the
  envelope must be authcrypted by a key of that DID (and its `from`, if
  present, must name the same DID); over TSP the verified sender VID must be
  that DID (a `did:scid` `src` locator is ignored in both comparisons). An
  anoncrypted, signed-only or plaintext DIDComm reply, or one from any other
  party, is logged at `warn`, left in the mediator queue (DIDComm) and does
  not complete or cancel the query, which keeps waiting for the registry's
  reply until its timeout. A client whose `registry_did` names the registry
  by a different DID than the one it replies from now times out instead of
  accepting the reply. The `TrqlTransport` signature is unchanged; its
  documentation now states that a transport returns only the addressed
  party's reply.
- **The documented VTA offline cache did not exist**: with the documented
  `--features vta` build and environment, the cache write failed and was only
  logged. The documentation now says a cache needs a configured backend (or
  `TR_SECRETS_ALLOW_PLAINTEXT=true` for development), and startup warns,
  naming the variables, when there is none (#218).
- The environment reference in `README.md`, `.env.example`,
  `.env.vta.example`, `VTA_SETUP.md` and `SETUP_COMMAND_REFERENCES.md` now
  lists every variable the server reads with its real default and
  Required marking (`TR_STORAGE_BACKEND`, `FILE_STORAGE_PATH`,
  `TR_FJALL_PATH`, `CORS_ALLOWED_ORIGINS` and `ADMIN_DIDS` are optional;
  `FILE_STORAGE_UPDATE_INTERVAL_SEC`, `AWS_REGION`, `AWS_PROFILE`,
  `DYNAMODB_ENDPOINT`, `DID_DOCUMENT`, `DID_CHECK_*`, `TR_CAPABILITY_STATE`
  and `TR_MESSAGING_STORE_PATH` were undocumented), documents the DynamoDB
  table schema, and says that `TR_SECRETS_SEED` holds the hex-encoded profile
  bundle and is read-only (#215, #217, #259).
- `ADMIN_DIDS` ignores empty entries; unset used to yield one empty admin
  DID (#255).
- A profile bundle that does not parse names its source (`PROFILE_CONFIG`,
  the secret store or the VTA) (#255).
- The CSV backend's per-poll messages are logged at `debug`, not `info`
  (#255).
- `file://` loader values are read without blocking the async runtime (#219).

- **CSV backend writes are serialised, atomic and durable** (#190). A
  mutation now holds one lock from re-reading the file to publishing the
  result, writes a temporary file that is `fsync`ed and renamed over the
  target (then `fsync`s the directory), and changes memory only after the
  write succeeds. Before, concurrent writes could land on disk out of order and
  lose an acknowledged record, a failed write stayed live in memory until
  restart, a crash mid-write truncated the registry, and the reload task could
  read a half-written file and empty the registry. The reload compares file
  contents instead of modification times, takes the same lock, and refuses an
  empty file; an operator's edit is loaded before the next write instead of
  being overwritten, and an edit that does not parse is kept and makes writes
  fail until it is fixed. A context cell that is not base64 of JSON now fails
  the load instead of silently becoming an empty context. Rows are written in
  key order, always with a header. Dropping a clone of `FileStorage` no longer
  stops its reload task.
- **fjall writes are `fsync`ed before they are acknowledged** (#254). Each
  mutation's batch is committed with `PersistMode::SyncAll`; before, the
  journal was only flushed to OS buffers, so a host crash could drop
  acknowledged writes.
- **DynamoDB: concurrent strict creates of one record no longer all succeed**
  (#213). A create checked that the record was absent, then read its key
  again to plan the write; when a concurrent create landed between the two
  reads, the plan became "replace the record this key holds", whose
  condition held, so the second create silently overwrote the first and both
  reported success. The conformance suite caught it against LocalStack (up to
  7 of 16 concurrent creates "won"). A create now fails with
  `RecordAlreadyExists` when that second read finds the record. Redis (whose
  `WATCH` covers both reads) and fjall (one lock) were not affected.
- **DynamoDB: only a stale read re-plans a write** (#189). A cancelled
  `TransactWriteItems` is re-planned only when every cancellation reason is
  `ConditionalCheckFailed`, `TransactionConflict` or `None`, read from the
  typed service error; any other reason (throttling, validation) is reported.
  `GetItem`, `TransactGetItems` and `Query` failures are `ConnectionFailed`
  only when DynamoDB could not be reached and `QueryFailed` otherwise, and
  carry the service's error code and message instead of the SDK's fixed
  "service error".
- **An undecodable stored record no longer disappears silently, and no
  longer fails unrelated queries** (#256). Redis and fjall dropped it from
  `list` with a log line, so a partially keyed `registry/record/query` that
  should have returned it answered without it; DynamoDB failed the whole
  listing, so one bad item failed every such query, with an error naming the
  item's key, which can belong to another authority. Now every keyed backend
  leaves it out of `list`, logs it at `error`, and reports it in the new
  `TrustRecordList::unreadable`. `registry/record/query` fails with an
  internal error that names no key only when the unreadable record could
  match its filter (judged from the storage key; a key that does not decode
  could match anything), and answers otherwise. A lookup of the key itself
  still fails with `SerializationFailed`.
- **The Redis tests no longer pass without Redis or touch real data** (#228).
  They run against `TR_TEST_REDIS_URL` only, are skipped with a message when
  it is unset and fail when it is set but unreachable, and delete only the
  keys they wrote. `tests/redis_integration_test.rs`, which used a hard-coded
  `redis://127.0.0.1:6379` and deleted every record it found there, is
  removed. CI's test job now runs the Redis tests against a Redis service and
  the DynamoDB tests against LocalStack, and fails rather than skips them if
  their variables are missing (`TR_TEST_REQUIRE_SERVICES`). The dead CSV
  setup in `tests/http_integration_test.rs`, which could not affect the
  separately started server, is removed.
- **README: the Redis key format and `redis-cli` commands match what the
  registry writes** (#231), `FLUSHDB` is gone from the operator
  troubleshooting steps, and the shared storage key layout, the CSV write
  guarantees and the fjall durability are documented.

## 0.31.0 (2026-11-05)

### Changed

- **Dependencies:** `affinidi-tdk` 0.37, `affinidi-messaging-sdk` 0.45,
  trust-tasks 0.37.2 (`trust-tasks-rs`, `-proof`, `-https`, `-tsp`,
  `-didcomm`), `vta-sdk` 0.80, `vti-secrets` 0.29 and the test mediator 0.50,
  so the whole graph stays on one trust-tasks, TDK, messaging-sdk and vta-sdk
  line. No API changes were needed and the pinned task versions are unchanged.
  A `trql-client` on this line lets consumers on vta-sdk 0.80 depend on it
  without a second trust-tasks-rs.

## 0.30.0 (2026-10-29)

### Changed

- **Trust Task types are generated per crate.** `trust-registry` and
  `trql-client` each pin the specifications they speak in `trust-tasks.toml`
  / `trust-tasks.lock`, vendor the bundles under `trust-tasks/`, and generate
  `specs` in `build.rs` with `trust-tasks-build`, instead of using
  `trust-tasks-rs`'s deprecated prebuilt modules (now left out with
  `default-features = false`). `trust-registry` pins every version it serves:
  the latest of each task (`registry/{authorization,recognition}` 0.2,
  `registry/record/{put,query}` 0.3, `registry/record/delete` and
  `registry/did/rotate` 0.2, `git-trust/{grant,revoke}` and
  `governance/capability/*` 0.1) plus the superseded 0.1 versions it still
  answers; `trql-client` pins `registry/{authorization,recognition}` 0.2 and
  its 0.1 fallback. `trust-tasks check` (trust-tasks-cli) verifies the pins;
  `trust-tasks update` moves them.
- **`registry/record/{put,query}` 0.1 and `registry/did/rotate` 0.1 use the
  generated types** in place of the hand-written ones, so they follow the spec
  exactly: unknown members are refused, a query `limit` of 0 is malformed, and
  a 0.1 put requires `issuedAt` and `recipient`, and a 0.1 query `recipient`,
  as the spec declares. The
  workspace-wide `deprecated = "allow"` is gone; the 0.1 handling keeps scoped
  allows.
- **The test client sends the latest record versions**
  (`registry/record/{put,query}` 0.3, `registry/record/delete` 0.2).
- **Tests pin every Type URI to a generated schema.** With the prebuilt
  families off, `trust_tasks_rs::schema_index` no longer knows the
  `registry/*`, `git-trust/*` or `governance/capability/*` URIs. Nothing here
  used it: payloads are checked through the generated types. New tests check
  that every URI the registry answers, and every one `trql-client` sends,
  is exactly a version in the crate's `trust-tasks.lock`, and that each has a
  generated schema. A missing pin or a lost schema now fails the build.

## 0.29.0 (2026-10-28)

### Added

- **Record validity windows.** Trust records may carry `validFrom`
  (inclusive) and `validUntil` (exclusive). Every recognition and
  authorization query is judged as of `context.time` (or now) against the
  window: outside it the answer is `false`, with a `message` saying why. On the
  plain TRQP endpoints that is a `200`, not a `404`. When judging at its own
  clock, the registry starts a record up to 60 s early to absorb clock skew. It
  never extends `validUntil`, and an explicit `context.time` is judged exactly.
  Records without a window answer as before. Storage: the CSV backend reads
  optional `valid_from` / `valid_until` columns; the other backends store the
  fields when set.
- **lowerCamelCase `registry/*` versions**, served alongside the snake_case
  ones: `registry/recognition` and `registry/authorization` 0.2 (`evaluatedAt`,
  `asOf`), `registry/record/put` and `registry/record/query` 0.3 (records with
  their window), `registry/record/delete` and `registry/did/rotate` 0.2.
  Writes are bound to `authorityId` in the new versions exactly as to
  `authority_id` in the old; a new-version document in the old spelling names
  no authority and is refused.

### Changed

- **`trql-client` asks in `registry/{authorization,recognition}` 0.2 (breaking
  for `trql-client` users).** A registry that answers `unsupportedVersion` (one
  that predates 0.2) is asked again at 0.1, and the client remembers that, so it
  costs one extra round trip per client, not per query. Only `unsupportedVersion`
  triggers the fallback: any other rejection is the registry's answer. The echo
  and referral checks apply to whichever version answered.
  `TrqlClient::authorization` / `recognition` now return the client's own
  `AuthorizationAnswer` / `RecognitionAnswer` (`authorized` / `recognized`,
  `evaluated_at`, `as_of`, `message`, and the `SpecVersion` that answered)
  instead of the generated spec types, so later spec versions no longer change
  this crate's API. Code reading `.authorized` / `.recognized` / `.entity_id`
  compiles unchanged; `time_evaluated` is now `evaluated_at`, and
  `time_requested` is now `as_of`. The generated types moved to
  `payloads::v0_1` and `payloads::v0_2`. Test fakes standing in for a registry
  must answer 0.2 (lowerCamelCase), or reject it with `unsupportedVersion`.

- **Dependencies:** trust-tasks 0.36.1. 0.35.1 was the first release carrying
  the lowerCamelCase `registry/*` specs (the crates were pinned to the spec
  repository's git `main` until it shipped). With `vta-sdk` 0.75,
  `affinidi-tdk` 0.36, `affinidi-messaging-sdk` 0.44, `vti-secrets` 0.24 and the
  test mediator 0.48, the whole graph is on that one line, so the
  `trust-tasks-rs-sdk` (0.34) alias is gone. trust-tasks 0.36 deprecates its
  prebuilt spec modules; the workspace allows `deprecated` until it generates
  its own with `trust-tasks-build`.
- The registry sets its access-list mode at its mediator with
  `messaging/account/update` 0.2 and reads it with `messaging/account/get` 0.2,
  the versions `affinidi-messaging-sdk` 0.44 speaks. The values come from the
  SDK's own generated types (`affinidi_messaging_sdk::tasks`), which are
  distinct from trust-tasks-rs's.
- `registry/record/query/0.1` leaves a record's window out of its answer (the
  0.1 record has no member for it), and `registry/record/put/0.1` replaces a
  stored window along with the rest of the record.


### Fixed

- **TRQP REST conformance (#161).** `POST /authorization` and
  `POST /recognition` now follow TRQP v2.0 more closely:
  - Errors are served as `application/problem+json` (RFC 9457) and carry the
    `status` and `detail` members. The `type`, `title` and `code` members are
    unchanged.
  - The four identifiers must be non-empty RFC 3986 URI references. Invalid
    ones are refused with `400 invalid_request` before the lookup. Previously
    they got `404 not_found`, or `200` if a record had been stored under one.
  - `context` must be a JSON object and `context.time` an RFC 3339 date-time,
    or the query gets `400 invalid_request`. Previously a string `context` was
    accepted and echoed back as a string.
  - `time_requested` echoes `context.time` when it is supplied, as the
    Trust Task query path already did. Answers still reflect the registry's
    current state: records have no validity period to judge another instant
    against.

  Clients that branch on the status code see no change for valid queries.
  A client that sent an invalid identifier and treated the `404` as "not
  recognised" now gets a `400`.

## 0.28.0 (2026-10-26)

### Changed

- **Dependencies (breaking for `trql-client` users):** trust-tasks 0.34.1,
  affinidi-tdk 0.32, affinidi-messaging-sdk 0.40, vta-sdk 0.73, vti-secrets
  0.22 and test-mediator 0.45. trust-tasks types are part of `trql-client`'s
  public API, so a consumer on trust-tasks 0.32 must move with it. No wire or
  behaviour change.

### Added

- **`trust-registry setup` (feature `vta`):** headless provisioning of the
  registry at a VTA, in the same two phases as `vtc setup`, `mediator-setup` and
  `did-hosting-daemon setup`, so an automated pipeline (a VTA farm's full-stack
  Jobs) can set up the registry with the rest of the stack.
  - `--setup-key-out <path> [--context <id>]` mints an ephemeral setup key and
    prints the grant to make for it
    (`vta contexts create … --admin-did <did> --admin-expires 1h --admin-handoff`).
  - `--from <toml>` then has the running VTA mint the registry's `did:webvh` from
    the `trust-registry` DID template, publish it to a registered DID-hosting
    server, and roll the setup key over to a long-term admin.
  - It writes that admin as the `TR_VTA_CREDENTIAL` file (0600, never
    overwritten), optionally writes the registry's environment, and prints a
    `key=value` summary.
  - The DID document's services come from the same `build_services` the running
    registry uses, so the published and served documents agree.
  - Needs a VTA with the `trust-registry` template
    (verifiable-trust-infrastructure#2252). Example:
    `trust-registry/examples/vta-setup.example.toml`.
- **Dockerfile:** a `FEATURES` build arg (e.g. `--build-arg FEATURES="vta secrets-vault"`),
  so the image can be built for VTA mode and the setup command. The default
  image is unchanged.
- **did:scid identities (VTI-KEY-160 to VTI-KEY-166):** an admin, issuer,
  sender or authority that presents a `did:scid:vh:1` DID URL with a `?src=`
  locator is matched by its DID, so `ADMIN_DIDS`, `ADMIN_AUTHORITIES`, the
  issuer↔sender check and the recipient check accept either. The proof's
  `verificationMethod` is still bound to the issuer exactly (Trust Tasks SPEC
  §4.8); a did:scid producer writes both in the same form. A did:scid and its
  did:webvh log are different identities.
- **`registry/did/rotate` for a did:scid registry:** rotates the did:webvh log
  its document names, and reports the did:scid, which a rotation does not
  change. Configure the registry DID as its DID URL (`?src=…`) so a fresh
  resolver can find the log.
- **`setup-trust-registry --did-method scid`:** writes a did:webvh log and
  presents its did:scid. A new did:webvh (`webvh` or `scid`) lists its
  did:scid in `alsoKnownAs` by default; `--no-scid-alias` leaves it out for
  `webvh` and is refused for `scid`.

### Documentation

- `VTA_SETUP.md`:
  - Leads with the headless setup and a VTA-farm Job mapping.
  - Adds a native `vta` path for Part A, for provisioning on the VTA host
    without `pnm`.
  - Explains the offline `vta did-mgmt dids create --server` failure ("could
    not sign the DID-management task"), which verifiable-trust-infrastructure#2251
    fixes.

## 0.27.0 (2026-10-19)

### Changed

- **Dependencies (breaking for `trql-client` users):** trust-tasks 0.32.1,
  affinidi-tdk 0.27, affinidi-messaging-sdk 0.37, vta-sdk 0.72, vti-secrets
  0.21 and test-mediator 0.43. trust-tasks types are part of `trql-client`'s
  public API, so a consumer on trust-tasks 0.31 must move with it. No wire or
  behaviour change.

## [0.26.0] – 2026‑10‑16

### Fixed

- **`ENABLE_REST=false` now turns the HTTP surface fully off.** Previously the
  flag only removed `TRQPRest` from the DID document; the server still bound
  `LISTEN_ADDRESS`, so a DIDComm-only registry failed with `Address already in
  use` when that port was taken. With REST off no socket is bound — no TRQP
  routes and no `/health`. A bind failure with REST on now names
  `LISTEN_ADDRESS` in the error.

### Changed

- **Breaking (embedding API):** `ServerHandle::http_addr()` and
  `ServerHandle::base_url()` return `Option`, `None` when REST is disabled.
  With REST off, `ServerHandle::join` returns when the DIDComm listener ends
  (the standalone binary then exits for its supervisor to restart it).
- `LISTEN_ADDRESS` is documented in the README environment table and
  `.env.example`.
- Dependencies: `vta-sdk` 0.68 → 0.69, `vti-secrets` 0.17 → 0.18,
  `affinidi-messaging-sdk` 0.36.0 → 0.36.2, `trust-tasks-*` 0.31.0 → 0.31.12,
  `affinidi-messaging-test-mediator` dev-dependency 0.22 → 0.42, plus a
  `cargo update` of the lockfile.

## [0.25.0] – 2026‑10‑13

### Changed

- **Breaking (dependency line only; no wire or behaviour change).** trql-client's
  trust-tasks types are public API, so they move with the line its consumers
  (VGI's verify-trust, then OpenVTC) use.
- **Onto the VTI/TDK 0.68 stack:** `affinidi-tdk` 0.24 → 0.26,
  `affinidi-messaging-sdk` 0.34 → 0.36, `trust-tasks-rs` / `trust-tasks-proof` /
  `trust-tasks-https` / `trust-tasks-tsp` / `trust-tasks-didcomm` 0.28 → 0.31,
  `vta-sdk` 0.65 → 0.68, `vti-secrets` 0.14 → 0.17, and the
  `affinidi-messaging-test-mediator` dev-dependency 0.20 → 0.22.

## [0.24.0] – 2026‑10‑11

### Changed

- **Breaking (dependency line only; no wire or behaviour change).** trql-client
  passes `TrustTask` across its transport trait, so its trust-tasks types are
  public API and move with the line its consumers (VGI's verify-trust) use.
- **Onto the VTI/TDK 0.65 stack:** `affinidi-tdk` 0.22 → 0.24,
  `affinidi-messaging-sdk` 0.32 → 0.34.1, `affinidi-messaging-delivery`
  0.1.19 → 0.1.20, `trust-tasks-rs` / `trust-tasks-proof` / `trust-tasks-https`
  / `trust-tasks-tsp` / `trust-tasks-didcomm` 0.26 → 0.28, `vta-sdk` 0.61 →
  0.65, `vti-secrets` 0.7 → 0.14, and the `affinidi-messaging-test-mediator`
  dev-dependency 0.16 → 0.20.

## [0.23.0] – 2026‑10‑07

### Changed

- **Breaking (library API).** `didcomm::error::DIDCommError` gains
  `PrivateAclNotApplied`, returned when a private registry's access-list mode
  is refused (see below). Exhaustive matches on it need a new arm.
- **`setup-trust-registry` and `generate-secrets` generate Curve25519
  identities.** New registry and test DIDs (did:peer, did:web and did:webvh)
  get an Ed25519 signing key and an X25519 key-agreement key instead of two
  P-256 keys. A mediator holds Curve25519 keys by default (`mediator-setup`
  adds P-256 only with `--key-suite p256`), so a P-256 DID could not even
  authenticate to one. The messaging SDK also signs Trust Tasks only with an
  Ed25519 key, so a P-256 registry's `messaging/account/update` went out
  unsigned and an enforcing mediator refused it. Existing P-256 registries keep
  working against mediators that accept them; the server takes either key
  type.
- **A private registry fails closed when its access-list mode is refused.**
  With `ACL_MODE=ExplicitAllow`, a failed `messaging/account/update` used to be
  logged while the registry went on serving DIDComm from a mediator account
  that may accept anyone. Now its DIDComm listener does not start, on the
  pickup path and the TSP delivery path alike. `/health` reports `degraded`
  with the reason, and REST reads keep answering. A public registry
  (`ExplicitDeny`) still only logs `Failed to set ACL mode`: if its mode did
  not change it is, at worst, still private.

### Fixed

- **`/health` names why the DIDComm listener stopped.** The listener's own
  error was dropped on its way to the health state, so every failure
  (unreachable DID document, refused access-list mode, …) was reported as
  `"didcomm listener exited cleanly"`. It now reads `"didcomm listener
  failed: <reason>"`.

### Documentation

- **Mediator compatibility is stated.** The README now says which mediators the
  registry works with: it sets its access-list mode with the
  `messaging/account/{get,update}` Trust Tasks, the only administration
  affinidi-messaging-mediator 0.31.0 and later accepts. Checked against
  mediator 0.33.1, which is built on messaging-sdk 0.30.1, trust-tasks 0.24
  and data-integrity 0.7. The account Trust Task types, the proof code and the
  SDK's Trust Task client are unchanged between those and this release's
  0.32 / 0.26 / 0.8, so both sides put the same documents on the wire.
  Registries before 0.19.0 use the removed legacy protocols and cannot set
  their mode on such a mediator.
- **Known limitation for P-256 registries with an enforcing mediator.** The
  messaging SDK signs Trust Tasks only with an Ed25519 key. A registry DID
  whose keys are all P-256 (what the setup tools generated before this
  release) sends `messaging/account/update` unsigned, and a mediator with
  `trust_task_verification = "enforce"` (the `mediator-setup` default) refuses
  it with `proof_required`, so its mode is not applied. A private one then
  does not serve DIDComm (see Changed). Re-key it, or run its mediator in
  `warn`.

### Added

- **`trust-registry/tests/mediator_e2e.rs`**, an end-to-end test against the
  published mediator image in Docker (v0.33.1 by default, with Trust Task
  verification enforced). It covers TRQP over REST and DIDComm, signed
  `registry/record/put` and `query`, a refused unsigned put, and the
  registry's own access-list mode. A second test checks that a private P-256
  registry whose mode is refused does not serve DIDComm. Ignored by default
  because it needs Docker. `E2E_IDENTITY_KEYS=p256` reproduces the limitation
  above.

## [0.22.0] – 2026‑10‑02

### Changed

- **Breaking (dependency line only; no wire or behaviour change).** trql-client
  passes `TrustTask` across its transport trait, so its trust-tasks types are
  public API and move with the line its consumers (VGI's verify-trust) use.
- **Onto the VTI/TDK 0.61 stack:** `affinidi-tdk` 0.21 → 0.22,
  `affinidi-messaging-sdk` 0.31 → 0.32, `trust-tasks-rs` / `trust-tasks-proof` /
  `trust-tasks-https` / `trust-tasks-tsp` / `trust-tasks-didcomm` 0.25 → 0.26
  (affinidi-data-integrity 0.8), `vta-sdk` 0.58 → 0.61, `vti-secrets` 0.5 → 0.7,
  `didwebvh-rs` (dev-tools) 0.6 → 0.8, and the
  `affinidi-messaging-test-mediator` dev-dependency 0.15 → 0.16.

## [0.20.2] – 2026‑09‑28

### Changed

- **Dependency update only; no interface changes.** The TRQP REST endpoints
  (`POST /authorization`, `POST /recognition`), the DIDComm `trqp/1.0` query
  protocol, and the `registry/*` Trust Task documents are all unchanged in
  behaviour, wire format and type URIs.
- **Onto the VTI/TDK 0.56 stack:** `affinidi-tdk` 0.18.0 → 0.20.0,
  `affinidi-messaging-sdk` 0.28.1 → 0.30.0, `trust-tasks-rs` /
  `trust-tasks-proof` / `trust-tasks-https` / `trust-tasks-tsp` /
  `trust-tasks-didcomm` 0.23.4 → 0.24.2, `vta-sdk` 0.54.0 → 0.56.0
  (`vti-common` 0.27.0 → 0.29.0 alongside it), `vti-secrets` 0.4.6 → 0.4.8, and
  the `affinidi-messaging-test-mediator` dev-dependency 0.11.1 → 0.14.0 (the
  release that itself takes `vta-sdk` 0.56, so the dev graph keeps one copy
  too). `affinidi-messaging-delivery` (0.1.19) and `affinidi-messaging-core`
  (0.1.11) were already at their latest published versions. `cargo tree -d`
  is clean: one copy of each of these across the whole workspace.

## [0.20.1] – 2026‑09‑27

### Changed

- **Dependency update only; no interface changes.** The TRQP REST endpoints
  (`POST /authorization`, `POST /recognition`), the DIDComm `trqp/1.0` query
  protocol, and the `registry/*` Trust Task documents are all unchanged in
  behaviour, wire format and type URIs.
- **Onto the trust-tasks 0.23.4 patch line:** `trust-tasks-rs`,
  `trust-tasks-proof`, `trust-tasks-https`, `trust-tasks-tsp` and
  `trust-tasks-didcomm` 0.23.0 → 0.23.4 (same minor line, no breaking change).
- **`vta-sdk` 0.53.0 → 0.54.0** (`vti-common` 0.26.0 → 0.27.0 alongside it),
  **`vti-secrets` 0.4.5 → 0.4.6**. `affinidi-tdk` (0.18.0), `affinidi-messaging-sdk`
  (0.28.1), `affinidi-messaging-delivery` (0.1.19), `affinidi-messaging-core`
  (0.1.11) and the `affinidi-messaging-test-mediator` dev-dependency (0.11.1)
  were already at their latest published versions. The graph keeps one copy
  of each.

## [0.20.0] – 2026‑09‑26

### Removed (breaking)

- **The `tr-admin/1.0` DIDComm protocol is no longer served.** `create-record`,
  `update-record`, `delete-record`, `read-record` and `list-records` messages
  are not answered and change nothing, and the
  `trust_registry::didcomm::handlers::admin` module is gone. Use the
  `registry/record/{put,delete,query}` Trust Tasks instead; the mapping is in
  [DIDCOMM_PROTOCOLS.md](DIDCOMM_PROTOCOLS.md#removed-tr-admin10).

### Changed (breaking)

- **Onto the trust-tasks 0.23 stack:** `trust-tasks-*` 0.22.7 → 0.23.0,
  `affinidi-tdk` 0.17 → 0.18.0, `affinidi-messaging-sdk` 0.27.2 → 0.28.1,
  `vta-sdk` 0.52 → 0.53.0, `vti-secrets` 0.4.4 → 0.4.5 (`vti-common` 0.25.0 →
  0.26.0), `affinidi-messaging-delivery` 0.1.18 → 0.1.19,
  `affinidi-messaging-core` 0.1.10 → 0.1.11, and the
  `affinidi-messaging-test-mediator` dev-dependency 0.10.2 → 0.11.1 (mediator
  0.30.2). The graph keeps one copy of each. `trql-client`'s public API
  carries `trust-tasks-rs` types, so its consumers must move to trust-tasks
  0.23 with it.
- **`AuthenticationKeyResolver` is a `ProofPurposeResolver`.** trust-tasks-proof
  0.23 checks every proof's verification method against its `proofPurpose`,
  and `Verifier::with_resolver` now takes a `ProofPurposeResolver` instead of
  a `VerificationMethodResolver`. The resolver still accepts only a key the
  signer lists under `authentication`, now through `CachedDidResolver`, which
  also requires the method's controller to be the DID that names it. Replies
  and writes keep signing with `authentication`.
- **Record writes are bound to the writer's authority.** `registry/record/put`
  and `registry/record/delete` are refused (`permissionDenied`) unless the
  record's `authority_id` is the issuer's own DID, or an authority listed for
  that issuer in the new optional `ADMIN_AUTHORITIES` setting (a JSON object
  of admin DID to authority DIDs; `AdminConfig::admin_authorities`,
  `TaskHandler::with_admin_authorities`). A put or delete naming no
  `authority_id` is `malformedRequest`.
- **A write must name its issuer, and the issuer, the authenticated sender and
  the proof's signer must be the same DID.** A write with no in-band `issuer`
  is `malformedRequest`; an issuer other than the authenticated sender is
  `identityMismatch`; a proof whose verification method is not under the
  issuer's DID is `proofInvalid`. `verify_write_proof` now refuses a write
  with no proof or no issuer on its own rather than passing it through.
- **Writes are operational messages (VTI-KEY-084, VTI-KEY-106).** The proof
  must carry `proofPurpose` `authentication` (`assertionMethod` is refused as
  `proofInvalid`), and `build_verifier` accepts only a key the signer's DID
  document lists under `authentication` (`AuthenticationKeyResolver`).
- **Operation-document checks on writes (VTI-KEY-107).** A write must name
  this registry as `recipient` (`malformedRequest` / `wrongRecipient`), carry
  an `issuedAt` inside a five-minute window with a minute of skew
  (`malformedRequest` / `expired`; `WRITE_ACCEPTANCE_WINDOW`), and an `id`
  not already accepted. The record of accepted identifiers is the dedup
  store, shared by every binding: an identical redelivery is answered from
  the record without running again, a different document reusing an id is
  `idConflict`, and a write is refused as `unavailable` when there is no
  record or it cannot be reached (it used to be applied without dedup).
  `MessageIdStore::claim` takes the document digest and can return
  `Claim::Conflict`.
- **The authority binding covers `git-trust/grant|revoke` and
  `governance/capability/enable|disable`.** git-trust tasks act under the
  authority git-trust was enabled with, enable under the authority its config
  names, and disable under the authority the capability is enabled with; each
  must be an authority the issuer may act for, so a capability's config cannot
  widen what an admin may do. `CapabilitySet::configured_authority` and
  `TaskHandler::{with_capabilities, target_authority}` are new, and
  `authorize_authority` now takes the authority.
- **Every write is audited**, refusals included, through the audit logger
  that previously only the removed `tr-admin/1.0` handlers used: operation,
  task, proven issuer (or claimed issuer when refused before the proof was
  checked), authority, record key or capability, result and reason, document
  id, thread and time. `AuditLog` gains `task`, `document_id` and
  `claimed_actor`, and `AuditOperation` gains `Put`, `Grant`, `Revoke`,
  `Enable`, `Disable` and `Rotate`.
- **`registry/record/query` is for admins only.** It returns whole records,
  `context` included, so it is held to the write rules (signed with the
  `authentication` purpose, issuer = sender, admin, operation-document checks,
  replay record) and must name an `authority_id` the issuer may act under.
  The public surface is the TRQP recognition and authorization queries.
- **Audit entries cannot be forged through their values.** Every value is
  capped at 256 characters, and control characters, U+2028/U+2029 and Unicode
  format characters (bidi overrides, zero-width) are escaped in both formats;
  the text format also quotes each value, and
  `AUDIT_LOG_FORMAT` now defaults to `json`. The reason is no longer labelled
  twice (`audit.reason=audit.reason=…`). Refusals of documents whose issuer
  was never proven are recorded individually up to 60 a minute and counted
  beyond that (`audit::bounded::BoundedAuditLogger`), and the count is
  recorded every minute and at shutdown; the HTTP binding's
  refusals are audited through the same logger (`SharedData::audit`).
- **Capabilities that write records need an authority.**
  `CapabilityDefinition::requires_authority`; enabling such a capability
  without an `authority` is refused, and one found enabled without one is not
  usable. A capability task is dispatched through the dispatcher read in the
  same snapshot as the authority it was checked against
  (`CapabilitySet::snapshot`).
- **The record of accepted documents covers only the acceptance window.**
  `dedup::DEFAULT_TTL` drops from 24 hours to 7 minutes (five minutes of age,
  one of skew, one of margin); an older document is refused on its time of
  issue. Record queries have their own smaller record (10,000 entries, 1,000
  per issuer), so they cannot use up the capacity writes need.
- **The in-memory record of accepted documents is bounded.** At 100,000
  entries, or 10,000 for one issuer, a new claim is refused (retryable
  `unavailable`) rather than evicting one; expiry is amortised rather than a
  scan per claim. `DedupError::CapacityReached`,
  `MemoryMessageIdStore::with_limits`.
- **One shared `TaskHandler`.** The DIDComm and TSP bindings now take the
  registry's handler (`TrustRegistry::task_handler`) instead of building their
  own: `BaseHandler::build_from_arc(repository, tasks)` and
  `TrustTasksHandler::new(tasks)`.
- **Party resolution runs inside `TaskHandler::handle`.** Every caller,
  including a host driving an embedded registry through
  `TrustRegistry::task_handler`, gets the in-band-issuer check against the
  sender it passes, for reads as well as writes. The DIDComm and TSP bindings
  no longer do it separately.
- **`route_envelope_body` takes `Option<&str>` for the sender**, and the
  DIDComm handler passes the sender only when the envelope was authcrypted
  (`HandlerContext::authenticated_sender`). An anoncrypt or plaintext message
  can still read, but cannot write. `TrustRegistry::route_didcomm_envelope`
  keeps its signature.
- **The Affinidi stack moves to the 0.27 SDK line:** `affinidi-tdk` 0.16 →
  0.17, `affinidi-messaging-sdk` 0.26.27 → 0.27.2, `trust-tasks-*` 0.21.21 →
  0.22.7, `vta-sdk` 0.50 → 0.52, `vti-secrets` 0.4.2 → 0.4.4 (`vti-common`
  0.23.1 → 0.25.0), and the `affinidi-messaging-test-mediator`
  dev-dependency 0.9.17 → 0.10.2 (mediator 0.29.5). The graph keeps one copy
  of each. With SDK 0.27.1 the SDK answers a mutual TSP cancellation itself;
  the registry now only re-sends that answer (`answer_cancellation`) when the
  SDK's own send failed. SDK 0.27.2 with `affinidi-messaging-didcomm` 0.15.9
  reports an authcrypt sender only when it is the key the message was
  encrypted with, so `HandlerContext::authenticated_sender` names that key's
  DID.
- `test-client` manages records with signed `registry/record/*` Trust Tasks
  under the admin's own DID.

## [0.19.0] – 2026‑09‑23

### Changed

- **Latest TSP fixes in the messaging stack:** `affinidi-messaging-sdk`
  0.26.10 → 0.26.27, `vta-sdk` 0.43.1 → 0.50.0, `vti-secrets` 0.3.13 → 0.4.2
  (`vti-common` 0.19.3 → 0.23.1), `trust-tasks-*` 0.21.2/0.21.3 → 0.21.21,
  `affinidi-messaging-delivery` 0.1.15 → 0.1.18, `affinidi-messaging-core`
  0.1.8 → 0.1.10, and the `affinidi-messaging-test-mediator` dev-dependency
  0.9.1 → 0.9.17 (mediator 0.26.2 → 0.28.36). `affinidi-tdk` stays at 0.16.0
  and `affinidi-tsp` at 0.2.1. This brings in: two endpoints re-establishing
  a TSP relationship at the same time no longer fail with `invalid
  transition: SendInvite in state InviteReceived` (0.26.12); a request's
  reply is registered before it is sent, so a fast reply is no longer handed
  to a concurrent live-stream reader (0.26.19); a TSP send re-posts the same
  bytes when a pooled connection is closed under it (0.26.26); and routed TSP
  across two mediators (0.26.27). No source changes.
- The 0.27 SDK line (`affinidi-tdk` 0.17, `trust-tasks-*` 0.22) is not taken
  yet: the newest `vta-sdk` (0.50) and `vti-common` (0.23) still require
  `affinidi-tdk` 0.16, SDK 0.26 and `trust-tasks-rs` 0.21, so moving now would
  put two copies of the stack in the graph. SDK 0.27.1's mutual-cancellation
  answer (the SDK sends the §7.3 answer itself) comes with that move.
- **Mediator access-list mode set through Trust Tasks.** The registry sets
  its own access-list mode at its mediator (public / private) with the
  mediator's `messaging/account/get` and `messaging/account/update` Trust
  Tasks, through the new `trust_registry::mediator_acl` module. This replaces
  the legacy DIDComm `mediator/1.0/account-management` and `acl-management`
  protocols, which mediators now warn about and can switch off
  (`security.legacy_admin_protocols`, affinidi-messaging-mediator 0.28.29).
  The listener, `setup-trust-registry`, `generate-secrets` and the test
  client all use it. `account/update` is a partial update, so only the mode
  changes, exactly as before.

## [0.18.0] – 2026‑09‑17

### Added

- **TSP Rev 3 relationship management (§7.2.2 silent-drop fix).** A TSP-enabled
  registry now drives inbound off the delivery layer
  (`MessagingService::subscribe` over the SDK's `DidCommTransport`) instead of a
  hand-rolled `atm.tsp().unpack()` loop. The old path never called
  `record_incoming_control`, so no relationship was ever recorded: after a
  restart or a peer re-handshake, Rev 3 §7.2.2 silently dropped every
  application message from that peer, and control frames (invite/accept/cancel)
  were misrouted into the Trust-Task dispatcher. The registry now persists
  relationship state in a dedicated fjall store (injected via
  `ATMConfig::with_relationship_store`, so it survives a restart), answers
  inbound relationship-forming invites (`accept_relationship`, with
  authorization left to the Trust-Task layer), and maintains the store with a
  boot enumerate + 6h idle-eviction sweep. The messaging store is independent of
  the trust-record storage backend, so it works even when records live in
  DynamoDB or Redis. The whole path is gated behind the `tsp` feature and the
  runtime `ENABLE_TSP` flag — a DIDComm-only registry keeps its existing pickup
  loop untouched.

### Changed

- **Onto the TSP Revision 3 stack:** `affinidi-messaging-sdk` 0.23 → 0.26.7,
  `affinidi-tdk` 0.13 → 0.16, `vta-sdk` 0.35 → 0.41.1, `trust-tasks-*` 0.19.4 →
  0.21.3, `affinidi-tsp` arriving at 0.2.1, plus the delivery layer
  (`affinidi-messaging-delivery` 0.1, `affinidi-messaging-core` 0.1) and
  `vti-secrets` 0.3.11. The registry speaks TSP over Rev 3 as both a Trust-Task
  transport and, now, a relationship responder.

---

## [0.17.0] – 2026‑09‑10

### Changed

- **Trust Tasks 0.18.6 → 0.19.4, `affinidi-tdk` 0.12 → 0.13, `vta-sdk` 0.34 →
  0.35, and the rest of the stack with them** (`affinidi-messaging-sdk` 0.22 →
  0.23, `-mediator` 0.22.3 → 0.23.0, `-test-mediator` 0.5.2 → 0.6.0,
  `vti-secrets` 0.3.3 → 0.3.4, `vti-common` 0.18.0 → 0.18.2), plus every other
  dependency to its latest published patch.

  **This is the ecosystem head, not the crates.io head.** `affinidi-tdk` 0.14,
  `affinidi-messaging-sdk` 0.24, `-test-mediator` 0.7 and Trust Tasks 0.20.1 are
  all published, and are *deliberately* not taken: `vta-sdk` 0.35 — the newest
  there is, and the one `vti-secrets` 0.3.4 requires — pins `affinidi-tdk ^0.13`
  and `trust-tasks-rs ^0.19.4`. The `verifiable-trust-infrastructure` workspace,
  where `vtc-service` (our main consumer) lives, is on the same line; its most
  recent commit is *"follow vta-sdk to 0.35, which is what blocks the release"*.
  Reaching past it would put `affinidi-messaging-sdk` 0.23 **and** 0.24 in the
  graph, and a feature only unifies within one semver-compatible copy — the
  `tsp` feature would land on the SDK copy `affinidi-tdk` does not re-export.
  This repo moves to tdk 0.14 when `vta-sdk` does.

  `cargo tree -d --all-features` lists none of `trust-tasks-rs`,
  `trust-tasks-capability-client`, `vta-sdk`, `vti-common`, `affinidi-tdk` or
  `affinidi-messaging-sdk` in either the shipped or the dev graph.

  **The wire contract is unchanged, checked rather than assumed.**
  `src/specs/registry/` is byte-identical between `trust-tasks-rs` 0.18.6 and
  0.19.4, as is every core module the registry sits on (`payload`, `document`,
  `canonical`, `proof`, `replay`, `transport`, `type_uri`, `validate`,
  `consume`, `dispatcher`, `error`, `freshness`, `guards/`, `handlers/`). 0.19
  is purely additive elsewhere in the spec set — `rooms/*`, `persona/facet`,
  `process-attestation`. No Type URI, payload field set or optionality moved, so
  R3.4/R3.6 have nothing to reconcile on the `vtc-service` side.

  No source changes were needed in this workspace. `cargo deny --all-features
  check` is clean with the ignore lists still empty, and `clippy --lib` reports
  the same 8 pre-existing `result_large_err` warnings as `main` — verified
  against a `main` worktree rather than assumed.

## [0.16.0] – 2026‑09‑08

### Changed

- **Dropped the AWS SDK's legacy hyper-0.14 client from the dependency graph,
  and with it every advisory this repo was suppressing.** `audit.toml`,
  `deny.toml` and the `auditIgnore` inputs in both workflows now carry no
  ignores at all.

  The AWS clients were taken with default features, whose `rustls` feature
  pulls the legacy stack in:

  ```
  aws-sdk-*/rustls -> aws-smithy-runtime/tls-rustls
                   -> aws-smithy-runtime/connector-hyper-0-14-x
                   -> aws-smithy-http-client/hyper-014
                   -> hyper 0.14 + h2 0.3.x + rustls 0.21 + rustls-webpki 0.101.7
  ```

  `h2-0-3` is an *optional* dependency of `aws-smithy-http-client` gated behind
  `hyper-014`, so declining that feature removes the vulnerable crates from the
  graph rather than suppressing findings against them. `aws-sdk-dynamodb`,
  `aws-sdk-ssm` and `aws-sdk-secretsmanager` are now declared
  `default-features = false` with `default-https-client` and `rt-tokio` — their
  default set is `["rustls", "default-https-client", "rt-tokio"]`, so this drops
  the legacy connector and nothing else.

  `aws-config` is deliberately left on its defaults. They are
  `["default-https-client", "rt-tokio", "credentials-process", "sso"]` with no
  `rustls`, so it never contributed to the problem — and turning them off would
  have quietly removed AWS SSO and `credential_process` credential resolution.

  This became possible only once `vti-secrets` 0.3.3 arrived (in 0.15.0), which
  declares its own `aws-config` / `aws-sdk-secretsmanager` the same way. Before
  that it re-enabled `rustls` transitively no matter what this workspace asked
  for, which is why the equivalent change was abandoned earlier.

  The graph now holds exactly one copy of each: `hyper` 1.11.1, `h2` 0.4.19,
  `rustls` 0.23.44, `rustls-webpki` 0.103.15. `cargo audit` and `cargo deny
  check advisories` are both clean with **no** ignore list — verified by
  emptying it rather than by reasoning about it.

  Removed as stale in the same pass: `RUSTSEC-2022-0040` (`owning_ref`) and
  `RUSTSEC-2023-0071` (`rsa`), neither of which is in the graph at all, and
  `RUSTSEC-2024-0373` (`quinn-proto`), which is fixed in the 0.11.17 we resolve.

### Fixed

- Two dead-code findings in `trust-registry/bin/setup_trust_registry.rs` that
  made `cargo check --all-targets` fail under the pipeline's `-D warnings`: an
  unused `TransportFlags` import (referenced only in prose comments) and the
  outer `profile_config` binding, whose `None` was never read because each
  branch that reads it assigns it first. The binding now lives in the two
  branches that use it.

## [0.15.0] – 2026‑09‑08

### Changed

- **Trust Tasks 0.9 → 0.18.6, `affinidi-tdk` 0.8 → 0.12, `vta-sdk` 0.25 → 0.34,
  and the rest of the stack with them** (`affinidi-messaging-sdk` 0.22.0,
  `-mediator` 0.22.3, `-test-mediator` 0.2.51 → 0.5.2, `vti-secrets` 0.1 →
  0.3.3, `vti-common` 0.18.0), plus every other dependency to its latest
  published line.

  This catches the repo up with the rest of the ecosystem: the
  `verifiable-trust-infrastructure` workspace — where `vtc-service`, our main
  consumer, lives — is already on `trust-tasks-rs` 0.18.6 and `affinidi-tdk`
  0.12.

  The whole family has to move together. `affinidi-tdk` 0.12 requires
  `affinidi-messaging-sdk` ^0.22, and `vti-secrets` 0.3.3 is built on `vta-sdk`
  0.28+; leaving either behind puts two copies of `trust-tasks-rs` (and of
  `vta-sdk`) in the graph. `cargo tree -d` lists none of `trust-tasks-rs`,
  `trust-tasks-capability-client`, `vta-sdk`, `vti-common` or `affinidi-tdk` in
  either the shipped or the dev graph.

  **The wire contract is unchanged.** Every Type URI here is still
  `registry/*/0.1`, the `registry/*` payload field sets are identical between
  0.9 and 0.18 (checked field by field, not assumed), and the emitted
  `trust-task-error` is still 0.5. One schema detail did tighten inside 0.1:
  the advisory `message` on the recognition / authorization / record responses
  now carries `maxLength: 1024`.

### Fixed

- **Response payloads are built through the spec builders.** `trust-tasks-rs`
  0.18 made the generated `registry/*` requests and responses
  `#[non_exhaustive]` and gave the advisory `message` its own validated
  `ResponseMessage` type. `trust_tasks::router` and `trql-client` now assemble
  those payloads with `Payload::builder()` / `Response::builder()`, and a
  message that would exceed the new 1024-character ceiling is dropped rather
  than failing the query — it is human-readable detail, and nothing decides on
  it.

- **The DIDComm integration test is off the deprecated `Protocols` handle.**
  `affinidi-messaging-sdk` 0.22 deprecated `Protocols` in favour of the ATM
  accessors, and moved mediator account administration onto Trust Tasks. The
  test now calls `atm.trust_ping()` and sets its access-list mode with one
  `atm.trust_tasks().account_update()` instead of the
  `account_get` → `MediatorACLSet` → `acls_set` round trip.

### Security

- **`RUSTSEC-2026-0258` (h2 unbounded empty DATA frames) is ignored, with a
  reason.** The vulnerable `h2` 0.3.27 arrives transitively through
  `aws-smithy-http-client`'s `hyper` 0.14 path; the advisory is a server-side
  DoS in an `h2` this service only ever drives as a client, and there is no fix
  available until the AWS SDK moves off `hyper` 0.14. Recorded in `deny.toml`,
  `audit.toml` and the pipeline's `auditIgnore` list alongside the existing
  AWS-SDK `rustls-webpki` entries. It is not introduced by this change — `h2`
  0.3.27 is in `main`'s lockfile too.

---

## [0.14.0] – 2026‑08‑17

### Changed

- **Trust Tasks 0.6 → 0.9, `vta-sdk` 0.23 → 0.25, and the messaging stack with
  them** (`affinidi-messaging-sdk` 0.19.8, `-mediator` 0.18.19, `-test-mediator`
  0.2.51, `vti-common` 0.12.1).

  **No source changed.** Three breaking framework releases sit in the gap and
  none of them reaches this repo:

  - **0.7.0** made `StandardCode` `#[non_exhaustive]`. Nothing here matches on
    it. It is also the last time a new framework error code will break a
    downstream `match`.
  - **0.8.0** added `StandardCode::Cancelled` and the `trust-task-control/0.1`
    payloads. Additive in Rust, because of the attribute above.
  - **0.9.0** gave `consume_inbound` a required `PayloadPolicy` argument
    (SPEC.md §7.2 item 2) and replaced `ValidatedPayload::SCHEMA_JSON` with
    `Payload::PAYLOAD_SCHEMA`. This repo calls neither — it has no
    `consume_inbound` call site and used no `SCHEMA_JSON`.

  The whole `trust-tasks-*` family has to move together: `trust-tasks-rs`'s core
  types cross the public API of `-https` / `-didcomm` / `-proof` / `-tsp`, so a
  graph mixing majors does not type-check.

  `vta-sdk` moves two minors in the same change deliberately. It is not
  cosmetic: `vta-sdk` 0.23.2 is built on `trust-tasks-rs` 0.6, so pinning the
  framework to 0.9 without moving the SDK would put two copies of
  `trust-tasks-rs` in the graph — which fails as a handful of `E0308`s naming
  two identical-looking types, pointing at a call site rather than at the
  lockfile that caused it.

  Verified with `cargo tree -d -e normal,build` **and** `-e normal,build,dev`:
  neither lists `trust-tasks-rs`, `trust-tasks-capability-client`, `vta-sdk`,
  `vti-common` or `affinidi-tdk`.

- **The spec versions this registry speaks are unchanged, and were checked
  rather than assumed.** Every Trust Task URI here is `registry/*/0.1`
  (`authorization`, `did/rotate`, `recognition`, `record/put`, `record/query`)
  plus the `binding/didcomm/0.1` envelope, and `0.1` remains the only published
  version of each. A library bump does not move which specification version a
  service speaks — the generated `v0_1` / `v0_2` / `v0_3` modules coexist — so
  the two are independent decisions and this release makes only the first.

## [0.13.0] – 2026‑08‑14

### Added

- **The registry now checks, at startup, whether the DID document it publishes
  matches what it can actually serve** — and says so, per transport.

  `TransportFlags::validate` already refuses `ENABLE_TSP=true` on a build without
  the `tsp` feature, but that guards the document this process *builds* and
  serves at `/.well-known/did.json`. It cannot guard the document peers resolve:
  a `did:webvh` log is published by the VTA / DID-hosting service at provisioning
  time and never revisited, so the two can disagree indefinitely — and
  `ENABLE_TSP` defaults to `false`.

  That gap cost a live deployment days. `#tsp` was published at provisioning,
  the service ran with `ENABLE_TSP` unset, and every TSP frame was dropped
  unread. Peers read the document, correctly chose the highest-preference
  transport it advertised, sent, and waited; the VTC reported
  `registry_status=degraded` with a 60-second timeout and no way to tell that the
  registry was answering on a different protocol. Both ends behaved exactly as
  designed and the deployment was still broken.

  On boot the registry now resolves its own DID over the network — the published
  view, not the local mirror — and reports each disagreement:

  - advertised but unservable → `ERROR`, naming both remedies (rebuild with the
    feature and set the flag, or drop the service entry).
  - servable but unadvertised → `INFO`. Normal mid-rollout.

  It is **advisory and never fails startup**. Unknown is not the same as bad: a
  resolver blip must not stop a registry from answering DIDComm. `vtc-service`
  draws the same line — it refuses to boot only on the *local* document it
  controls, and treats the resolved view as advisory.

  Matching is on the service **`type`**, never the `#id` fragment, which is an
  arbitrary label (`#tsp` here, `#tsp-transport` upstream, `#vta-didcomm` from an
  older template). `type` is also read as either a string or an array, because
  both occur — the reference mediator publishes `["DIDCommMessaging"]` while this
  registry writes a bare string, and a reader handling only one shape sees no
  services at all on the other.

## [0.12.0] – 2026‑08‑14

### Changed

- **Adopts the Trust Tasks framework 0.6 libraries** (`trust-tasks-rs` 0.6.1,
  `-proof` / `-https` / `-tsp` / `-didcomm` 0.6.0), up from 0.3. Three breaking
  releases sit in between and none of them changes this repo's source:
  - **0.4.0** made digest-carrying payload members the generated
    `DigestMultibase` newtype rather than `String`.
  - **0.5.0** added an optional `ceremony` member to the `TrustTask<P>`
    envelope, recording that a document is one step of a Trust Ceremony. It
    breaks struct-literal construction and exhaustive destructuring only; this
    repo builds documents through `TrustTask::for_payload` / `respond_with` and
    `reject_with_recipient`, so nothing here constructs one by literal.
  - **0.6.0** narrowed `DigestMultibase` to the two multibase headers W3C
    Controlled Identifiers 1.0 §2.4 normatively requires — `z` (base58btc) and
    `u` (base64url-no-pad) — and enforces each alphabet rather than assuming it.

  That last one is **visible to consumers**: a digest a client previously got
  away with (base32, base16, base64pad, or a `z`-prefixed string that was never
  valid base58) is now rejected at parse. The wire format is unchanged for
  conforming values. A registry whose purpose is interoperability should not
  accept digests a conforming verifier may be unable to read, so this is the
  intended direction — but it is why this is a minor and not a patch.

- Tracks `affinidi-messaging-sdk` 0.19.7, `affinidi-messaging-mediator` 0.18.17
  and `affinidi-messaging-test-mediator` 0.2.50. 0.19.7 carries two inbound-stream
  fixes that matter to this service (affinidi/affinidi-tdk-rs#708): a torn-down
  profile no longer spins its inbound poll at 2Hz forever, and an inbound TSP
  frame that cannot be unpacked is now deleted from the mediator instead of
  being redelivered on every reconnect and restart.

- **Moves `vta-sdk` 0.21 → 0.23**, which is what keeps the graph to one copy of
  everything. Taking `trust-tasks-rs` 0.6 alone left **two** copies of it — 0.6.1
  directly, and 0.4.1 behind the published `vti-common` — and taking the newer
  `vti-common` on its own added a **second `vta-sdk`** (0.21.21 beside 0.23.1)
  rather than failing, because a caret requirement lets Cargo satisfy both by
  duplicating.
  
  Neither duplicate broke the build here, since no `trust-tasks` or `vta-sdk`
  type crosses the `vti-common` boundary in this repo — which is exactly what
  makes the shape dangerous: it is invisible until the first call that does, and
  then it surfaces as an `E0308` between two identically-named types. Moving the
  pins together resolves both. The graph now carries one `trust-tasks-rs`
  (0.6.1) and one `vta-sdk` (0.23.2).

## [0.11.0] – 2026‑08‑09

### Fixed

- **`trust-registry` 0.10.0 does not build from crates.io with `--features tsp`.**
  The `tsp` feature turns on `affinidi-messaging-sdk/tsp` through a direct
  `^0.18` dependency that exists solely to set that flag, while `affinidi-tdk`
  0.8.5 moved to `affinidi-messaging-sdk` `^0.19`. A Cargo feature unifies only
  within one semver-compatible copy, so the graph carried two SDKs and the flag
  landed on the one tdk does *not* re-export — `atm.tsp()` and
  `send_delivery_request_frames` were missing from the `ATM` the listener
  actually holds. The direct dependency now tracks `^0.19`, and the requirement
  that it move in lockstep with tdk's is stated at the declaration.

### Changed

- **Adopts the Trust Tasks framework 0.3 libraries** (`trust-tasks-rs`,
  `-proof`, `-https`, `-didcomm`, `-tsp` all 0.3.0). Two changes are visible on
  the wire, both from the binding crates rather than this repo:
  - error responses are emitted as `trust-task-error/0.3` (carrying the new
    optional `inResponseTo`), not `0.2`. A consumer asserting the exact Type URI
    needs updating; per SPEC §5.2 forward-minor compatibility a `0.2` consumer
    SHOULD accept it. `trql-client` matches on the slug, so it is unaffected.
  - a DIDComm response now sets `thid` from the request document's `threadId`
    (falling back to its `id`), so it continues the request's DIDComm thread
    instead of starting a new one.

- **`registry/did/rotate` uses the VTA's canonical rotate-keys task.**
  `vta-sdk` 0.21 deprecates `rotate_did_webvh_keys` — it rides the legacy
  DIDComm protocol message, which has no TSP dispatcher — in favour of
  `rotate_did_webvh_keys_by_did`, which keys on the DID itself. Rotation no
  longer reads `TR_VTA_CONTEXT_ID` or derives an SCID; the `did:webvh` check is
  kept so a wrong DID fails locally rather than as a VTA protocol error.
  `TR_VTA_CONTEXT_ID` is still required by the `vta` startup path.

- Remaining dependency moves: `vta-sdk` 0.19 → 0.21, `base64` 0.22 → 0.23,
  `tower-http` 0.6 → 0.7, `serial_test` 3 → 4, plus a full `cargo update`.

## [0.10.0] – 2026‑07‑29

### Changed

- **The record CRUD collapses to `registry/record/put` + `registry/record/query`**
  (affinidi/affinidi-trust-registry-rs#120, clean cutover — pre-production, no
  dual-accept). `put` is create-or-replace at the record's four-part key, with
  an optional `expectedExisting` assertion recovering strict create-only /
  update-only semantics (the `vault/upsert` precedent); `query` is an exact
  fetch when all four key parts are supplied (notFound on a miss) and a
  filtered, cursor-paginated enumeration otherwise — closing the pagination gap
  `record/list` conceded. The four superseded Trust Task URIs are **removed**
  and no longer routed:
  - `https://trusttasks.org/spec/registry/record/create/0.1`
  - `https://trusttasks.org/spec/registry/record/update/0.1`
  - `https://trusttasks.org/spec/registry/record/read/0.1`
  - `https://trusttasks.org/spec/registry/record/list/0.1`

  `registry/record/delete`, `registry/recognition` and `registry/authorization`
  are unchanged (the TRQP pair deliberately stays split, mirroring TRQP v2.0's
  two endpoints).

- **`registry/did/rotate/0.1` now has a published spec** in the Trust Tasks
  registry (it was previously a code-only wire contract); the local payload
  types are unchanged and match it.

## [0.9.0] – 2026‑07‑25

### Added

- **The Trust Registry can be embedded in a host application.** `TrustRegistry`
  (via `TrustRegistry::builder`) assembles a registry that binds no socket,
  reads no environment, installs no tracing subscriber and never calls
  `process::exit`. A host mounts `registry.router()` into its own axum app —
  deliberately with no CORS layer and no `/health`, both of which belong to the
  host — or skips HTTP entirely and feeds documents to
  `registry.task_handler()`. See the "Embedding the Trust Registry" section of
  the README and `examples/embedded_axum.rs`, which is a complete host
  application.

  Injectable: the repository, capability definitions, the capability-state
  store, the message-id dedup store, the proof verifier, the DIDComm source and
  the shutdown token. Each falls back to what the standalone service uses.

- **`DidCommSource` decides who owns the mediator websocket.** The mediator
  permits one per DID, so a host that already holds the registry's connection
  can now lend it (`SharedAtm`) or keep the receive loop and route documents in
  itself (`HostDriven`, with `TrustRegistry::route_didcomm_envelope`). Default
  is `Managed` — the registry opens its own, as before.

- **`TrustRegistryConfig::embedded(data_dir)` and `DidcommConfig::disabled()`**
  for building configuration programmatically.

### Changed

- **Optional backends are behind features, all default-on.** New `storage-csv`,
  `storage-ddb`, `storage-redis`, `loaders-aws` and `standalone` features join
  the existing `storage-fjall`, so an embedded registry can build with
  `default-features = false` and skip the AWS SDKs, Redis, `serde_dynamo`,
  `dotenvy`, `crossterm` and `vti-secrets` (~750 crates to ~620). Standalone
  builds are unchanged.

- **`vti-secrets` is optional, behind the `secrets-*` features.** It is a
  workspace member of `verifiable-trust-infrastructure`, so a VTC embedding the
  registry would otherwise carry both its own path copy and a crates.io copy of
  it (and of `vti-common` beneath it). `vta` and `dev-tools` now imply
  `secrets-config`, since both genuinely need a secret store.

- **`didwebvh-rs` 0.1 → 0.6**, matching the rest of the ecosystem and removing
  the last duplicate `affinidi-did-common` / `affinidi-data-integrity` chain
  from the graph. `setup_did_web_tr` is now `async`, because 0.6 made
  `create_log_entry` async.

- **One shared apply path across every transport.** The
  `validate_basic` → write-ACL → proof-verification → dispatch sequence, and
  the `authorize_write` that was copy-pasted between the DIDComm and TSP
  bindings, now live once in `trust_tasks::handler::TaskHandler`. Three
  behaviour changes follow:
  - `registry/did/rotate` now works over TSP; it was previously intercepted
    only in the DIDComm binding and came back `UnsupportedType` over TSP.
  - An unauthenticated caller is denied every write on the ACL, rather than
    relying on the read-only dispatcher registering no write types. Anonymous
    writes over HTTP now return `PermissionDenied` instead of
    `UnsupportedType`.
  - The Data-Integrity verifier is built once in `serve()` and shared, instead
    of separately inside the listener.

- **`TR_CAPABILITY_STATE` moved onto `ServerConfig`.** `serve()` no longer reads
  it from the environment, so an embedded registry's capability-state location
  is not decided by the host's environment. Unset keeps the previous default.
  `configs` is now the only module in the crate that reads environment
  variables.

- **`vta-sdk` updated to 0.19**, along with the `affinidi-tdk` chain and
  `vti-secrets`, so the graph carries a single `vta-sdk` node. Required for any
  host in the `verifiable-trust-infrastructure` workspace, which patches
  `vta-sdk` to a local 0.19.

---

## [0.8.1] – 2026‑07‑24

### Fixed

- **Secret-store env configuration now covers every backend field.**
  `secrets_config_from_env()` previously mapped only four `vault_*` fields, so
  selecting the HashiCorp Vault backend from the environment left
  `vault_auth_method` at its `kubernetes` default with no way to supply the
  required `vault_k8s_role` — the backend failed to initialise the moment
  `TR_SECRETS_VAULT_ADDR` was set. Token auth was likewise unreachable (the
  token was read but the auth method could not be switched).

  - **Impact:** the Vault backend (`secrets-vault`) is now usable from the
    environment for all three auth methods (`kubernetes`, `token`, `approle`).
  - Newly mapped: `TR_SECRETS_VAULT_AUTH_METHOD`, `TR_SECRETS_VAULT_K8S_ROLE`,
    `TR_SECRETS_VAULT_K8S_MOUNT`, `TR_SECRETS_VAULT_K8S_JWT_PATH`,
    `TR_SECRETS_VAULT_KV_MOUNT`, `TR_SECRETS_VAULT_SECRET_KEY`,
    `TR_SECRETS_VAULT_APPROLE_ROLE_ID`, `TR_SECRETS_VAULT_APPROLE_SECRET_ID`,
    `TR_SECRETS_VAULT_APPROLE_MOUNT`, `TR_SECRETS_VAULT_SKIP_VERIFY`, and
    `TR_SECRETS_K8S_SECRET_KEY`.
  - The canonical `VAULT_ADDR` / `VAULT_NAMESPACE` / `VAULT_TOKEN` /
    `VAULT_SKIP_VERIFY` names are now honoured (taking precedence over the
    `TR_SECRETS_VAULT_*` spelling), matching `vta-service`.

### Documentation

- Expanded the README "Secret-store backends" section into a full per-backend
  setup reference (activating variable, defaults, priority order, in-cluster
  Vault example) and added a matching commented block to `.env.example`.

## [0.6.0] – 2026‑02‑18

### Changed

- Updated record key structure for consistent key construction across storage adapters.
  - **New key format:** `TR#{authority}#{action}#{resource}#{entity}`
  - Aligns with a single‑table design (PK/SK pattern) for DynamoDB and Redis.

  - **Impact:**  
    Affects **DynamoDB and Redis** deployments only.  
    Records stored using the previous key format remain in the database, but TRQP lookups will return **"Record not found"** because the application now generates keys using the updated structure.  
    File‑based (CSV) storage is **not affected**, as the change does not alter how CSV data is stored.

  - **Required Action:**  
    - Export existing records from DynamoDB or Redis.  
    - Re-import the exported data.  
      - During re‑import, the system will **automatically generate new keys** using the updated format — no manual key reconstruction is required.

---

## [0.5.0] – 2026‑02‑18

### Changed

- Updated Rust version requirement from 1.88.0 to 1.90.0.
- Aligned record type serialisation across storage adapters:
  - `assertion` → `authorization`
  - `Authorization` → `authorization`

  - **Impact:**  
    Affects **CSV file-based storage** only.  
    Records using old identifiers (`assertion`, `Authorization`) will not match queries expecting the new standardised type (`authorization`).  
    Schema and API behaviour remain unchanged.  
    DynamoDB and Redis storage **are not affected**, as they already use the corrected type mapping.

  - **Required Action:**  
    - Update existing CSV records to replace `assertion` and `Authorization` with `authorization`.  
    - Review and update code paths that rely on matching the old type names (filters, lookups, assertions, UI labels).  
    - Update tests that compare record types as string values.

### Updated Dependencies

- affinidi-tdk: 0.3 → 0.4  
- aws-sdk-dynamodb: 1.100 → 1.104  
- aws-sdk-ssm: 1.100 → 1.103  
- aws-sdk-secretsmanager: 1.95 → 1.99  
- redis: 1.0.2 → 1.0.3  

---

## [0.4.0] – 2026‑02‑05

### Added

- Graceful shutdown for background tasks using `CancellationToken`.  
- `did:web` support with AWS SSM and Secrets Manager integration.  
- Error handling improvements using `thiserror` (`unwrap_used` and `expect_used` lints enforced workspace‑wide).  
- TRQL and TRQP client crates.  
- DynamoDB, Redis, and file‑based (CSV) storage backends.  
- Unit and integration tests for DIDComm and HTTP servers.

### Changed

- Merged `didcomm-server` and `http-server` into unified `trust-registry` crate.  
- Migrated to full Result propagation pattern (removed `.unwrap()` calls).  
- Workspace restructured into four members: `test-client`, `trust-registry`, `trql-client`, `trqp`.

### Fixed

- `bytes` vulnerability.  
- Resource leaks on shutdown.  
- Redundant message processing in DIDComm server.

### Updated Dependencies

- affinidi-tdk: 0.2.4 → 0.3  
- axum: 0.8.1 → 0.8.7  
- axum-server: 0.7 → 0.8  
- tokio: 1.47 → 1.48  
- aws-sdk-dynamodb: 1.47 → 1.100  
- aws-sdk-ssm: 1.47 → 1.100  
- aws-sdk-secretsmanager: 1.47 → 1.95  
- redis: 0.27 → 1.0.2  
- serde: 1.0.136 → 1.0.228  

---

## [0.1.0] – 2025‑10‑13

### Added

- Initial workspace setup with HTTP server foundation.  
- Core dependencies:  
  - axum 0.8.1  
  - tokio 1.47  
  - tracing  
  - serde  
  - chrono  
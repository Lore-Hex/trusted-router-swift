# Changelog

## 0.10.1

- `messages` and `responses` wait up to an hour for their answer. They gave up after a
  minute, the limit of a `URLSession`, though the gateway allows an answer an hour, and
  nothing of it arrives before it is complete. The limit is for each attempt. A `timeout`
  in `PerCallOptions` counts as before, and so does a `timeoutIntervalForRequest` of your
  session that is not the system's 60 seconds. Every other call keeps its limit;
  `chatCompletions` and `fusion` read a stream, so a long answer never needed more there.
  The new `TrustedRouterConstants.defaultAnswerTimeout` is the hour.

## 0.10.0

- End-to-end encrypted batches, as `client.batches`. `create` checks the gateway's
  sealing key, encrypts each request on your machine, and keeps the job in a job file
  before it sends the batch. A failed check leaves no job file and no body. `open`,
  `refresh`, `wait` and `results` follow the job and open its signed answers, `verify`
  checks saved ones, and `create(jobFile:)` sends the stored bytes again when the outcome
  of a create is not known. The job file works with the Python, JavaScript and Go clients
  too.
- By default, each request of a sealed batch goes to a confidential provider. A request's
  body can allow others: the README says how, and what stays visible.
- With a `pool`, an encrypted batch is an order in TrustedRouter's Pool, at your price
  and on confidential providers only.
- Encrypted batches need CryptoKit. On Linux such a call ends with
  `SealedCryptoUnavailableError` before anything is read or sent. The package still has
  no dependencies: it checks the custody list's Sigstore signature itself.
- This version makes X25519 keys only, reads complete results only, and has no call to
  delete a batch.
- `createUnsealed` and `retrieveUnsealed` use the plain batch API, on every platform.
- The library builds for tvOS and watchOS now. `TrustedRouterOAuth`, which signs a person
  in through a browser sheet, is left out on these two, since they have none. The other
  OAuth calls are there.

## 0.9.2

- The README says that this SDK has no calls for batches, and that the Python,
  JavaScript and Go SDKs create and read encrypted ones. Its install example names
  the current version. The code is the same as in 0.9.1.

## 0.9.1

- Support the `verified` privacy floor with data collection denied. The existing `confidential` spelling remains available.

## 0.9.0 — 2026-09-20

- Receipt verification now fails closed: every verification requires a
  caller-pinned canonical HTTPS issuer, and request plus response bindings are
  required by default. `requireBindings: false` is the explicit
  signature-only or partial-binding escape hatch. Missing traffic bindings and
  issuer failures have dedicated typed errors.

- Offline signed inference receipt verification: `verifyReceipt` accepts a
  compact or flattened JWS and fails closed with typed errors — structure
  (duplicate JSON members rejected), header, Ed25519 signature via CryptoKit
  `Curve25519.Signing` (macOS 10.15+/iOS 13+; Linux builds compile behind
  `canImport(CryptoKit)`), `rv`/`iat`, nonce, tee-verified claims, and both
  captured-stream hash domains. `ReceiptCapture` preserves exact wire bytes
  from a streaming response. The enclave-generated parity fixtures ship as
  SwiftPM resources and are byte-identical across all six SDKs.
- Receipt-key attestation binding mode: compact receipts verify fully when
  the caller supplies the attestation document pinned by `att_sha256`; the
  live-gateway path is unchanged.
- `CompanyAffiliation` on `OAuthIdentity` and `UserInfo` (optional,
  backwards-compatible arrays; exact verified-email-domain match semantics).
- The User-Agent and beacon identity report the Swift runtime (`swift/6.0`)
  instead of the host OS or a hard-coded `swift/5.9.0`, derived from one
  compiler-version cascade; the JWKS fetch and regional health probes now
  carry the SDK User-Agent.
- Boundary audit: force unwraps, casts, and tries on decoded JSON, storage,
  environment, and user input are gone (the two that remain are SDK-owned
  invariants). OAuth models are explicit `Codable` types that decode only the
  consumed fields (`key` required; `userId`, `identity`, `data` optional) and
  retain every unknown producer field in `additionalFields`; `UserInfo.sub`
  is optional because legacy ownerless keys report a null subject. Response
  header reads are case-insensitive.
- Consumer DX: every public declaration carries DocC comments; all README
  examples compile; `LICENSE` (Apache-2.0) and `package-metadata.json` for
  Swift Package Registry publishing are added; a library-only release source
  archive is built in CI.
- Internal: SwiftLint strict with custom boundary rules, a shared cross-SDK
  auth wire fixture, and fails-without-fix mutation gates in the macOS CI
  job.

## 0.8.0 — 2026-08-22

- Added the `/v1/client-events` beacon channel (client telemetry contract v1
  §4, §5, §6.2–§6.4), completing the telemetry work begun in 0.7.0. A beacon
  reporter batches sampled request events and exact per-minute counters and
  posts them on its own `URLSession` — never the caller's and never the
  inference transport. Buffers are bounded and drop the oldest success first;
  counter keys fold (error class, then endpoint, then an existing key) rather
  than growing without limit; batches are trimmed to the byte cap. The
  server's response governs the client: a volume-reducing policy is honoured,
  400/401/403/404/410 disables the reporter for the process, 413 drops the
  batch, and backoff runs 60s to 10min honouring `Retry-After`. New
  sample-rate option (default 0.01) and a bounded final flush on shutdown.
  The reporter's worker waits on a cancellable continuation rather than
  parking a cooperative thread.
- The opt-out precedence from 0.7.0 governs both channels unchanged, prompt
  and completion content is never recorded, and telemetry can never fail a
  request.

All notable changes to this SDK are documented here. Format roughly follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning is
[Semantic Versioning](https://semver.org/).

## 0.7.0 — 2026-08-21

### Added
- Content-free client reliability telemetry, contract v1 header and beacon
  (client-telemetry contract v1): every inference-plane attempt carries an
  `x-tr-client` header describing the attempt index, the previous attempt's
  outcome/class/host/timing, streaming, and failover use. A bounded,
  out-of-engine reporter also sends sampled diagnostics and exact minute
  counters to `/v1/client-events` from its own single-shot `URLSession`.
  Configured with `TrustedRouterOptions.telemetry` and
  `telemetrySampleRate`, honouring the documented
  `TRUSTEDROUTER_TELEMETRY` > `DO_NOT_TRACK` precedence, defaulting on only
  for known TrustedRouter hosts. Control-plane calls are never recorded.
  The contract owner's 2026-08-21 decision supersedes the earlier
  Python-first rollout ordering and ships beacons in every SDK now.
- `x-tr-client` is SDK-reserved: a caller-supplied value is stripped from
  every header layer the SDK merges, and because a header set in an injected
  session's `URLSessionConfiguration.httpAdditionalHeaders` is merged by the
  URL loading system after the request leaves the SDK — where it cannot be
  stripped — constructing a `TrustedRouter` with such a session now throws
  rather than letting the value ride requests the SDK did not describe. Only
  this one field name is rejected; any other session default header is
  untouched. To turn telemetry off use `TrustedRouterOptions.telemetry`,
  `TRUSTEDROUTER_TELEMETRY=0`, or `DO_NOT_TRACK=1`.
- Alias-domain failover: when the default API host stops answering, requests
  fail over to `api.allyrouter.com` and `api.uptimerouter.com` — exact aliases
  of `api.trustedrouter.com` on separate domains and separate DNS providers,
  resolving to the same attested enclaves. They sit at the tail of the
  candidate list, so a healthy deployment never uses them, and they are
  appended only for the default API host — a custom base URL is never
  rewritten. Clients with an injected `URLSession`, and a regional health race
  that no region wins, previously collapsed to a single host (exactly when
  failover was needed) and now keep the primary-plus-aliases list. Documented
  in the README. (#6, #7)
- The gateway's `x-should-retry` response header is honoured: a 5xx it labels
  non-retryable stays on its host (the inference already ran once; re-sending
  it would pay the upstream provider again and could return a different
  answer), and a labelled-retryable 4xx is retried. `retry-after-ms` is parsed
  and wins over `retry-after`. (#8)
- `SECURITY.md` (private vulnerability reporting, acknowledged within 72
  hours) and `CODEOWNERS`.

### Changed
- **Visible change:** the User-Agent now matches the contract §3.1 grammar
  (`trusted-router-swift/SEMVER runtime/ver`, for example
  `trusted-router-swift/0.7.0 macos/14.6.1` where 0.6.1 sent
  `trusted-router-swift/0.6.1 (macOS 14.6)`): the old parenthesised suffix
  fell outside the grammar the enclave parses, so the runtime information was
  silently dropped server-side.
- `regionalFailover: false` now means "stay on one host": transport errors
  and failoverable statuses are still retried, in place, instead of the flag
  disabling retries altogether. (#8)
- One transport engine: the three hand-copied retry/failover loops were
  replaced by a single `withTransportRetries` loop (the only candidate-advance
  and sleep site), and the sources moved into layered directories inside the
  same SwiftPM target. Public API, module name, and import paths are
  unchanged. The streaming byte wrapper is now lazy, so retried attempts drop
  their payloads without leaking reader tasks. (#9)

### Fixed
- SSE parsing and typed/dictionary/text adapters are now pull-driven instead
  of feeding unbounded `AsyncThrowingStream` continuation queues. Frames are
  capped at 1 MiB. Darwin uses live `URLSession.AsyncBytes`; Linux's
  `FoundationNetworking` limitation is explicit: it buffers the response
  before the SDK performs demand-driven replay.
- URLSession redirects and HTTP authentication follow-ups are blocked. SDK
  sends use a configuration clone without the caller's ambient session
  delegate or credential store, and the per-task delegate cancels non-TLS
  challenges. TLS server-trust evaluation still uses Foundation's default
  handler; a blocked 401/407 is restored to the normal SDK status classifier
  without becoming a retryable cancellation error. The clone retains protocol
  classes, proxies, cache/timeouts, benign headers, and cookies, but deliberately
  does not retain delegate-based private-CA, pinning, mTLS, or auth behavior.
- Public status, attestation, trust-release, JWKS, and regional-health requests
  now receive a final credential-header scrub in addition to their isolated
  cookie and credential stores. Authorization, proxy authorization, cookies,
  API keys, workspace/idempotency fields, and `x-tr-client` are withheld while
  benign tracing defaults remain.
- Header layers now merge case-insensitively, so an override like
  `User-Agent` or `Authorization` supplied in a different casing than the
  SDK's lowercase keys deterministically wins by layer precedence
  (built-ins < client defaults < per-call headers < extra headers <
  computed) instead of depending on dictionary iteration order against
  `URLRequest`'s case-insensitive header store. Layers apply in sorted key
  order, so even two case-variants inside one dictionary resolve
  deterministically. A caller-supplied authorization header in any casing
  still suppresses the API-key-derived one.
- `Retry-After` is bounded at 60 seconds, matching the other SDKs. Swift's
  `Double("inf")` parses to `.infinity` and `UInt64(Double)` traps on it, so a
  single `Retry-After: inf` response header terminated the process — on iOS,
  an app crash driven by a response header. The backoff exponent is clamped
  too, closing a trap that needed no header at all. (#10)
- An attestation policy that pins no image identity is refused. Both image
  checks short-circuited on an empty accepted list, and building a policy from
  a degraded trust release produced exactly that: a populated
  `GatewayAttestation` whose image digest was the workload's own self-declared
  value. The policy builder and the verifier now both fail closed. (#11)

## 0.6.1 — 2026-08-08

### Fixed
- Accept the published attestation rollout signing-key pins while preserving
  verification of the prior production pins during rotation.

## 0.6.0 — 2026-08-01

### Changed
- Default inference base URL is now `https://api.trustedrouter.com/v1`.
- Regional failover now re-requests the apex global load balancer; per-region
  inference hostnames were removed.
- Added `TrustedRouterConstants.defaultControlBaseURL` and the
  `TrustedRouterOptions.controlBaseURL` override for control-plane routes.
- Routed catalog, provider/region, credits, activity, auth/OAuth, billing,
  and broadcast-destination calls to the control plane while keeping chat,
  messages, responses, embeddings, input-token estimation, and attestation on
  the inference plane.

## 0.4.0 — 2026-05-10

### Added
- Strongly-typed `ChatMessage` with `.user(_:)` / `.assistant(_:)` /
  `.system(_:)` / `.tool(callId:content:)` conveniences.
- `[ChatMessage]` overloads for `chatCompletions(...)` and
  `chatCompletionsChunks(...)`, so call sites don't have to drop down to
  `[[String: Any]]` for typed conversations.
- Streaming endpoints now drain the response body when the HTTP status is
  ≥ 400 and surface it through the regular `TrustedRouterError`
  classifier — the server's actual message reaches the caller instead of
  a generic "Error in stream response".
- `DER` namespace: extracted PKCS#1 RSAPublicKey assembly out of
  `Attestation.swift` into its own file with unit tests. The signature
  verification path is unchanged on the wire.
- User-Agent now reports the host OS and version
  (e.g. `trusted-router-swift/0.4.0 (macOS 26.4)`).
- Comprehensive test suite: 6 tests → **67 tests** (55 new in this
  release, 6 added in 0.3.3). Coverage now includes
  every status-code classification path, retry-after honoring, retry
  exhaustion, every Codable model (snake_case ↔ camelCase), every SSE
  parser frame-boundary form (LF-LF and CRLF-CRLF), the multi-byte UTF-8
  byte-split-boundary regression (fixed in 0.3.2), the `[DONE]` sentinel,
  DER encoding edge cases (leading-zero strip, high-bit padding,
  short/long-form length), and a real JWT signed-then-verified round-trip
  plus a tampered-signature rejection test.

### Changed
- `TrustedRouterConstants` is now an `enum` (uninstantiable namespace)
  rather than a `struct`.
- Trailing-slash stripping in the constructor uses a clearer loop instead
  of a no-op regex.
- DocC comments added to all top-level public types.

### Fixed
- Nothing functional in this release; 0.3.2 fixed the UTF-8 byte-drop and
  the missing-RSA-verify gaps.

## 0.3.3 — earlier

### Added
- More endpoint coverage in `TrustedRouterEndpointTests` (providers,
  credits, billing, broadcast destinations); `nonisolated(unsafe)`
  annotations on the mock-protocol storage; `SimpleAsyncBytes` helper.

## 0.3.2

### Fixed
- SSE parser dropped multi-byte UTF-8 characters that crossed network-
  buffer boundaries; switched to byte-buffered framing with decode at
  frame boundary.
- `verifyGatewayAttestation` now actually verifies the JWT signature via
  `SecKeyVerifySignature` with a hand-rolled PKCS#1 DER assembly from
  the JWK's n/e parameters.

## 0.3.1

### Changed
- Typed `Decodable` response models replaced `[String: Any]` returns.
- `iterSseEvents` got a generic typed variant.

## 0.3.0

### Added
- Initial implementation: endpoints, streaming, attestation scaffold,
  Confidential Space JWT support.

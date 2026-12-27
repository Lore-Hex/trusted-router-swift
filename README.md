# trusted-router-swift

Swift SDK for [TrustedRouter](https://trustedrouter.com).

This is a pure Swift, zero-dependency client SDK for the TrustedRouter gateway. It provides the same interface, error handling, SSE streaming, and GCP Confidential Space JWT verification as the Python and Javascript SDKs.

## Installation

Add this to your `Package.swift` dependencies:

```swift
// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MyApp",
    platforms: [.macOS(.v13)],
    dependencies: [
        .package(url: "https://github.com/Lore-Hex/trusted-router-swift.git", from: "0.10.1")
    ],
    targets: [
        .executableTarget(name: "MyApp", dependencies: [
            .product(name: "TrustedRouter", package: "trusted-router-swift")
        ])
    ]
)
```

Requires Swift 5.9 or newer; Apple deployment minimums are macOS 13, iOS 16,
tvOS 16, and watchOS 9. Linux uses FoundationNetworking. No third-party runtime
dependencies or CLI are installed.

Git dependencies fetch the repository, including development files. For a clean
release source archive, maintainers run `python3 scripts/build-artifact.py /tmp/TrustedRouter.zip`.
Extract it and use `.package(path: "/path/to/TrustedRouter")` for a local dependency.
The archive contains the library sources, manifest, README, Apache 2.0 license,
and `package-metadata.json` only. The latter includes Swift registry metadata
plus homepage, documentation, SPDX license, and discovery keyword extensions.
CI verifies this archive and compiles an external consumer against it.

[Documentation](https://github.com/Lore-Hex/trusted-router-swift/blob/main/README.md) ·
[Repository](https://github.com/Lore-Hex/trusted-router-swift) ·
[Homepage](https://trustedrouter.com)

## Usage

```swift
import TrustedRouter

let client = try TrustedRouter(options: .init(apiKey: "your-api-key"))

// Typed catalog calls
let models = try await client.models()                    // DataList<ModelInfo>
print(models.data.map(\.id))

// Typed chat with the ChatMessage convenience constructors
let answer = try await client.chatCompletions(messages: [
    .system("Reply with one word."),
    .user("Hello?"),
])
print(answer.choices.first?.message.content ?? "")

// SSE streaming, typed chunks
let stream = try await client.chatCompletionsChunks(messages: [
    .user("Tell me a joke."),
])
for try await chunk in stream {
    if let delta = chunk.choices.first?.delta?.content {
        print(delta, terminator: "")
    }
}
```

By default, inference routes use `https://api.trustedrouter.com/v1`.
Metadata, account, OAuth, billing, activity, provider, region, credit, and
broadcast-destination routes use the control plane at
`https://trustedrouter.com/v1`. Override inference routing with `baseUrl`, and
override control routing with `controlBaseURL`. On its first inference request,
the default client probes the published US Central, US East, and Europe
gateways in parallel, pins the lowest-latency healthy region, and preserves the
same idempotency key when failing over to another region. Reuse one client to
retain region affinity and `URLSession` pooling, reuse DNS results, and improve
prompt-cache locality. Set `regionalAffinity: false` to keep using only the global apex. A
custom `baseUrl` is never probed or rewritten; a custom `URLSession` defaults
affinity off unless `regionalAffinity: true` is explicit.

### Client reliability telemetry

For known TrustedRouter inference and control hosts, content-free reliability
telemetry defaults on. Each inference attempt carries the bounded
`x-tr-client` header, and a background reporter sends sampled request outcomes
plus exact per-minute counters to the control plane. The reporter has its own
single-shot `URLSession`; it never uses an injected session or the inference
retry/failover engine. Set `telemetrySampleRate` to tune otherwise healthy
single-attempt sampling (failures, retries/failover, and calls over 30 seconds
remain at 100%). Call `close()` or `shutdown()` for a final flush bounded to two
seconds. From an async task, prefer `await shutdown()` so the cooperative
executor thread is not occupied by the synchronous bounded wait.

Set `telemetry: false`, `TRUSTEDROUTER_TELEMETRY=0`, or `DO_NOT_TRACK=1` to
disable both channels. `TRUSTEDROUTER_TELEMETRY_DEBUG=1` echoes each
content-free batch JSON to stderr before delivery.

### Fusion

Fan a request across a panel of models and let a judge model pick or synthesize
one answer. `fusion(...)` returns the same `ChatCompletion` as `chatCompletions`.
`fusionFreedomPanel` / `fusionFreedomFallbackJudges` are the recommended
most-permissive configuration.

```swift
import TrustedRouter

let client = try TrustedRouter(options: .init(apiKey: "your-api-key"))
let answer = try await client.fusion(
    messages: [.user("explain how mRNA vaccines work")],
    analysisModels: TrustedRouterConstants.fusionFreedomPanel,   // the panel
    judgeModel: "z-ai/glm-5.1",                                  // judge / synthesis model
    selectionStrategy: "first_non_refusal",                      // or synthesize / synthesize_non_refusals / first_success
    fallbackJudges: TrustedRouterConstants.fusionFreedomFallbackJudges  // tried in order if a judge refuses/fails
)
print(answer.choices.first?.message.content ?? "")
```

Or build the spec with `TrustedRouter.fusionTool(...)` and attach it to any chat
call. `preset: "quality"` or `"budget"` selects a built-in panel.

### Privacy and orchestration primitives

Use `ProviderPreferences` when privacy or US provider jurisdiction must be a
hard requirement, including with an explicit model. Use
`TrustedRouterConstants.euModel` for the EU-focused routing pool:

```swift
import TrustedRouter

let client = try TrustedRouter(options: .init(apiKey: "your-api-key"))
let response = try await client.chatCompletions(
    model: "z-ai/glm-5.2",
    messages: [.user("Review this contract.")],
    provider: .confidential
)
```

Stable constants cover ZDR, E2E/confidential, EU, US, Socrates, Prometheus,
Zeus, and Athena. Custom orchestration uses the same five atomic builders as
the other SDKs: `fusionTool`, `advisorTool`, `selectorTool`, `mapReduceTool`,
and `subagentTool`.

## Encrypted batches

`client.batches` sends many requests as one job, for the gateway's four batch
endpoints: `/v1/chat/completions`, `/v1/responses`, `/v1/messages` and
`/v1/embeddings`. The first three also take [sealed Pool orders](#sealed-pool-orders).
A batch is **sealed** unless you ask for an unsealed one.

Sealed batches are end-to-end encrypted. The library encrypts each request on your
machine. The gateway's attested enclave sends it, encrypted, to a confidential
provider, and each answer comes back encrypted to a key that only you hold.

While the gateway does not take sealed batches from your account, the first attempt of
a new `create` ends with `SealedBatchesNotTakenError`. If the body may have been sent
before (by an earlier attempt, say, or as a stored body), the same answer settles
nothing, and the error is `SealedCreateUncertainError` (below).

Every batch says how it is protected, in its `sealed` field:

- `sealed: true`: each request is encrypted on your machine to the gateway's
  sealing key. The checks below establish that when the key's attestation token
  was minted, an enclave running an image on the signed custody list held the
  key's private half. Each answer comes back signed by the key's epoch and
  encrypted to a result key: one that the library makes on your machine, or one
  that you pass in as `resultKey` and keep elsewhere. Its public half goes to the
  gateway in the batch's header; its private half is never sent.
- `sealed: false`: an unsealed batch, encrypted at rest using the cloud key
  service. Its answers are not sealed to you.
- `provider_native: true`: an unsealed batch that was uploaded to a model provider
  as a file to get the provider's batch price. Never set on a sealed batch.

**Who holds the sealing key.** Its private half exists only inside attested gateway
enclaves, and one enclave hands it only to another whose image is on the custody
list. So nobody, the operator included, can read a sealed batch without first
publishing a gateway release that does it. If every enclave that holds the key stops,
the key is gone, and a batch that has not finished cannot be (`outcome` `.keyLost`,
below).

**By default, each sealed request goes to a confidential provider.** It runs the model
on verified hardware and keeps nothing. The
[model list](https://trustedrouter.com/models?filter=confidential) shows which models
have one. If none of them can run a request's model, that request's answer is an error,
and nothing is charged for it. For now, Privatemode gets no sealed request, and NEAR AI
gets none for GLM 5.3 Flash.

To allow other providers, set `provider.min_privacy` in the request's body:
`"provider": ["min_privacy": "zdr"]` allows any that keeps nothing, and `"open"` in its
place allows any at all. If a request goes to a provider that is not confidential, that
provider sees the request and its answer, and TrustedRouter may be able to see them
through its account with that provider. An embeddings request may set no other provider
preference, and a sealed Pool order takes none.

**What stays visible.** The gateway's operator sees what prices and routes the
requests, as with any other call: the API key that owns the batch, the endpoint, the
number of requests and their sizes, the timing, and for each request its model and
fallback models, its service tier, the names of the parameters that it uses, its kinds
of input (text or images, say), its routing wishes, the provider that was chosen, and
the estimated and counted tokens.

Sealed batches need Apple's CryptoKit, so they work on macOS, iOS, tvOS and watchOS. On
Linux a sealed call throws `SealedCryptoUnavailableError` before it reads or sends
anything. There is nothing else to install: the library checks the Sigstore signature
of the custody list itself.

```swift
import TrustedRouter

let client = try TrustedRouter(options: .init(apiKey: "your-api-key"))
let job = try await client.batches.create(
    endpoint: "/v1/chat/completions",
    model: "meta-llama/llama-3.3-70b-instruct",
    requests: [
        BatchRequest(customId: "a", body: ["messages": [["role": "user", "content": "hi"]]])
    ],
    jobFile: "orders-2026-12.sealed.json"        // the job is kept here
)
try await job.wait(timeout: 26 * 3600)           // up to 25 hours for the job, and time to poll
for try await result in job.results() {          // verified and opened, in request order
    if let response = result.response { print(result.customId ?? "", response) }
    if let error = result.error { print(result.customId ?? "", error) }
}

// Later, in another process:
let again = try await client.batches.open("orders-2026-12.sealed.json")
print(try await again.refresh().status ?? "")
```

**The job file is the job.** `create` writes it, and the sealed body beside it
(`orders-2026-12.sealed.body`), before it sends the batch. For a result key that
the library made, it holds the key's private seed in the clear: whoever has the
file can read the answers, and without it nobody can. Keep it where your secrets
live; the library never prints the seed and never puts it in an error. For a key
that you pass in as `resultKey`, the job file keeps only its name and public half.
Both files are made with mode 0600, for their owner. The Python, JavaScript and Go
clients use the same file, so a job with an X25519 result key, as every job made here
has, can be handed from one client to another.

An interrupted write or a failed cleanup can leave temporary files in the job's
folder, even if the job file never got its name. When you clear the seed, look for
every file like `.orders-2026-12.sealed.json.<hex>.tmp`: each can hold all that the
job file holds, the seed too.

**In an app, choose the folder.** A relative path starts in the folder that the
process is in when the call begins, and an iOS app's is one that it cannot write to.
A backup of the device holds the job file too, and the seed with it. To leave job
files out of backups, keep them in a folder of their own and mark that folder: a mark
on the file itself is lost when the library puts a newer one in its place.

```swift
import Foundation

var folder = URL.applicationSupportDirectory.appending(path: "sealed-batches")
try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
var values = URLResourceValues()
values.isExcludedFromBackup = true
try folder.setResourceValues(values)
let jobFile = folder.appending(path: "orders-2026-12.sealed.json").path
print(jobFile)
```

The system takes that mark as guidance, not as a promise. And what is in no backup is
gone with the device: without the job file nobody can open the answers. The private
half of a `resultKey` that you keep elsewhere is in neither file.

Let one program at a time work on a job file. Each change is made to what the file
says at that moment, but nothing locks the file: what another program saves at the
same time can be lost.

Before it sends the batch, `create` syncs the folder of the files to its disk. If
that fails, the call does not send the batch (`folder_not_synced`). The anonymous
requests for the sealing key and its evidence can have gone out by then. Once the
batch has been sent, a folder that cannot be synced ends no call. A crash could then
bring back the earlier job file, which says less and nothing that is wrong. Where the
system has no such sync, `create` goes on.

On a file system with neither hard links nor a rename that replaces nothing, a
`create` that is broken off while it puts the files in place can leave an empty file
at one of the two names. A call that is given an empty job file says so
(`job_file_empty`), whether or not there is a body beside it. A job that is open
already, and finds its file empty, says `job_file_invalid`. An empty body without a
job file is noticed by a new `create`; to the other calls there is no job file
(`job_file_missing`). What an empty file means only you can know. If a new batch was
being made at that name when its process ended, and nothing else has touched the file,
nothing of that batch was sent, and both names can go. If the file may ever have held a
job (a copy that broke off, a disk that was full, a name used before), keep both files
and look for a copy first.

What each call checks before it returns anything:

- `create` returns the job once the job file says `accepted`: something that the
  key's epoch signed for the batch has verified (its receipt, as a rule).
- `refresh()` of a running job checks the receipt in the answer, and
  `receiptVerified` says whether it verified. `status` and `requestCounts` are as the
  gateway says them: they are not signed, and nothing checks them. Once the job has
  ended, the signed final summary alone is checked, and `status` is the summary's.
  Use `summary.count`, `summary.completed` and `summary.failed` for verified counts.
- `wait(timeout:)` refreshes while the job runs, and gives the status of the final
  summary that verified. Like `refresh()` it does not say whether the set of answers
  is complete.
- `results()` gives nothing until the summary and the whole set of answers have
  passed their checks; each answer is opened as it is given.
- `verify(_:)` makes those checks, without the network, on the answer to a read
  that you saved as it came.

A create is sent again, the same bytes, while its outcome is not known and another
attempt fits in `timeout` seconds: 300 for a create and 60 for a read unless you say
otherwise. That is so after no answer, a `429`, a `5xx`, a `200` or `202` without a
receipt that verifies, and some `409` answers: one with a body over 4,096 bytes, one
without an error code that the library can read, one with the code
`sealing_key_unknown`, and one with the code `sealing_key_expired` in which no refusal
verifies. Any other `409` ends the create. After a refusal that verifies, the library
first looks for the batch by its ID, since an earlier attempt may have got through.
`timeout` neither stops the first attempt nor cuts short one under way.

The library never seals the same requests a second time by itself. If the outcome
stays unknown, `SealedCreateUncertainError` says that **the batch may exist**, and the
library removes neither file.

If the task is cancelled while a call waits (for the gateway, a pause or your own
`resultKey`), the call ends at once with `CancellationError`, and the library sends
nothing more for it. (An update of the Sigstore root that is under way goes on, since
all calls share it.) A call that has what it needs by then still returns it. A batch
whose create had gone out may exist all the same.

Cancelling does not interrupt the recording of an acceptance that was verified. When
that write fails, cancelled or not, the call ends with the system's error and the job
file keeps its earlier state. Keep the files then, and once the folder can be written
again, call `refresh()` or `create(jobFile:)`. Once the acceptance is recorded, the
stored body is removed if it can be. An error there can be a `POSIXError` too, and
the same two calls go on from it.

If a batch may exist,

- `create(jobFile:)` sends the stored body again, or looks for the batch if that body
  is gone,
- `refresh()` of the opened job looks for the batch, or
- `create(…, replaces: "the old job file")` seals the requests again, knowing
  that a second batch may then run and be charged beside the first.

Every attempt of a create goes with the client's `apiKey`, which the batch belongs to.
A key that only a `URLSession` of yours adds is not used (`api_key_missing`). What a
sealed call asks of the gateway goes to the client's own `baseUrl`, without the retries,
the regional failover and the telemetry of the other calls: the library has to know
each time that a create was sent.

What goes wrong with a batch has an error of a family of its own, `SealedBatchError`,
with a `reason` that is stable: `SealingKeyError` (nothing was sealed),
`SealedCreateError` and its kinds, `SealedBatchReadError` and `SealedCheckError`. A job
file or a body that cannot be read is a `SealedJobFileError`. Keep both files then: it
may only be the access rights. A `POSIXError` is what the system says when it cannot
write a file, or cannot find the folder of a new one. What your own `resultKey` throws
comes as it is.

An answer of the gateway that nothing signs is not quoted: an error has its status, and
its code if the library knows that. A request that is not valid is named by the detail
that the gateway signed and sealed to you, if that verifies and opens
(`SealedRequestRejectedError`). Its message can quote your request, so log `reason`
alone.

**Save finished results before the deadline.** A finished batch is served for 28
days from `endedAt` in the signed summary, and a Pool order for 25. After that a read
ends with `SealedBatchReadError` whose `outcome` is `.expired`, and once storage has
removed the batch, `.notFound`. If it is `.keyLost`, keep the job file private and
contact support with the batch ID to ask for a refund.

Before it seals, a new `create` checks the sealing key, in six steps:

1. The answer to `GET /sealing-key`. The library asks for it uncompressed, and takes
   at most 1 MiB of what `URLSession` hands over. An answer that comes compressed all
   the same is unpacked by `URLSession`, and there is no limit of its own on the
   compressed bytes.
2. Its attestation token: Google's signature, the issuer, the audience, its times,
   and the claims of a production Confidential Space.
3. The token's binding of the exact bytes of the key document.
4. A custody list from `trust.trustedrouter.com` or its mirror
   `trust.quill.lorehex.co`. At least one host's list must verify against that same
   host's Sigstore bundle, and the newest one that does and is within its times is
   used. After a newer list an older one is refused, for the life of the process.
5. The image that the token names is on that list.
6. The epoch's seal window, with a minute to spare.

Right before the encapsulation the clock is read again and every rule that time can
change is applied once more, and again right after it. If that decision fails, the
key is fetched and checked once more, except when two lists of one time differ:
another look may show only one of them. When a check fails, `create` throws
`SealingKeyError` with its `step` and `reason`: nothing is sealed, no batch is sent, and
neither file is published. An empty temporary file can stay when it cannot be removed.
At step 6 `no_preferred_epoch` means that the gateway offers no key to seal to just now,
so try again later.

Google's key set and the lists are fetched in a session of the library's own, which
takes no proxy and holds no credential. The system's trust store judges the hosts'
certificates, so an authority that you or an administrator added there counts. The
library updates the Sigstore root from `tuf-repo-cdn.sigstore.dev`, at the first check
and then at the first one after 12 hours, or after 10 minutes when an update failed.
Until one succeeds, the root that ships with the library is used. An updated root is
kept in memory only.

Encrypted batches have these limits in this client:

- **Apple platforms only**, as above.
- **X25519 only.** The answers and requests have no protection against a later
  quantum computer. The Python and Go clients can also use the X-Wing suite. A job
  file of theirs that holds the private seed of an X-Wing result key cannot be
  opened here at all, not even for the job's state (`SealedCryptoUnavailableError`):
  read such a job with the client that made it. Where that key is kept elsewhere,
  the job can be followed and verified here, but its answers cannot be opened.
- **No orchestration models**, such as Fusion or an advisor
  (`sealed_model_unavailable`). A request whose body asks for one, or for web
  search, fails and is not charged. In a Pool order, `create` refuses the batch.
- **Complete results only**, and no deletion by the owner. A read brings the whole
  set of answers, which is held in memory while it is checked and opened.
- **50,000 requests and 10 MiB** in one batch at most. The 10 MiB are the sealed
  body's, which is about 7.5 MiB of requests.
- **256 objects and lists in one another** at most, empty ones too, in a request with
  its `custom_id` and in all JSON that is read. An answer of the gateway can have up to
  4 million values and an opened one 16 million, where an object counts as 21, a list as
  3 and a member's name as 2. An opened answer beyond that has no `response`, `error` or
  `customId`, and its `plaintext` is there all the same.
- **1,024 characters** at most in a number that the library itself has to check, in the
  signed summary, say. The numbers in a `response` have no such limit.

Unsealed batches use the plain batch API, and need none of this. They work on Linux
too:

```swift
import TrustedRouter

let client = try TrustedRouter(options: .init(apiKey: "your-api-key"))
let batch = try await client.batches.createUnsealed(
    endpoint: "/v1/chat/completions",
    model: "meta-llama/llama-3.3-70b-instruct",
    requests: [
        BatchRequest(customId: "a", body: ["messages": [["role": "user", "content": "hi"]]])
    ]
)
if case .string(let id)? = batch["id"] {
    print(try await client.batches.retrieveUnsealed(id))
}
```

The library sends an unsealed create once, and adds no idempotency key. If the call
ends without the batch's `id`, the batch may have been made all the same, so do not
simply send it again. That can be after no answer, after one that cannot be read, or
after a successful one without a text, which gives an empty dictionary.

### Sealed Pool orders

With a `pool`, a sealed batch is an end-to-end encrypted order in TrustedRouter's
Pool: it waits for capacity at your price, and runs on confidential providers only. The
[Pool page](https://trustedrouter.com/docs/pool#sealed-pool) has all the terms, and
says what a Pool batch may contain. For a request that it may not contain, `create`
refuses the whole batch. If the signed detail can be opened, that is a
`SealedRequestRejectedError` with the request's `index`. A result key that you keep
elsewhere has to be passed again for that when a stored body is sent.

```swift
import TrustedRouter

let client = try TrustedRouter(options: .init(apiKey: "your-api-key"))
let job = try await client.batches.create(
    endpoint: "/v1/chat/completions",            // or /v1/responses, or /v1/messages
    model: "professional",                       // the grade: advanced, professional or efficient
    requests: [
        BatchRequest(customId: "a", body: [
            "messages": [["role": "user", "content": "hi"]], "max_tokens": 512
        ])
    ],
    jobFile: "summary.sealed.json",
    pool: BatchPool(maxPrice: "85%", finishWithin: "4h", onDeadline: "cancel")
)
// The order runs for at most 4 + 25 hours.
let ended = try await job.wait(timeout: 30 * 3600)
print(ended.status ?? "", ended.summary?.usage.costMicrodollars ?? 0)
for try await result in job.results() {          // each has a response or an error
    if let response = result.response { print(result.customId ?? "", response) }
    if let error = result.error { print(result.customId ?? "", error) }
}
```

For now the gateway takes these terms. The library sends them as you give them:

- `maxPrice` is a percentage from `"0.01%"` to `"10000%"`.
- `finishWithin` is from 60 seconds to three days (`"90s"` or `"3d"`, say), and not
  `"instant"`. It counts from when the order is placed, which can be up to an hour
  after the create.
- `onDeadline` has to be given, as `"cancel"`. Left out, it means `"spot"`, which a
  sealed order cannot have. At the deadline the gateway asks for the order to be
  cancelled, and nothing runs at the ordinary price. What was matched before the order
  closed can still run and be charged.
- `minPrivacy` is `"confidential"`, or left out.

A `pool` of `nil` is the same as none, and the batch is then no Pool order. Terms
without a valid form (an empty text, say) end `create` with `SealedFormatError` before
anything is sealed or sent; `createUnsealed` sends its terms as you give them, for the
gateway to judge. A term that the gateway does not take ends `create` with
`SealedCreateError`, whose `param` names it (`pool.on_deadline`, say). The terms are part
of what was sealed: to change one, create a new batch with a new job file.

When the error's `reason` is `sealed_pool_unavailable` and its `param` is `pool`, the
gateway instance that answered takes no sealed Pool orders from your account now. If the
job file already has an acceptance, `create` gives the job instead. If the library knows
that the body may have been sent before, the error is a `SealedCreateUncertainError`: the
earlier sending may have been accepted, so `refresh()` the job first, once no other call
is working on its job file. (When `reason` is `bad_request`, `pool` is about the form of
the block.)

The results come at the end, all together. With an active API key, and unless the
sealing key or an answer was lost or the time for reading is over, `wait(timeout:)` gives
the status whichever way the order ends, and `results()` has a signed answer for every
request:

- `completed`: every request has its answer, which can still be an error.
- `expired`: when the job was ended, at least one request had no kept answer. Each of
  these gets the error `batch_item_not_run`. A request that was never matched is not
  charged. In rare cases a request ran and was charged, and its answer was lost: a
  charge can then be given back (below).
- `failed`: the gateway recorded a refusal, and every request gets the code of that
  refusal: `pool_insufficient_balance` if it was for too little credit,
  `key_window_limit_exceeded` if it was for a daily, weekly or monthly limit of the key,
  `key_limit_exceeded` if it was for the key's total limit. `create` checks none of
  these. The daily, weekly and monthly limits are checked before the total one, so you
  get their code even if the hold (below) is above what is left of both. If the gateway
  first records that the time to place the order is over (one hour from the create, or
  `finishWithin` if that is shorter), the job ends as `expired`. None of this costs
  anything.

An order runs for at most `finishWithin` and 25 hours, counted from the create. The
summary normally comes right after the order's end, and later if the gateway was
interrupted. When `wait(timeout:)` runs out of time, call it again on the same job.

To try again, seal only the requests that you still need, as a new batch with a new
job file. What was charged already can be charged again.

The worst case at your `maxPrice` is held from your credits when the order is
placed. You are charged for the tokens that ran, at the price of the round that ran
them, and the rest of the hold is released when the order is final. Disabling the
API key does not cancel an order, but `refresh()`, `wait(timeout:)` and `results()` can
then fail.

What stays visible to TrustedRouter is as for every sealed batch (above). Besides
that, the exchange, which matches the orders, sees the grade, your `maxPrice` and
`finishWithin`, and for each request the length of its body in bytes and its output
cap. It never sees the requests. For now, Privatemode gets none.

Save the results early. Reading ends 25 days after `endedAt`, and `endedAt` can lie
before you could first read them.

Within a year after the create, the workspace's owner can ask support to give a charge
back as credit, which comes once the order is final. If a request that was charged has
an error as its answer, send the batch ID and the `index` of every request whose answer
is an error. Pool does not charge each request by itself, so the amount is agreed with
you. If the results could not be read in the time for reading, because the sealing key
was lost, an answer is gone for good, or the results came only when that time was over,
the batch ID is enough, and the whole charge is given back. One read that broke off does
not show that an answer is gone. Never send the job file, a key or any content.

## Features

- **Asynchronous**: Built fully on modern Swift Concurrency (`async/await`, `Task`).
- **Streaming**: Pull-based SSE parsing with a 1 MiB frame cap. Apple platforms
  use live `URLSession.AsyncBytes` with end-to-end backpressure. On Linux,
  `FoundationNetworking` first buffers the complete HTTP response with
  `data(for:)`; the SDK then replays those bytes on demand without a second
  eager queue. Linux therefore preserves parser bounds and API compatibility,
  but does **not** provide bounded-memory live network streaming.
- **Encrypted batches**: End-to-end encrypted batches and Pool orders on Apple
  platforms, and unsealed batches on every platform.
- **Attestation Verification**: Verifies the Confidential Space JWT using `CryptoKit`/`Security`.
- **Inference receipt verification**: Verifies compact and flattened v1 JWS
  receipts against a caller-pinned HTTPS issuer and, by default, exact
  request/response bytes; also checks strict SSE hash domains, nonce/time
  bounds, upstream windows, and embedded GCP key commitments. Ed25519 uses
  `CryptoKit.Curve25519.Signing` (available on macOS 10.15+ and iOS 13+; the
  package's currently declared deployment targets are higher).
- **Pure Swift**: No 3rd party dependencies. Operates seamlessly on macOS, iOS, tvOS, watchOS, and Linux with `FoundationNetworking`.
- **Retries**: Implements transparent exponential backoff on `429` responses and regional failover for `502`/`503`/`504` or transport errors.
- **Timeouts**: `messages` and `responses` are not streamed, and the gateway allows an
  answer an hour, so each attempt may wait an hour. Other calls may wait as long as your
  session's `timeoutIntervalForRequest`, by default a minute, for the next bytes; those of
  encrypted batches have limits of their own. A `timeout` in `PerCallOptions` sets the
  limit of one call. A session's `timeoutIntervalForRequest` holds for `messages` and
  `responses` too, unless it is the system's 60 seconds, which count as not set.
- **Transport isolation**: An injected `URLSession` contributes its
  configuration (protocol handlers, proxy/cache/timeout/header/cookie policy),
  but SDK sends use a private clone without its delegate or credential store.
  This prevents ambient HTTP-auth follow-ups; TLS server trust still uses
  Foundation's default handling. Delegate-based private-CA trust, certificate
  pinning, mTLS/client-certificate selection, and authentication customization
  are therefore intentionally not inherited by SDK requests.

## Receipt verification

Receipt verification requires the expected signed issuer and both traffic
bindings by default, so a valid signature cannot be mistaken for proof about
different traffic:

```swift
import Foundation
import TrustedRouter

func verifyCapturedReceipt(
    receiptJWS: String, serializedRequest: Data, responseBytes: Data, requestNonce: String
) async throws {
    let claims = try await verifyReceipt(
        receiptJWS,
        expectedIssuer: "https://api.trustedrouter.com",
        options: ReceiptVerificationOptions(
            requestBody: serializedRequest,
            responseBody: responseBytes,
            expectedNonce: requestNonce
        )
    )
    print(claims)
}
```

For deliberate signature-only inspection, pass `requireBindings: false`.
For compact receipts whose pinned attestation document is unavailable,
separately pass `requireAttestation: false`; both escape hatches must be
explicit.

### Receipt attestation documents

Compact receipts pin, but do not embed, their GCP key-binding attestation.
Pass the exact document bytes in `ReceiptVerificationOptions(attestation:)`;
the verifier first checks them against the receipt's `att_sha256` claim and
then verifies the Confidential Space chain and durable signing-key commitment.

`/receipt-attestation` serves a **per-instance** document. Behind a load
balancer, callers may initially reach a different instance than the one that
signed the compact receipt. Retry the fetch until the document's SHA-256
matches `att_sha256`, then pass those exact bytes to `verifyReceipt`.

## Domain failover

The regional gateways all live under one name on one DNS provider, and the
domain sits above every cloud behind it. A zone that stops answering, a
registrar lock, or a resolver handing out a stale record takes the API down no
matter how many regions are healthy.

`TrustedRouterConstants.aliasAPIBaseURLs` — `api.allyrouter.com` and
`api.uptimerouter.com` — are exact aliases of the primary, on separate domains
served by separate DNS providers, resolving to the same attested enclaves. They
sit at the end of the candidate list, after the regional gateways, so a healthy
deployment never touches them. They are deliberately left out of the health
race: they resolve to the same enclaves, so racing them would move healthy
traffic off the primary on a coin flip. Nothing to configure; it is on by
default, including when you inject your own `URLSession`.

Failover changes host only on connection failures and on `502`, `503`, or
`504`. A `500` means a server received and processed the request. You are not
charged twice for it — authorization is idempotent per `Idempotency-Key` and
settlement happens once — but the work would run a second time, so the answer
could differ and TrustedRouter pays the provider again. A 500 is retried on the
same host.

Aliases are used only for the default `baseUrl`. A custom one — a private
deployment, a test server, a regional pin — is never rewritten. Pass
`regionalFailover: false` to keep every attempt on a single host.

## Sign in with TrustedRouter

`OAuthIdentity` and `UserInfo` expose optional `companyAffiliations` arrays of
`CompanyAffiliation`. Each includes the company, funding organization, domain,
optional founding year, and source evidence. These are exact verified-email
domain matches to company directories, not employment verification or investor
endorsement. Missing claims and null founding years are normal.

Let users "bring their own TrustedRouter account" via the OAuth **PKCE** flow,
which mints a user-scoped key so LLM calls are billed to *that user's* credits.
On iOS/macOS, `TrustedRouterOAuth().authenticate(...)` runs the whole flow in an
`ASWebAuthenticationSession`: it generates PKCE + `state`, opens the system
browser, validates the redirect, and returns the delegated key + identity.

```swift
import TrustedRouter

#if canImport(AuthenticationServices)
let oauth = TrustedRouterOAuth(keyLabel: "My App", limit: "5")
let token = try await oauth.authenticate(
    callbackURL: "myapp://oauth-callback")          // your registered custom scheme
let key = token.key                                 // sk-tr-v1-… ; token.identity = {sub, email, …}

let who = try await fetchUserInfo(apiKey: key)      // verified identity
#endif
```

`AuthenticationServices` isn't available on Linux, so for cross-platform GUI
apps (e.g. Lore games on QuillUI) compose the pure pieces that build on every
platform: generate `PKCEChallenge.generate()` + `randomOAuthState()`, open
`oauthAuthorizeURL(callbackURL:codeChallenge:state:…)` in the system browser
(use a loopback `callback_url` like `http://localhost:3000/callback`), then call
`exchangeOAuthKey(code:codeVerifier:)` and `fetchUserInfo(apiKey:)`.

Full flow, endpoints, and security notes:
[Sign in with TrustedRouter](https://github.com/Lore-Hex/quill-router/blob/main/docs/sign-in-with-trustedrouter.md).

## License

Apache 2.0

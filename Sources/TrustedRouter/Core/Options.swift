import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// L7 data — configuration and option-lifting types. Wire schemas here are
// pinned by the cross-SDK parity tests and must not change.

/// JSON-serializable provider routing, privacy, and pricing preferences.
public struct ProviderPreferences {
    /// Wire representation of the provider preferences.
    public let value: [String: Any]

    /// Creates a `ProviderPreferences` with the supplied values.
    public init(
        order: [String]? = nil,
        only: [String]? = nil,
        ignore: [String]? = nil,
        sort: String? = nil,
        allowFallbacks: Bool? = nil,
        requireParameters: Bool? = nil,
        dataCollection: String? = nil,
        minimumPrivacy: String? = nil,
        jurisdiction: String? = nil,
        usage: String? = nil,
        quantizations: [String]? = nil,
        maxPrice: [String: Any]? = nil
    ) {
        var result: [String: Any] = [:]
        if let order { result["order"] = order }
        if let only { result["only"] = only }
        if let ignore { result["ignore"] = ignore }
        if let sort { result["sort"] = sort }
        if let allowFallbacks { result["allow_fallbacks"] = allowFallbacks }
        if let requireParameters { result["require_parameters"] = requireParameters }
        if let dataCollection { result["data_collection"] = dataCollection }
        if let minimumPrivacy { result["min_privacy"] = minimumPrivacy }
        if let jurisdiction { result["jurisdiction"] = jurisdiction }
        if let usage { result["usage"] = usage }
        if let quantizations { result["quantizations"] = quantizations }
        if let maxPrice { result["max_price"] = maxPrice }
        value = result
    }

    /// Requires zero data retention and disallows data collection.
    public static var zeroDataRetention: ProviderPreferences {
        ProviderPreferences(dataCollection: "deny", minimumPrivacy: "zdr")
    }

    /// Requires verified inference and disallows data collection.
    public static var verified: ProviderPreferences {
        ProviderPreferences(dataCollection: "deny", minimumPrivacy: "verified")
    }

    /// Requires confidential processing and disallows data collection.
    public static var confidential: ProviderPreferences {
        ProviderPreferences(dataCollection: "deny", minimumPrivacy: "confidential")
    }

    /// Restricts routing to US provider jurisdiction.
    public static var unitedStates: ProviderPreferences {
        ProviderPreferences(jurisdiction: "us")
    }

}

/// Lift `ProviderPreferences` into a request body without clobbering caller
/// params. Shared by every endpoint that accepts a `provider:` argument.
func bodyWithProvider(
    _ params: [String: Any],
    provider: ProviderPreferences?
) -> [String: Any] {
    var body = params
    if let provider {
        body["provider"] = provider.value
    }
    return body
}

/// Configuration for a `TrustedRouter` client. Construct with `init(...)`,
/// passing only the fields you want to override.
///
/// Use `baseUrl` to override inference routing and `controlBaseURL` to
/// override metadata/account/OAuth routes separately. `maxRetries` applies to
/// 429 responses and, when `regionalFailover` is enabled, 502/503/504
/// responses and transport errors.
public struct TrustedRouterOptions {
    /// Bearer API key used to authenticate requests.
    public var apiKey: String?
    /// Base URL for inference requests.
    public var baseUrl: String?
    /// Base URL for catalog and account requests.
    public var controlBaseURL: String?
    /// Session whose configuration supplies the request transport policy.
    public var urlSession: URLSession
    /// Default HTTP headers applied to requests.
    public var headers: [String: String]
    /// Workspace identifier used to scope the request.
    public var workspaceId: String?
    /// Maximum number of retries after the initial attempt.
    public var maxRetries: Int
    /// Retry eligible inference failures across the ranked regional gateways.
    public var regionalFailover: Bool
    /// Content-free client reliability telemetry (the per-attempt
    /// `x-tr-client` header). Nil applies the documented precedence:
    /// `TRUSTEDROUTER_TELEMETRY` > `DO_NOT_TRACK` > default on only for the
    /// known TrustedRouter inference and control hosts. Custom base URLs
    /// never send the header regardless of this setting.
    public var telemetry: Bool?
    /// Sampling rate for otherwise healthy, single-attempt requests in the
    /// client-events beacon. Failures, retried/failover requests, and calls
    /// slower than 30 seconds are always sampled. Values are clamped to 0...1.
    public var telemetrySampleRate: Double
    /// Nil enables affinity for URLSession.shared and disables it for an
    /// injected session. Set explicitly to override that safe default.
    public var regionalAffinity: Bool?
    /// Timeout in seconds for each regional health probe.
    public var regionProbeTimeout: TimeInterval

    /// Creates a `TrustedRouterOptions` with the supplied values.
    public init(
        apiKey: String? = nil,
        baseUrl: String? = nil,
        controlBaseURL: String? = nil,
        urlSession: URLSession = .shared,
        headers: [String: String] = [:],
        workspaceId: String? = nil,
        maxRetries: Int = 2,
        regionalFailover: Bool = true,
        telemetry: Bool? = nil,
        telemetrySampleRate: Double = 0.01,
        regionalAffinity: Bool? = nil,
        regionProbeTimeout: TimeInterval = TrustedRouterConstants.defaultRegionProbeTimeout
    ) {
        self.apiKey = apiKey
        self.baseUrl = baseUrl
        self.controlBaseURL = controlBaseURL
        self.urlSession = urlSession
        self.headers = headers
        self.workspaceId = workspaceId
        self.maxRetries = maxRetries
        self.regionalFailover = regionalFailover
        self.telemetry = telemetry
        self.telemetrySampleRate = telemetrySampleRate
        self.regionalAffinity = regionalAffinity
        self.regionProbeTimeout = regionProbeTimeout
    }

    // Deterministic beacon seams used only by @testable contract tests. The
    // production path leaves these nil and TelemetryReporter creates its own
    // ephemeral URLSession and clocks.
    var telemetryURLSession: URLSession?
    var telemetryClock: (@Sendable () -> Double)?
    var telemetryWallClock: (@Sendable () -> Double)?
    var telemetryRandom: (@Sendable () -> Double)?
    var telemetryFlushSeconds: Double = ClientTelemetry.telemetryFlushSeconds
}

/// Per-call overrides on top of a `TrustedRouter` client's defaults. Useful
/// for one-off API-key override, custom headers, an idempotency key, or a
/// short per-request timeout.
///
/// `apiKey`, `workspaceId`, and `idempotencyKey` are credential values the SDK
/// attaches as headers, so they are subject to credential scoping (see
/// Transport/CredentialScope.swift): on a request whose absolute URL resolves
/// to an origin outside the configured and well-known TrustedRouter API and
/// control hosts, they are withheld rather than sent. To authenticate to
/// another host deliberately, either construct a client whose `baseUrl` /
/// `controlBaseURL` is that host, or pass the header yourself in
/// `extraHeaders` — an explicitly named header is never withheld.
public struct PerCallOptions {
    /// Bearer API key used to authenticate requests.
    public var apiKey: String?
    /// Additional HTTP headers for this call.
    public var extraHeaders: [String: String]?
    /// Workspace identifier used to scope the request.
    public var workspaceId: String?
    /// Stable key used to deduplicate retried requests.
    public var idempotencyKey: String?
    /// Request timeout in seconds: how long the server may be silent. Without one, the
    /// session's own `timeoutIntervalForRequest` counts, and where that is the system's
    /// minute, `messages` and `responses` get
    /// ``TrustedRouterConstants/defaultAnswerTimeout``.
    public var timeout: TimeInterval?

    /// Creates a `PerCallOptions` with the supplied values.
    public init(
        apiKey: String? = nil,
        extraHeaders: [String: String]? = nil,
        workspaceId: String? = nil,
        idempotencyKey: String? = nil,
        timeout: TimeInterval? = nil
    ) {
        self.apiKey = apiKey
        self.extraHeaders = extraHeaders
        self.workspaceId = workspaceId
        self.idempotencyKey = idempotencyKey
        self.timeout = timeout
    }
}

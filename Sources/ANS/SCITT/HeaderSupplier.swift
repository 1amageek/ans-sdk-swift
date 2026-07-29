#if !hasFeature(Embedded)
public struct SCITTOutgoingHeaders: Sendable, Hashable {
    public let receiptBase64: String?
    public let statusTokenBase64: String?

    public var isEmpty: Bool {
        receiptBase64 == nil && statusTokenBase64 == nil
    }

    public init(receiptBase64: String? = nil, statusTokenBase64: String? = nil) {
        self.receiptBase64 = receiptBase64
        self.statusTokenBase64 = statusTokenBase64
    }

    public init(receipt: Bytes, statusToken: Bytes) {
        self.receiptBase64 = receipt.isEmpty ? nil : Base64.encode(receipt)
        self.statusTokenBase64 = statusToken.isEmpty ? nil : Base64.encode(statusToken)
    }

    public func httpHeaders() -> [String: String] {
        var headers: [String: String] = [:]
        if let receiptBase64 {
            headers[SCITTHeaders.receiptHeaderName] = receiptBase64
        }
        if let statusTokenBase64 {
            headers[SCITTHeaders.statusTokenHeaderName] = statusTokenBase64
        }
        return headers
    }
}

public final class SCITTRefreshHandle: Sendable {
    private let task: Task<Void, Never>

    init(task: Task<Void, Never>) {
        self.task = task
    }

    public func cancel() {
        task.cancel()
    }

    deinit {
        task.cancel()
    }
}

public actor SCITTHeaderSupplier {
    public struct Configuration: Sendable, Hashable {
        public static let defaults = Configuration(
            uncheckedMinimumRefreshInterval: .seconds(10)
        )

        public let minimumRefreshInterval: Duration

        public init(
            minimumRefreshInterval: Duration = .seconds(10)
        ) throws(ConfigurationError) {
            guard minimumRefreshInterval > .zero else {
                throw .nonPositiveMinimumRefreshInterval
            }
            self.minimumRefreshInterval = minimumRefreshInterval
        }

        private init(uncheckedMinimumRefreshInterval minimumRefreshInterval: Duration) {
            self.minimumRefreshInterval = minimumRefreshInterval
        }
    }

    public enum ConfigurationError: Error, Sendable, Equatable {
        case nonPositiveMinimumRefreshInterval
    }

    private let agentID: Agent.ID
    private let artifacts: any SCITTArtifactFetching
    private let verifier: any SCITTVerifying
    private let configuration: Configuration
    private let currentUnixTime: @Sendable () -> Int64

    private var receipt: Bytes = []
    private var receiptSubject: ReceiptSubject?
    private var statusToken: Bytes = []
    private var tokenSubject: ReceiptSubject?
    private var tokenExpiresAt: Int64?
    private var initialized = false
    private var lastError: ANSFailure?

    public init(
        agentID: Agent.ID,
        artifacts: any SCITTArtifactFetching,
        verifier: any SCITTVerifying,
        configuration: Configuration = .defaults,
        currentUnixTime: @escaping @Sendable () -> Int64 = SCITTClock.unixTime
    ) {
        self.agentID = agentID
        self.artifacts = artifacts
        self.verifier = verifier
        self.configuration = configuration
        self.currentUnixTime = currentUnixTime
    }

    public func currentHeaders() async -> SCITTOutgoingHeaders {
        if !initialized {
            do {
                try await refreshNow()
            } catch {
                lastError = ANSFailure(capturing: error)
            }
        }

        let now = currentUnixTime()
        let freshToken: Bytes
        if let tokenExpiresAt, now < tokenExpiresAt {
            freshToken = statusToken
        } else {
            freshToken = []
        }
        let matchingReceipt: Bytes
        if !freshToken.isEmpty, receiptSubject == tokenSubject {
            matchingReceipt = receipt
        } else {
            matchingReceipt = []
        }
        return SCITTOutgoingHeaders(receipt: matchingReceipt, statusToken: freshToken)
    }

    public func refreshNow() async throws(ANSFailure) {
        async let receiptBytes = artifacts.receipt(agentID: agentID)
        async let tokenBytes = artifacts.statusToken(agentID: agentID)

        let fetchedReceipt: Bytes?
        let receiptFetchError: ANSFailure?
        do {
            fetchedReceipt = try await receiptBytes
            receiptFetchError = nil
        } catch {
            fetchedReceipt = nil
            receiptFetchError = ANSFailure(capturing: error)
        }

        let fetchedToken: Bytes?
        let tokenFetchError: ANSFailure?
        do {
            fetchedToken = try await tokenBytes
            tokenFetchError = nil
        } catch {
            fetchedToken = nil
            tokenFetchError = ANSFailure(capturing: error)
        }

        var refreshError: ANSFailure?
        var verifiedReceipt: VerifiedReceipt?
        var verifiedToken: VerifiedStatusToken?

        if let fetchedReceipt {
            do {
                verifiedReceipt = try await verifier.verifyReceipt(fetchedReceipt)
            } catch {
                refreshError = ANSFailure(capturing: error)
            }
        } else if let receiptFetchError {
            refreshError = receiptFetchError
        }

        if let fetchedToken {
            do {
                verifiedToken = try await verifier.verifyStatusToken(fetchedToken)
            } catch {
                refreshError = ANSFailure(capturing: error)
            }
        } else if let tokenFetchError {
            refreshError = tokenFetchError
        }

        if let verifiedToken {
            if verifiedToken.payload.agentID == agentID {
                statusToken = fetchedToken ?? []
                tokenExpiresAt = verifiedToken.payload.expiresAt
                tokenSubject = ReceiptSubject(
                    agentID: verifiedToken.payload.agentID,
                    name: verifiedToken.payload.name
                )
            } else {
                refreshError = .scitt(.invalidToken("Status token agent_id does not match header supplier"))
            }
        }

        if let verifiedReceipt {
            if verifiedReceipt.subject.agentID != agentID {
                refreshError = .scitt(.invalidToken("Receipt ansId does not match header supplier"))
            } else if let tokenSubject, tokenSubject != verifiedReceipt.subject {
                refreshError = .scitt(.invalidToken("Receipt subject does not match status token"))
            } else {
                receipt = fetchedReceipt ?? []
                receiptSubject = verifiedReceipt.subject
            }
        }

        if let receiptSubject, let tokenSubject, receiptSubject != tokenSubject {
            refreshError = .scitt(.invalidToken("Receipt subject does not match status token"))
        }

        initialized = initialized || !statusToken.isEmpty
        lastError = refreshError

        if let refreshError, statusToken.isEmpty {
            throw refreshError
        }
    }

    public func healthy() -> Bool {
        initialized && lastError == nil
    }

    public func latestError() -> ANSFailure? {
        lastError
    }

    public func startAutoRefresh() -> SCITTRefreshHandle {
        let task = Task { [weak self] in
            while !Task.isCancelled {
                let interval = await self?.nextRefreshInterval() ?? .seconds(10)
                do {
                    try await Task.sleep(for: interval)
                } catch {
                    return
                }
                guard !Task.isCancelled else {
                    return
                }
                do {
                    try await self?.refreshNow()
                } catch {
                    await self?.record(ANSFailure(capturing: error))
                }
            }
        }
        return SCITTRefreshHandle(task: task)
    }

    private func nextRefreshInterval() -> Duration {
        guard let tokenExpiresAt else {
            return configuration.minimumRefreshInterval
        }
        let now = currentUnixTime()
        let remaining: Int64
        if tokenExpiresAt <= now {
            remaining = 0
        } else {
            let (difference, overflow) = tokenExpiresAt.subtractingReportingOverflow(now)
            remaining = overflow ? Int64.max : difference
        }
        let half = remaining / 2
        let seconds = max(SCITTClock.seconds(from: configuration.minimumRefreshInterval), half)
        return .seconds(seconds)
    }

    private func record(_ error: ANSFailure) {
        lastError = error
    }
}
#endif

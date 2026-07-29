#if !hasFeature(Embedded)
import Crypto
import Synchronization

public final class SCITTVerificationCache: Sendable {
    public struct OutcomeContext: Sendable, Hashable {
        public let certificateFingerprint: Fingerprint
        public let host: Host
        public let role: SCITTConnectionVerifier.Role

        public init(certificateFingerprint: Fingerprint, host: Host, role: SCITTConnectionVerifier.Role) {
            self.certificateFingerprint = certificateFingerprint
            self.host = host
            self.role = role
        }
    }

    public struct Configuration: Sendable, Hashable {
        public static let defaults = Configuration(uncheckedMaxEntries: 1000, receiptTTL: .seconds(86_400))

        public let maxEntries: Int
        public let receiptTTL: Duration

        public init(maxEntries: Int = 1000, receiptTTL: Duration = .seconds(86_400)) throws(ConfigurationError) {
            guard maxEntries >= 0 else {
                throw .negativeMaxEntries
            }
            guard receiptTTL >= .zero else {
                throw .negativeReceiptTTL
            }
            self.maxEntries = maxEntries
            self.receiptTTL = receiptTTL
        }

        private init(uncheckedMaxEntries maxEntries: Int, receiptTTL: Duration) {
            self.maxEntries = maxEntries
            self.receiptTTL = receiptTTL
        }
    }

    public enum ConfigurationError: Error, Sendable, Equatable {
        case negativeMaxEntries
        case negativeReceiptTTL
    }

    public struct CachedOutcome: Sendable, Hashable {
        public let outcome: Outcome
        public let token: VerifiedStatusToken
        public let expiresAt: Int64

        public init(outcome: Outcome, token: VerifiedStatusToken, expiresAt: Int64) {
            self.outcome = outcome
            self.token = token
            self.expiresAt = expiresAt
        }
    }

    private struct ReceiptEntry: Sendable {
        let hash: Bytes
        let receipt: VerifiedReceipt
        let expiresAt: Int64
    }

    private struct TokenEntry: Sendable {
        let hash: Bytes
        let token: VerifiedStatusToken
        let expiresAt: Int64
    }

    private struct OutcomeKey: Sendable, Hashable {
        let context: OutcomeContext
        let tokenHash: Bytes
        let receiptHash: Bytes?
    }

    private struct OutcomeEntry: Sendable {
        let key: OutcomeKey
        let outcome: CachedOutcome
        let expiresAt: Int64
    }

    private struct State: Sendable {
        var receipts: [ReceiptEntry] = []
        var tokens: [TokenEntry] = []
        var outcomes: [OutcomeEntry] = []
    }

    private let configuration: Configuration
    private let currentUnixTime: @Sendable () -> Int64
    private let state = Mutex(State())

    public var receiptCount: Int {
        state.withLock { $0.receipts.count }
    }

    public var tokenCount: Int {
        state.withLock { $0.tokens.count }
    }

    public var outcomeCount: Int {
        state.withLock { $0.outcomes.count }
    }

    public init(
        configuration: Configuration = .defaults,
        currentUnixTime: @escaping @Sendable () -> Int64 = SCITTClock.unixTime
    ) {
        self.configuration = configuration
        self.currentUnixTime = currentUnixTime
    }

    public func verifiedReceipt(hash: Bytes) -> VerifiedReceipt? {
        let now = currentUnixTime()
        return state.withLock { state in
            guard let index = state.receipts.firstIndex(where: { $0.hash == hash }) else {
                return nil
            }
            let entry = state.receipts[index]
            guard now < entry.expiresAt else {
                removeReceipt(hash, from: &state)
                return nil
            }
            return entry.receipt
        }
    }

    public func insertVerifiedReceipt(_ receipt: VerifiedReceipt, hash: Bytes) {
        let now = currentUnixTime()
        state.withLock { state in
            let entry = ReceiptEntry(
                hash: hash,
                receipt: receipt,
                expiresAt: SCITTClock.adding(now, SCITTClock.seconds(from: configuration.receiptTTL))
            )
            if let index = state.receipts.firstIndex(where: { $0.hash == hash }) {
                state.receipts[index] = entry
            } else {
                state.receipts.append(entry)
            }
            evictReceipts(from: &state)
        }
    }

    public func verifiedStatusToken(hash: Bytes) -> VerifiedStatusToken? {
        let now = currentUnixTime()
        return state.withLock { state in
            guard let index = state.tokens.firstIndex(where: { $0.hash == hash }) else {
                return nil
            }
            let entry = state.tokens[index]
            guard now < entry.expiresAt else {
                removeToken(hash, from: &state)
                return nil
            }
            return entry.token
        }
    }

    @discardableResult
    public func insertVerifiedStatusToken(_ token: VerifiedStatusToken, hash: Bytes) -> Bool {
        let expiresAt = token.payload.expiresAt
        guard currentUnixTime() < expiresAt else {
            return false
        }

        state.withLock { state in
            let entry = TokenEntry(hash: hash, token: token, expiresAt: expiresAt)
            if let index = state.tokens.firstIndex(where: { $0.hash == hash }) {
                state.tokens[index] = entry
            } else {
                state.tokens.append(entry)
            }
            evictTokens(from: &state)
        }
        return true
    }

    public func outcome(
        context: OutcomeContext,
        tokenHash: Bytes,
        receiptHash: Bytes?
    ) -> CachedOutcome? {
        let now = currentUnixTime()
        let key = OutcomeKey(context: context, tokenHash: tokenHash, receiptHash: receiptHash)
        return state.withLock { state in
            guard let index = state.outcomes.firstIndex(where: { $0.key == key }) else {
                return nil
            }
            let entry = state.outcomes[index]
            guard now < entry.expiresAt else {
                removeOutcome(key, from: &state)
                return nil
            }
            return entry.outcome
        }
    }

    @discardableResult
    public func insertOutcome(
        _ outcome: CachedOutcome,
        context: OutcomeContext,
        tokenHash: Bytes,
        receiptHash: Bytes?
    ) -> Bool {
        guard outcome.expiresAt > currentUnixTime() else {
            return false
        }

        let key = OutcomeKey(context: context, tokenHash: tokenHash, receiptHash: receiptHash)
        state.withLock { state in
            let entry = OutcomeEntry(key: key, outcome: outcome, expiresAt: outcome.expiresAt)
            if let index = state.outcomes.firstIndex(where: { $0.key == key }) {
                state.outcomes[index] = entry
            } else {
                state.outcomes.append(entry)
            }
            evictOutcomes(from: &state)
        }
        return true
    }

    public func removeAll() {
        state.withLock { state in
            state.receipts.removeAll()
            state.tokens.removeAll()
            state.outcomes.removeAll()
        }
    }

    public static func hash(_ bytes: Bytes) -> Bytes {
        Bytes(Array(SHA256.hash(bytes: bytes)))
    }

    private func evictReceipts(from state: inout State) {
        guard state.receipts.count > configuration.maxEntries else {
            return
        }
        for _ in 0..<(state.receipts.count - configuration.maxEntries) {
            guard !state.receipts.isEmpty else {
                return
            }
            state.receipts.removeFirst()
        }
    }

    private func evictTokens(from state: inout State) {
        guard state.tokens.count > configuration.maxEntries else {
            return
        }
        for _ in 0..<(state.tokens.count - configuration.maxEntries) {
            guard !state.tokens.isEmpty else {
                return
            }
            state.tokens.removeFirst()
        }
    }

    private func evictOutcomes(from state: inout State) {
        guard state.outcomes.count > configuration.maxEntries else {
            return
        }
        for _ in 0..<(state.outcomes.count - configuration.maxEntries) {
            guard !state.outcomes.isEmpty else {
                return
            }
            state.outcomes.removeFirst()
        }
    }

    private func removeReceipt(_ hash: Bytes, from state: inout State) {
        state.receipts.removeAll { $0.hash == hash }
    }

    private func removeToken(_ hash: Bytes, from state: inout State) {
        state.tokens.removeAll { $0.hash == hash }
    }

    private func removeOutcome(_ key: OutcomeKey, from state: inout State) {
        state.outcomes.removeAll { $0.key == key }
    }
}
#endif

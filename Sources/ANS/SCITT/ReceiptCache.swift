#if !hasFeature(Embedded)
import Synchronization

public final class SCITTReceiptCache: Sendable {
    public struct Configuration: Sendable, Hashable {
        public static let defaults = Configuration(uncheckedMaxEntries: 1000, ttl: .seconds(86_400))

        public let maxEntries: Int
        public let ttl: Duration

        public init(maxEntries: Int = 1000, ttl: Duration = .seconds(86_400)) throws(ConfigurationError) {
            guard maxEntries >= 0 else {
                throw .negativeMaxEntries
            }
            guard ttl >= .zero else {
                throw .negativeTTL
            }
            self.maxEntries = maxEntries
            self.ttl = ttl
        }

        private init(uncheckedMaxEntries maxEntries: Int, ttl: Duration) {
            self.maxEntries = maxEntries
            self.ttl = ttl
        }
    }

    public enum ConfigurationError: Error, Sendable, Equatable {
        case negativeMaxEntries
        case negativeTTL
    }

    private struct Entry: Sendable {
        let agentID: Agent.ID
        let receipt: VerifiedReceipt
        let insertedAt: Int64
        let expiresAt: Int64
    }

    private struct State: Sendable {
        var entries: [Entry] = []
    }

    private let configuration: Configuration
    private let currentUnixTime: @Sendable () -> Int64
    private let state = Mutex(State())

    public var count: Int {
        state.withLock { $0.entries.count }
    }

    public init(
        configuration: Configuration = .defaults,
        currentUnixTime: @escaping @Sendable () -> Int64 = SCITTClock.unixTime
    ) {
        self.configuration = configuration
        self.currentUnixTime = currentUnixTime
    }

    public func receipt(for agentID: Agent.ID) -> VerifiedReceipt? {
        let now = currentUnixTime()
        return state.withLock { state in
            guard let index = state.entries.firstIndex(where: { $0.agentID == agentID }) else {
                return nil
            }
            let entry = state.entries[index]
            guard now < entry.expiresAt else {
                remove(agentID, from: &state)
                return nil
            }
            return entry.receipt
        }
    }

    public func insert(_ receipt: VerifiedReceipt) {
        let agentID = receipt.subject.agentID
        let now = currentUnixTime()
        state.withLock { state in
            let entry = Entry(
                agentID: agentID,
                receipt: receipt,
                insertedAt: now,
                expiresAt: SCITTClock.adding(now, SCITTClock.seconds(from: configuration.ttl))
            )
            if let index = state.entries.firstIndex(where: { $0.agentID == agentID }) {
                state.entries[index] = entry
            } else {
                state.entries.append(entry)
            }
            evictOverflow(from: &state)
        }
    }

    public func invalidate(agentID: Agent.ID) {
        state.withLock { state in
            remove(agentID, from: &state)
        }
    }

    public func removeAll() {
        state.withLock { state in
            state.entries.removeAll()
        }
    }

    private func evictOverflow(from state: inout State) {
        guard state.entries.count > configuration.maxEntries else {
            return
        }

        let overflow = state.entries.count - configuration.maxEntries
        for _ in 0..<overflow {
            guard !state.entries.isEmpty else {
                return
            }
            state.entries.removeFirst()
        }
    }

    private func remove(_ agentID: Agent.ID, from state: inout State) {
        state.entries.removeAll { $0.agentID == agentID }
    }
}
#endif

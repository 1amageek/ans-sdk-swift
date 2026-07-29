#if !hasFeature(Embedded)
import Synchronization

public final class SCITTStatusTokenCache: Sendable {
    public struct Configuration: Sendable, Hashable {
        public static let defaults = Configuration(uncheckedMaxEntries: 1000)

        public let maxEntries: Int

        public init(maxEntries: Int = 1000) throws(ConfigurationError) {
            guard maxEntries >= 0 else {
                throw .negativeMaxEntries
            }
            self.maxEntries = maxEntries
        }

        private init(uncheckedMaxEntries maxEntries: Int) {
            self.maxEntries = maxEntries
        }
    }

    public enum ConfigurationError: Error, Sendable, Equatable {
        case negativeMaxEntries
    }

    private struct Entry: Sendable {
        let agentID: Agent.ID
        let token: VerifiedStatusToken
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

    public func token(for agentID: Agent.ID) -> VerifiedStatusToken? {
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
            return entry.token
        }
    }

    @discardableResult
    public func insert(_ token: VerifiedStatusToken) -> Bool {
        let agentID = token.payload.agentID
        let expiresAt = token.payload.expiresAt
        guard currentUnixTime() < expiresAt else {
            return false
        }

        state.withLock { state in
            let entry = Entry(agentID: agentID, token: token, expiresAt: expiresAt)
            if let index = state.entries.firstIndex(where: { $0.agentID == agentID }) {
                state.entries[index] = entry
            } else {
                state.entries.append(entry)
            }
            evictOverflow(from: &state)
        }
        return true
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

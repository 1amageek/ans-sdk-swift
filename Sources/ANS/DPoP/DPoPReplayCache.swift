#if !hasFeature(Embedded)
import Synchronization

public protocol DPoPReplayCaching: Sendable {
    /// Atomically claims a `jti` until `expiresAt` (Unix seconds).
    /// Returns `true` if unused and recorded; `false` on replay or cache saturation (fail closed).
    func claim(jti: String, expiresAt: Int64) -> Bool
}

public final class DPoPReplayCache: DPoPReplayCaching, Sendable {
    private struct Entry: Sendable {
        let jti: String
        let expiresAt: Int64
    }

    private struct State: Sendable {
        var entries: [Entry] = []
    }

    public let maxEntries: Int
    private let currentUnixTime: @Sendable () -> Int64
    private let state = Mutex(State())

    public var count: Int {
        state.withLock { $0.entries.count }
    }

    public init(
        maxEntries: Int = 10_000,
        currentUnixTime: @escaping @Sendable () -> Int64 = SCITTClock.unixTime
    ) {
        self.maxEntries = max(0, maxEntries)
        self.currentUnixTime = currentUnixTime
    }

    public func claim(jti: String, expiresAt: Int64) -> Bool {
        let now = currentUnixTime()
        return state.withLock { state in
            state.entries.removeAll { $0.expiresAt < now }
            if state.entries.contains(where: { $0.jti == jti }) {
                return false
            }
            guard state.entries.count < maxEntries else {
                // ANS-6 §7.6 & §9.6: Replay cache saturation MUST fail closed.
                return false
            }
            state.entries.append(Entry(jti: jti, expiresAt: expiresAt))
            return true
        }
    }

    public func removeAll() {
        state.withLock { $0.entries.removeAll() }
    }
}
#endif

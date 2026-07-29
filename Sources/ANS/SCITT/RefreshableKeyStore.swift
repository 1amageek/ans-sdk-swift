#if !hasFeature(Embedded)
import Synchronization

public final class SCITTRefreshableKeyStore: SCITTKeyLookup, Sendable {
    public struct Configuration: Sendable, Hashable {
        public static let defaults = Configuration(uncheckedOnDemandCooldown: .seconds(300))

        public let onDemandCooldown: Duration

        public init(onDemandCooldown: Duration = .seconds(300)) throws(ConfigurationError) {
            guard onDemandCooldown >= .zero else {
                throw .negativeOnDemandCooldown
            }
            self.onDemandCooldown = onDemandCooldown
        }

        private init(uncheckedOnDemandCooldown onDemandCooldown: Duration) {
            self.onDemandCooldown = onDemandCooldown
        }
    }

    public enum ConfigurationError: Error, Sendable, Equatable {
        case negativeOnDemandCooldown
        case nonPositiveBackgroundInterval
    }

    private struct State: Sendable {
        var store: SCITTKeyStore
        var lastRefreshedAt: Int64?
    }

    private let artifacts: (any SCITTArtifactFetching)?
    private let configuration: Configuration
    private let currentUnixTime: @Sendable () -> Int64
    private let state: Mutex<State>
    private let refreshCoordinator = RefreshCoordinator()

    public var count: Int {
        state.withLock { $0.store.count }
    }

    public var lastRefreshedAt: Int64? {
        state.withLock { $0.lastRefreshedAt }
    }

    public init(
        initial: SCITTKeyStore,
        artifacts: any SCITTArtifactFetching,
        configuration: Configuration = .defaults,
        currentUnixTime: @escaping @Sendable () -> Int64 = SCITTClock.unixTime
    ) {
        self.artifacts = artifacts
        self.configuration = configuration
        self.currentUnixTime = currentUnixTime
        self.state = Mutex(State(store: initial, lastRefreshedAt: nil))
    }

    public init(
        static initial: SCITTKeyStore,
        currentUnixTime: @escaping @Sendable () -> Int64 = SCITTClock.unixTime
    ) {
        self.artifacts = nil
        self.configuration = .defaults
        self.currentUnixTime = currentUnixTime
        self.state = Mutex(State(store: initial, lastRefreshedAt: nil))
    }

    public func key(for keyID: Bytes) throws(SCITTError) -> TrustedSCITTKey {
        let result = state.withLock { state in
            do {
                return Result<TrustedSCITTKey, SCITTError>.success(try state.store.key(for: keyID))
            } catch let error as SCITTError {
                return Result<TrustedSCITTKey, SCITTError>.failure(error)
            } catch {
                return Result<TrustedSCITTKey, SCITTError>.failure(.invalidToken("\(error)"))
            }
        }
        return try result.get()
    }

    public func snapshot() -> SCITTKeyStore {
        state.withLock { $0.store }
    }

    @discardableResult
    public func refreshIfCooldownElapsed() async throws(ANSFailure) -> Bool {
        guard artifacts != nil else {
            return false
        }

        return try await refreshCoordinator.perform(
            if: { [self] in
                let now = currentUnixTime()
                return state.withLock { state in
                    guard let lastRefreshedAt = state.lastRefreshedAt else {
                        return true
                    }
                    let nextRefresh = SCITTClock.adding(
                        lastRefreshedAt,
                        SCITTClock.seconds(from: configuration.onDemandCooldown)
                    )
                    return now >= nextRefresh
                }
            },
            operation: { [self] () async throws(ANSFailure) in
                try await performRefresh()
            }
        )
    }

    public func refreshNow() async throws(ANSFailure) {
        guard artifacts != nil else {
            return
        }
        _ = try await refreshCoordinator.perform(
            if: { true },
            operation: { [self] () async throws(ANSFailure) in
                try await performRefresh()
            }
        )
    }

    public func startBackgroundRefresh(
        interval: Duration = .seconds(86_400),
        onError: @escaping @Sendable (ANSFailure) -> Void
    ) throws(ConfigurationError) -> SCITTRefreshHandle {
        guard interval > .zero else {
            throw .nonPositiveBackgroundInterval
        }
        let task = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: interval)
                } catch {
                    return
                }
                guard !Task.isCancelled, let self else {
                    return
                }
                do {
                    try await self.refreshNow()
                } catch {
                    onError(ANSFailure(capturing: error))
                }
            }
        }
        return SCITTRefreshHandle(task: task)
    }

    private func performRefresh() async throws(ANSFailure) {
        guard let artifacts else {
            return
        }
        let rootKeys = try await artifacts.rootKeys()
        let now = currentUnixTime()
        state.withLock { state in
            let (merged, _) = state.store.merging(rootKeys: rootKeys)
            state.store = merged
            state.lastRefreshedAt = now
        }
    }
}
#endif

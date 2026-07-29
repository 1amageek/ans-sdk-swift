import Synchronization

public final class Cache {
    public struct Configuration: Sendable, Hashable {
        public static let defaults = Configuration(
            uncheckedMaxEntries: 1000,
            defaultTTL: .seconds(300),
            refreshThreshold: .seconds(60),
            staleRetention: .seconds(600)
        )

        public let maxEntries: Int
        public let defaultTTL: Duration
        public let refreshThreshold: Duration
        public let staleRetention: Duration

        public init(
            maxEntries: Int = 1000,
            defaultTTL: Duration = .seconds(300),
            refreshThreshold: Duration = .seconds(60),
            staleRetention: Duration = .seconds(600)
        ) throws(ConfigurationError) {
            guard maxEntries >= 0 else {
                throw .negativeMaxEntries
            }
            guard defaultTTL >= .zero else {
                throw .negativeDefaultTTL
            }
            guard refreshThreshold >= .zero else {
                throw .negativeRefreshThreshold
            }
            guard staleRetention >= .zero else {
                throw .negativeStaleRetention
            }

            self.maxEntries = maxEntries
            self.defaultTTL = defaultTTL
            self.refreshThreshold = refreshThreshold
            self.staleRetention = staleRetention
        }

        private init(
            uncheckedMaxEntries maxEntries: Int,
            defaultTTL: Duration,
            refreshThreshold: Duration,
            staleRetention: Duration
        ) {
            self.maxEntries = maxEntries
            self.defaultTTL = defaultTTL
            self.refreshThreshold = refreshThreshold
            self.staleRetention = staleRetention
        }
    }

    public enum ConfigurationError: Error, Sendable, Equatable {
        case negativeMaxEntries
        case negativeDefaultTTL
        case negativeRefreshThreshold
        case negativeStaleRetention
    }

    public enum RefreshError: Error, Sendable, Equatable {
        case nonPositiveInterval
    }

    public struct Entry: Sendable, Hashable {
        public let badge: Badge
        public let host: Host
        public let version: Version?
        public let fetchedAtNanoseconds: Int64
        public let expiresAtNanoseconds: Int64
        fileprivate let revision: UInt64

        public func isExpired(at monotonicNanoseconds: Int64) -> Bool {
            monotonicNanoseconds >= expiresAtNanoseconds
        }

        public func remainingTTL(at monotonicNanoseconds: Int64) -> Duration {
            if monotonicNanoseconds >= expiresAtNanoseconds {
                return .zero
            }
            return .nanoseconds(expiresAtNanoseconds - monotonicNanoseconds)
        }

        public func shouldRefresh(threshold: Duration, at monotonicNanoseconds: Int64) -> Bool {
            remainingTTL(at: monotonicNanoseconds) <= threshold
        }

        fileprivate func isWithinStaleness(
            _ maximumStaleness: Duration,
            at monotonicNanoseconds: Int64
        ) -> Bool {
            monotonicNanoseconds <= Cache.adding(
                expiresAtNanoseconds,
                Cache.nanoseconds(from: maximumStaleness)
            )
        }
    }

    private enum StorageKey: Sendable, Hashable {
        case host(Host)
        case hostVersion(Host, Version)
    }

    private struct StoredEntry: Sendable {
        let key: StorageKey
        var value: Entry
    }

    private struct HostVersions: Sendable {
        let host: Host
        var versions: [Version]
    }

    // The pinned Swift 6.4 regular-WASI runtime traps while allocating Dictionary
    // storage for ANS composite values. The configured entry limit bounds these
    // array-backed indexes while keeping one storage contract on every target.
    private struct State: Sendable {
        var entries: [StoredEntry] = []
        var versionsByHost: [HostVersions] = []
        var nextRevision: UInt64 = 0
    }

    private let configuration: Configuration
    private let monotonicNanoseconds: @Sendable () -> Int64

    private let storage: Mutex<State>

    public var count: Int {
        readStorage { state in
            state.entries.count
        }
    }

#if !hasFeature(Embedded)
    public convenience init(configuration: Configuration = .defaults) {
        self.init(configuration: configuration, monotonicNanoseconds: Cache.defaultMonotonicNanoseconds())
    }
#endif

    public init(
        configuration: Configuration,
        monotonicNanoseconds: @escaping @Sendable () -> Int64
    ) {
        self.configuration = configuration
        self.monotonicNanoseconds = monotonicNanoseconds
        self.storage = Mutex(State())
    }

    public func entry(for host: Host) -> Entry? {
        entry(for: .host(host), at: monotonicNanoseconds())
    }

    public func entry(for host: Host, version: Version) -> Entry? {
        entry(for: .hostVersion(host, version), at: monotonicNanoseconds())
    }

    public func entries(for host: Host) -> [Entry] {
        let instant = monotonicNanoseconds()
        return readStorage { state in
            entries(for: host, in: state, at: instant, includeStale: false, maximumStaleness: nil)
        }
    }

    public func staleEntry(for host: Host, maximumStaleness: Duration) -> Entry? {
        staleEntry(for: .host(host), maximumStaleness: maximumStaleness, at: monotonicNanoseconds())
    }

    public func staleEntry(for host: Host, version: Version, maximumStaleness: Duration) -> Entry? {
        staleEntry(
            for: .hostVersion(host, version),
            maximumStaleness: maximumStaleness,
            at: monotonicNanoseconds()
        )
    }

    public func staleEntries(for host: Host, maximumStaleness: Duration) -> [Entry] {
        let instant = monotonicNanoseconds()
        return readStorage { state in
            entries(for: host, in: state, at: instant, includeStale: true, maximumStaleness: maximumStaleness)
        }
    }

    public func insert(_ badge: Badge, for host: Host) {
        let instant = monotonicNanoseconds()
        updateStorage { state in
            let entry = Entry(
                badge: badge,
                host: host,
                version: nil,
                fetchedAtNanoseconds: instant,
                expiresAtNanoseconds: Self.adding(instant, Self.nanoseconds(from: configuration.defaultTTL)),
                revision: nextRevision(in: &state)
            )
            set(entry, for: .host(host), in: &state)

            if let version = badge.name?.version, badge.name?.host == host {
                insert(badge, host: host, version: version, fetchedAt: instant, into: &state)
            }

            cleanup(&state, at: instant)
        }
    }

    public func insert(_ badge: Badge, for host: Host, version: Version) {
        let instant = monotonicNanoseconds()
        updateStorage { state in
            insert(badge, host: host, version: version, fetchedAt: instant, into: &state)
            cleanup(&state, at: instant)
        }
    }

    public func setVersions(_ versions: [Version], for host: Host) {
        updateStorage { state in
            let nextVersions = versions.reduce(into: [Version]()) { result, version in
                if !result.contains(version) {
                    result.append(version)
                }
            }
            let removedVersions = self.versions(for: host, in: state).filter { !nextVersions.contains($0) }
            for version in removedVersions {
                removeEntry(for: .hostVersion(host, version), from: &state)
            }
            setVersions(nextVersions, for: host, in: &state)
        }
    }

    public func invalidate(host: Host) {
        updateStorage { state in
            let keys = state.entries.map { $0.key }.filter { key in
                switch key {
                case .host(let candidate), .hostVersion(let candidate, _):
                    candidate == host
                }
            }
            for key in keys {
                removeEntry(for: key, from: &state)
            }
            setVersions([], for: host, in: &state)
        }
    }

    public func invalidate(host: Host, version: Version) {
        updateStorage { state in
            remove(.hostVersion(host, version), from: &state)
        }
    }

    public func removeAll() {
        updateStorage { state in
            state.entries.removeAll()
            state.versionsByHost.removeAll()
        }
    }

    public func shouldRefresh(_ entry: Entry) -> Bool {
        entry.shouldRefresh(threshold: configuration.refreshThreshold, at: monotonicNanoseconds())
    }

    public func entriesNeedingRefresh() -> [Entry] {
        let instant = monotonicNanoseconds()
        return readStorage { state in
            state.entries.map { $0.value }
                .filter { entry in
                    entry.isWithinStaleness(configuration.staleRetention, at: instant)
                    && entry.shouldRefresh(threshold: configuration.refreshThreshold, at: instant)
                }
                .sorted { lhs, rhs in
                    lhs.fetchedAtNanoseconds < rhs.fetchedAtNanoseconds
                }
        }
    }

    public func refreshExpiringEntries<Failure: Error & Sendable>(
        _ refresh: @Sendable (Entry) async -> Result<Badge?, Failure>
    ) async -> [Failure] {
        let candidates = entriesNeedingRefresh()
        var failures: [Failure] = []
        for entry in candidates {
            if Task.isCancelled {
                return failures
            }

            switch await refresh(entry) {
            case .success(let badge):
                if let badge {
                    replace(entry, with: badge)
                }
            case .failure(let failure):
                failures.append(failure)
            }
        }
        return failures
    }

#if !hasFeature(Embedded)
    public func startBackgroundRefresh<Failure: Error & Sendable>(
        interval: Duration = .seconds(60),
        refresh: @escaping @Sendable (Entry) async -> Result<Badge?, Failure>,
        onFailures: @escaping @Sendable ([Failure]) -> Void
    ) throws(RefreshError) -> CacheRefreshHandle {
        guard interval > .zero else {
            throw .nonPositiveInterval
        }
        let task = Task { [self] in
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: interval)
                } catch {
                    return
                }

                guard !Task.isCancelled else {
                    return
                }

                let failures = await self.refreshExpiringEntries(refresh)
                if !failures.isEmpty {
                    onFailures(failures)
                }
            }
        }
        return CacheRefreshHandle(task: task)
    }
#endif

    private func entry(for key: StorageKey, at monotonicNanoseconds: Int64) -> Entry? {
        readStorage { state in
            guard let entry = storedEntry(for: key, in: state), !entry.isExpired(at: monotonicNanoseconds) else {
                return nil
            }
            return entry
        }
    }

    private func staleEntry(
        for key: StorageKey,
        maximumStaleness: Duration,
        at monotonicNanoseconds: Int64
    ) -> Entry? {
        guard maximumStaleness >= .zero else {
            return nil
        }

        return readStorage { state in
            guard let entry = storedEntry(for: key, in: state),
                  entry.isWithinStaleness(maximumStaleness, at: monotonicNanoseconds) else {
                return nil
            }
            return entry
        }
    }

    private func entries(
        for host: Host,
        in state: State,
        at monotonicNanoseconds: Int64,
        includeStale: Bool,
        maximumStaleness: Duration?
    ) -> [Entry] {
        var result: [Entry] = []

        if let entry = storedEntry(for: .host(host), in: state),
           includes(entry, at: monotonicNanoseconds, includeStale: includeStale, maximumStaleness: maximumStaleness) {
            result.append(entry)
        }

        let versions = versions(for: host, in: state).sorted()
        for version in versions {
            guard let entry = storedEntry(for: .hostVersion(host, version), in: state) else {
                continue
            }
            guard includes(
                entry,
                at: monotonicNanoseconds,
                includeStale: includeStale,
                maximumStaleness: maximumStaleness
            ) else {
                continue
            }
            result.append(entry)
        }

        return result
    }

    private func includes(
        _ entry: Entry,
        at monotonicNanoseconds: Int64,
        includeStale: Bool,
        maximumStaleness: Duration?
    ) -> Bool {
        if !includeStale {
            return !entry.isExpired(at: monotonicNanoseconds)
        }
        guard let maximumStaleness, maximumStaleness >= .zero else {
            return false
        }
        return entry.isWithinStaleness(maximumStaleness, at: monotonicNanoseconds)
    }

    private func insert(
        _ badge: Badge,
        host: Host,
        version: Version,
        fetchedAt: Int64,
        into state: inout State
    ) {
        let entry = Entry(
            badge: badge,
            host: host,
            version: version,
            fetchedAtNanoseconds: fetchedAt,
            expiresAtNanoseconds: Self.adding(fetchedAt, Self.nanoseconds(from: configuration.defaultTTL)),
            revision: nextRevision(in: &state)
        )
        set(entry, for: .hostVersion(host, version), in: &state)
        insertVersion(version, for: host, in: &state)
    }

    private func replace(_ entry: Entry, with badge: Badge) {
        let instant = monotonicNanoseconds()
        let key: StorageKey
        if let version = entry.version {
            key = .hostVersion(entry.host, version)
        } else {
            key = .host(entry.host)
        }

        updateStorage { state in
            guard let current = storedEntry(for: key, in: state),
                  current.revision == entry.revision else {
                return
            }
            let revision = nextRevision(in: &state)
            set(Entry(
                badge: badge,
                host: entry.host,
                version: entry.version,
                fetchedAtNanoseconds: instant,
                expiresAtNanoseconds: Self.adding(instant, Self.nanoseconds(from: configuration.defaultTTL)),
                revision: revision
            ), for: key, in: &state)
            if let version = entry.version {
                insertVersion(version, for: entry.host, in: &state)
            }
            cleanup(&state, at: instant)
        }
    }

    private func cleanup(_ state: inout State, at monotonicNanoseconds: Int64) {
        let expiredKeys = state.entries.filter { storedEntry in
            monotonicNanoseconds > Self.adding(
                storedEntry.value.expiresAtNanoseconds,
                Self.nanoseconds(from: configuration.staleRetention)
            )
        }.map { $0.key }
        for key in expiredKeys {
            remove(key, from: &state)
        }

        guard state.entries.count > configuration.maxEntries else {
            return
        }

        let overflow = state.entries.count - configuration.maxEntries
        let keys = state.entries
            .sorted { lhs, rhs in lhs.value.fetchedAtNanoseconds < rhs.value.fetchedAtNanoseconds }
            .prefix(overflow)
            .map { $0.key }

        for key in keys {
            remove(key, from: &state)
        }
    }

    private func remove(_ key: StorageKey, from state: inout State) {
        removeEntry(for: key, from: &state)
        guard case .hostVersion(let host, let version) = key else {
            return
        }

        removeVersion(version, for: host, from: &state)
    }

    private func storedEntry(for key: StorageKey, in state: State) -> Entry? {
        guard let index = state.entries.firstIndex(where: { $0.key == key }) else {
            return nil
        }
        return state.entries[index].value
    }

    private func set(_ entry: Entry, for key: StorageKey, in state: inout State) {
        if let index = state.entries.firstIndex(where: { $0.key == key }) {
            state.entries[index].value = entry
        } else {
            state.entries.append(StoredEntry(key: key, value: entry))
        }
    }

    private func removeEntry(for key: StorageKey, from state: inout State) {
        guard let index = state.entries.firstIndex(where: { $0.key == key }) else {
            return
        }
        state.entries.remove(at: index)
    }

    private func versions(for host: Host, in state: State) -> [Version] {
        guard let index = state.versionsByHost.firstIndex(where: { $0.host == host }) else {
            return []
        }
        return state.versionsByHost[index].versions
    }

    private func setVersions(_ versions: [Version], for host: Host, in state: inout State) {
        if let index = state.versionsByHost.firstIndex(where: { $0.host == host }) {
            if versions.isEmpty {
                state.versionsByHost.remove(at: index)
            } else {
                state.versionsByHost[index].versions = versions
            }
        } else if !versions.isEmpty {
            state.versionsByHost.append(HostVersions(host: host, versions: versions))
        }
    }

    private func insertVersion(_ version: Version, for host: Host, in state: inout State) {
        var currentVersions = versions(for: host, in: state)
        if !currentVersions.contains(version) {
            currentVersions.append(version)
            setVersions(currentVersions, for: host, in: &state)
        }
    }

    private func removeVersion(_ version: Version, for host: Host, from state: inout State) {
        let remainingVersions = versions(for: host, in: state).filter { $0 != version }
        setVersions(remainingVersions, for: host, in: &state)
    }

    private func nextRevision(in state: inout State) -> UInt64 {
        let revision = state.nextRevision
        state.nextRevision &+= 1
        return revision
    }

    private func readStorage<Value>(_ body: (State) -> Value) -> Value {
        storage.withLock { state in
            body(state)
        }
    }

    private func updateStorage<Value>(_ body: (inout State) -> Value) -> Value {
        storage.withLock { state in
            body(&state)
        }
    }

#if !hasFeature(Embedded)
    private static func defaultMonotonicNanoseconds() -> @Sendable () -> Int64 {
        let clock = ContinuousClock()
        let origin = clock.now
        return {
            nanoseconds(from: origin.duration(to: clock.now))
        }
    }
#endif

    fileprivate static func nanoseconds(from duration: Duration) -> Int64 {
        let components = duration.components
        let (secondsNanoseconds, secondsOverflow) = components.seconds.multipliedReportingOverflow(
            by: 1_000_000_000
        )
        if secondsOverflow {
            return components.seconds >= 0 ? Int64.max : Int64.min
        }

        let attosecondNanoseconds = components.attoseconds / 1_000_000_000
        let (total, overflow) = secondsNanoseconds.addingReportingOverflow(attosecondNanoseconds)
        if overflow {
            return secondsNanoseconds >= 0 ? Int64.max : Int64.min
        }
        return total
    }

    fileprivate static func adding(_ lhs: Int64, _ rhs: Int64) -> Int64 {
        let (sum, overflow) = lhs.addingReportingOverflow(rhs)
        if overflow {
            return rhs >= 0 ? Int64.max : Int64.min
        }
        return sum
    }
}

extension Cache: Caching {}

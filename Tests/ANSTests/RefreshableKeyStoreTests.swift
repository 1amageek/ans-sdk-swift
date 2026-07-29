import Testing
import ANS

@Suite("RefreshableKeyStore")
struct RefreshableKeyStoreTests {
    @Test(.timeLimit(.minutes(1)))
    func concurrentOnDemandRefreshIsSingleFlight() async throws {
        let artifacts = CountingArtifacts()
        let store = SCITTRefreshableKeyStore(
            initial: try SCITTKeyStore(rootKeys: []),
            artifacts: artifacts,
            currentUnixTime: { 100 }
        )

        async let first = store.refreshIfCooldownElapsed()
        async let second = store.refreshIfCooldownElapsed()
        let results = try await (first, second)

        #expect(results.0 != results.1)
        #expect(await artifacts.rootKeyCalls() == 1)
        #expect(store.lastRefreshedAt == 100)
    }

    @Test(.timeLimit(.minutes(1)))
    func cooldownPreventsRepeatedOnDemandFetch() async throws {
        let artifacts = CountingArtifacts()
        let store = SCITTRefreshableKeyStore(
            initial: try SCITTKeyStore(rootKeys: []),
            artifacts: artifacts,
            currentUnixTime: { 100 }
        )

        #expect(try await store.refreshIfCooldownElapsed())
        #expect(!(try await store.refreshIfCooldownElapsed()))
        #expect(await artifacts.rootKeyCalls() == 1)
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsInvalidRefreshConfiguration() {
        #expect(throws: SCITTRefreshableKeyStore.ConfigurationError.self) {
            _ = try SCITTRefreshableKeyStore.Configuration(onDemandCooldown: .seconds(-1))
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsNonPositiveBackgroundInterval() throws {
        let store = SCITTRefreshableKeyStore(static: try SCITTKeyStore(rootKeys: []))

        #expect(throws: SCITTRefreshableKeyStore.ConfigurationError.self) {
            _ = try store.startBackgroundRefresh(interval: .zero, onError: { _ in })
        }
    }
}

private actor CountingArtifacts: SCITTArtifactFetching {
    private var rootCalls = 0

    func receipt(agentID: Agent.ID) async throws(ANSFailure) -> Bytes {
        throw .dependency(type: "RefreshArtifactError", message: "unsupported")
    }

    func statusToken(agentID: Agent.ID) async throws(ANSFailure) -> Bytes {
        throw .dependency(type: "RefreshArtifactError", message: "unsupported")
    }

    func rootKeys() async throws(ANSFailure) -> [RootKey] {
        rootCalls += 1
        do {
            try await Task.sleep(for: .milliseconds(20))
        } catch {
            throw ANSFailure(capturing: error)
        }
        return []
    }

    func rootKeyCalls() -> Int {
        rootCalls
    }
}

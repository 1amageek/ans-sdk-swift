import Synchronization
import Testing
import ANS

@Suite("SCITTHeaderSupplier")
struct SCITTHeaderSupplierTests {
    @Test(.timeLimit(.minutes(1)))
    func currentHeadersFetchesVerifiesAndEncodesArtifacts() async throws {
        let clock = Mutex(Int64(100))
        let artifacts = StaticArtifacts(receipt: [1, 2, 3], statusToken: [4, 5, 6])
        let verifier = StaticSCITTVerifier(expiresAt: 200)
        let supplier = SCITTHeaderSupplier(
            agentID: Agent.ID(rawValue: "00000000-0000-0000-0000-000000000001"),
            artifacts: artifacts,
            verifier: verifier,
            currentUnixTime: { clock.withLock { $0 } }
        )

        let headers = await supplier.currentHeaders()

        #expect(headers.httpHeaders()[SCITTHeaders.receiptHeaderName] == "AQID")
        #expect(headers.httpHeaders()[SCITTHeaders.statusTokenHeaderName] == "BAUG")
        #expect(await artifacts.receiptCalls() == 1)
        #expect(await artifacts.statusTokenCalls() == 1)
        #expect(await verifier.receiptCalls() == 1)
        #expect(await verifier.tokenCalls() == 1)
        #expect(await supplier.healthy())
    }

    @Test(.timeLimit(.minutes(1)))
    func currentHeadersSuppressesExpiredStatusToken() async throws {
        let clock = Mutex(Int64(100))
        let artifacts = StaticArtifacts(receipt: [1, 2, 3], statusToken: [4, 5, 6])
        let verifier = StaticSCITTVerifier(expiresAt: 101)
        let supplier = SCITTHeaderSupplier(
            agentID: Agent.ID(rawValue: "00000000-0000-0000-0000-000000000001"),
            artifacts: artifacts,
            verifier: verifier,
            currentUnixTime: { clock.withLock { $0 } }
        )

        _ = await supplier.currentHeaders()
        clock.withLock { $0 = 102 }

        let headers = await supplier.currentHeaders()

        #expect(headers.httpHeaders()[SCITTHeaders.receiptHeaderName] == nil)
        #expect(headers.httpHeaders()[SCITTHeaders.statusTokenHeaderName] == nil)
    }

    @Test(.timeLimit(.minutes(1)))
    func currentHeadersKeepsTokenWhenReceiptFetchFails() async throws {
        let clock = Mutex(Int64(100))
        let artifacts = StaticArtifacts(receipt: nil, statusToken: [4, 5, 6])
        let verifier = StaticSCITTVerifier(expiresAt: 200)
        let supplier = SCITTHeaderSupplier(
            agentID: Agent.ID(rawValue: "00000000-0000-0000-0000-000000000001"),
            artifacts: artifacts,
            verifier: verifier,
            currentUnixTime: { clock.withLock { $0 } }
        )

        let headers = await supplier.currentHeaders()

        #expect(headers.httpHeaders()[SCITTHeaders.receiptHeaderName] == nil)
        #expect(headers.httpHeaders()[SCITTHeaders.statusTokenHeaderName] == "BAUG")
        #expect(await artifacts.receiptCalls() == 1)
        #expect(await artifacts.statusTokenCalls() == 1)
        #expect(await verifier.receiptCalls() == 0)
        #expect(await verifier.tokenCalls() == 1)
        #expect(!(await supplier.healthy()))
        #expect(await supplier.latestError() != nil)
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsNonPositiveRefreshInterval() {
        #expect(throws: SCITTHeaderSupplier.ConfigurationError.self) {
            _ = try SCITTHeaderSupplier.Configuration(minimumRefreshInterval: .zero)
        }
    }
}

private actor StaticArtifacts: SCITTArtifactFetching {
    private let receiptBytes: Bytes?
    private let statusTokenBytes: Bytes?
    private var receiptCount = 0
    private var statusTokenCount = 0

    init(receipt: Bytes?, statusToken: Bytes?) {
        self.receiptBytes = receipt
        self.statusTokenBytes = statusToken
    }

    func receipt(agentID: Agent.ID) async throws(ANSFailure) -> Bytes {
        receiptCount += 1
        guard let receiptBytes else {
            throw .dependency(type: "ArtifactError", message: "unavailable")
        }
        return receiptBytes
    }

    func statusToken(agentID: Agent.ID) async throws(ANSFailure) -> Bytes {
        statusTokenCount += 1
        guard let statusTokenBytes else {
            throw .dependency(type: "ArtifactError", message: "unavailable")
        }
        return statusTokenBytes
    }

    func rootKeys() async throws(ANSFailure) -> [RootKey] {
        []
    }

    func receiptCalls() -> Int {
        receiptCount
    }

    func statusTokenCalls() -> Int {
        statusTokenCount
    }
}

private actor StaticSCITTVerifier: SCITTVerifying {
    private let expiresAt: Int64
    private var receipts = 0
    private var tokens = 0

    init(expiresAt: Int64) {
        self.expiresAt = expiresAt
    }

    func verifyReceipt(_ bytes: Bytes) async throws(ANSFailure) -> VerifiedReceipt {
        receipts += 1
        do {
            let token = try verifiedToken(exp: expiresAt)
            return try VerifiedReceipt(
                treeSize: 1,
                leafIndex: 0,
                rootHash: Bytes(repeating: 1, count: 32),
                eventBytes: bytes,
                subject: ReceiptSubject(agentID: token.payload.agentID, name: token.payload.name),
                keyID: [1, 2, 3, 4]
            )
        } catch {
            throw ANSFailure(capturing: error)
        }
    }

    func verifyStatusToken(_ bytes: Bytes) async throws(ANSFailure) -> VerifiedStatusToken {
        tokens += 1
        do {
            return try verifiedToken(exp: expiresAt)
        } catch {
            throw ANSFailure(capturing: error)
        }
    }

    func receiptCalls() -> Int {
        receipts
    }

    func tokenCalls() -> Int {
        tokens
    }
}

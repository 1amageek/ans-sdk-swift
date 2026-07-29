import Testing
@testable import ANS

@Suite("SCITTVerifier")
struct SCITTVerifierTests {
    @Test(.timeLimit(.minutes(1)))
    func decodesStrictStatusTokenPayload() throws {
        let payload = try SCITTVerifier.decodeStatusPayload(Bytes(statusPayload()))

        #expect(payload.agentID.rawValue == "00000000-0000-0000-0000-000000000001")
        #expect(payload.status == .active)
        #expect(payload.issuedAt == 100)
        #expect(payload.expiresAt == 200)
        #expect(payload.validIdentityCertificates.first?.kind == .identity)
        #expect(payload.validServerCertificates.first?.kind == .server)
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsUnknownOrNonCanonicalStatus() {
        for status in ["ACTIVE_UNKNOWN", "active"] {
            #expect(throws: SCITTError.self) {
                _ = try SCITTVerifier.decodeStatusPayload(Bytes(statusPayload(status: status)))
            }
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsNonUUIDAgentID() {
        #expect(throws: SCITTError.self) {
            _ = try SCITTVerifier.decodeStatusPayload(Bytes(statusPayload(agentID: "agent-1")))
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsCertificateInWrongSet() {
        #expect(throws: SCITTError.self) {
            _ = try SCITTVerifier.decodeStatusPayload(
                Bytes(statusPayload(identityKind: SCITTCertificateEntry.Kind.server.rawValue))
            )
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsMalformedCertificateEntry() {
        #expect(throws: SCITTError.self) {
            _ = try SCITTVerifier.decodeStatusPayload(Bytes(statusPayload(identityKind: nil)))
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsExpirationBeforeIssueTime() {
        #expect(throws: SCITTError.self) {
            _ = try SCITTVerifier.decodeStatusPayload(Bytes(statusPayload(issuedAt: 201, expiresAt: 200)))
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsIntegerAndTextAliasesForSameField() {
        #expect(throws: SCITTError.self) {
            _ = try SCITTVerifier.decodeStatusPayload(
                Bytes(statusPayload(includesAgentIDAlias: true))
            )
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func decodesReceiptSubjectFromBadgeEnvelope() throws {
        let bytes = Array(
            """
            {"payload":{"producer":{"event":{"ansId":"00000000-0000-0000-0000-000000000001","ansName":"ans://v1.0.0.agent.example.com"}}}}
            """.utf8
        )

        let subject = try SCITTVerifier.decodeReceiptSubject(Bytes(bytes))

        #expect(subject.agentID.rawValue == "00000000-0000-0000-0000-000000000001")
        #expect(subject.name.rawValue == "ans://v1.0.0.agent.example.com")
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsReceiptWithoutANSSubject() {
        #expect(throws: SCITTError.self) {
            _ = try SCITTVerifier.decodeReceiptSubject(Bytes(Array("{\"eventType\":\"AGENT_REGISTERED\"}".utf8)))
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func verifiedArtifactsRejectInvalidConstruction() throws {
        let payload = try SCITTVerifier.decodeStatusPayload(Bytes(statusPayload()))
        let subject = ReceiptSubject(agentID: payload.agentID, name: payload.name)

        #expect(throws: SCITTError.self) {
            _ = try VerifiedStatusToken(payload: payload, keyID: [1, 2, 3])
        }
        #expect(throws: SCITTError.self) {
            _ = try VerifiedReceipt(
                treeSize: 1,
                leafIndex: 0,
                rootHash: [1],
                eventBytes: [1],
                subject: subject,
                keyID: [1, 2, 3, 4]
            )
        }
        #expect(throws: SCITTError.self) {
            _ = try RootKey(id: "invalid", spkiDER: [])
        }
    }
}

private func statusPayload(
    agentID: String = "00000000-0000-0000-0000-000000000001",
    status: String = "ACTIVE",
    issuedAt: UInt64 = 100,
    expiresAt: UInt64 = 200,
    identityKind: String? = SCITTCertificateEntry.Kind.identity.rawValue,
    serverKind: String? = SCITTCertificateEntry.Kind.server.rawValue,
    includesAgentIDAlias: Bool = false
) -> [UInt8] {
    let identityEntry = certificateEntry(kind: identityKind, fingerprintByte: 1)
    let serverEntry = certificateEntry(kind: serverKind, fingerprintByte: 2)
    var fields = [
        (cborUnsigned(1), cborText(agentID)),
        (cborUnsigned(2), cborText(status)),
        (cborUnsigned(3), cborUnsigned(issuedAt)),
        (cborUnsigned(4), cborUnsigned(expiresAt)),
        (cborUnsigned(5), cborText("ans://v1.0.0.agent.example.com")),
        (cborUnsigned(6), cborArray([identityEntry])),
        (cborUnsigned(7), cborArray([serverEntry])),
        (cborUnsigned(8), cborMap([])),
    ]
    if includesAgentIDAlias {
        fields.append((cborText("agent_id"), cborText(agentID)))
    }
    return cborMap(fields)
}

private func certificateEntry(kind: String?, fingerprintByte: UInt8) -> [UInt8] {
    var fields = [
        (cborUnsigned(1), cborBytes([UInt8](repeating: fingerprintByte, count: 32))),
    ]
    if let kind {
        fields.append((cborUnsigned(2), cborText(kind)))
    }
    return cborMap(fields)
}

private func cborUnsigned(_ value: UInt64) -> [UInt8] {
    cborHeader(major: 0, count: value)
}

private func cborText(_ value: String) -> [UInt8] {
    let bytes = Array(value.utf8)
    return cborHeader(major: 3, count: UInt64(bytes.count)) + bytes
}

private func cborBytes(_ value: [UInt8]) -> [UInt8] {
    cborHeader(major: 2, count: UInt64(value.count)) + value
}

private func cborArray(_ values: [[UInt8]]) -> [UInt8] {
    cborHeader(major: 4, count: UInt64(values.count)) + values.flatMap { $0 }
}

private func cborMap(_ values: [([UInt8], [UInt8])]) -> [UInt8] {
    cborHeader(major: 5, count: UInt64(values.count)) + values.flatMap { $0.0 + $0.1 }
}

private func cborHeader(major: UInt8, count: UInt64) -> [UInt8] {
    let prefix = major << 5
    if count < 24 {
        return [prefix | UInt8(count)]
    }
    if count <= UInt64(UInt8.max) {
        return [prefix | 24, UInt8(count)]
    }
    return [prefix | 25, UInt8((count >> 8) & 0xFF), UInt8(count & 0xFF)]
}

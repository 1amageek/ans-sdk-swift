import Crypto
import Testing
@testable import ANS

@Suite("SpecCompliance")
struct SpecComplianceTests {
    @Test(.timeLimit(.minutes(1)))
    func decodesV3BadgeWithMultipleCertsAndVersionlessName() throws {
        let server1 = try Fingerprint.sha256(bytes: [1])
        let server2 = try Fingerprint.sha256(bytes: [2])
        let identity = try Fingerprint.sha256(bytes: [3])
        let json = """
        {
          "schemaVersion": "V3",
          "status": "ACTIVE",
          "signature": "sig",
          "payload": {
            "logId": "0193f1a2-9c00-7d11-8aaa-000000000001",
            "producer": {
              "keyId": "ra-1:1",
              "signature": "prod-sig",
              "event": {
                "ansId": "00000000-0000-0000-0000-000000000001",
                "ansName": "ans://agent.example.com",
                "eventType": "AGENT_RENEWED",
                "expiresAt": "2027-01-01T00:00:00Z",
                "agent": { "host": "agent.example.com" },
                "attestations": {
                  "serverCerts": [
                    { "fingerprint": "\(server1.rawValue)", "type": "X509-DV-SERVER", "notAfter": "2027-01-01T00:00:00Z" },
                    { "fingerprint": "\(server2.rawValue)", "type": "X509-OV-SERVER", "notAfter": "2027-06-01T00:00:00Z" }
                  ],
                  "identityCerts": [
                    { "fingerprint": "\(identity.rawValue)", "type": "X509-EXTERNAL", "notAfter": "2027-01-01T00:00:00Z", "issuerRevocationStatus": "good", "sharedKey": false }
                  ],
                  "metadataHashes": { "A2A": "\(server1.rawValue)" }
                }
              }
            }
          }
        }
        """

        let badge = try JSON.decode(Badge.self, from: Bytes(Array(json.utf8)))
        #expect(badge.name?.version == nil)
        #expect(badge.name?.rawValue == "ans://agent.example.com")
        #expect(badge.serverFingerprints == [server1, server2])
        #expect(badge.identityFingerprints == [identity])
        #expect(badge.matchesServerFingerprint(server2))
        #expect(badge.matchesIdentityFingerprint(identity))
        #expect(badge.metadataHashes["A2A"] == server1.rawValue)

        let outcome = BadgeVerifier().verifyServer(
            host: try Host(rawValue: "agent.example.com"),
            fingerprint: server2,
            badge: badge
        )
        #expect(outcome == .verified(.badge(badge)))
    }

    @Test(.timeLimit(.minutes(1)))
    func decodesRevokedBadgeWithoutAttestationsAndRejectsVerifiedAgentStatus() throws {
        let json = """
        {
          "schemaVersion": "V3",
          "status": "REVOKED",
          "signature": "sig",
          "payload": {
            "logId": "0193f1a2-9c00-7d11-8aaa-000000000002",
            "producer": {
              "keyId": "ra-1:1",
              "signature": "prod-sig",
              "event": {
                "ansId": "00000000-0000-0000-0000-000000000001",
                "ansName": "ans://agent.example.com",
                "eventType": "AGENT_REVOKED",
                "agent": { "host": "agent.example.com" }
              }
            }
          }
        }
        """

        let badge = try JSON.decode(Badge.self, from: Bytes(Array(json.utf8)))
        #expect(badge.status == .revoked)
        #expect(badge.serverFingerprints.isEmpty)
        #expect(!Badge.Status.verified.allowsConnection)
        #expect(!Badge.Status.unknown.allowsConnection)
    }

    @Test(.timeLimit(.minutes(1)))
    func statusTokenAcceptsExternalAndOVEVKindsAndRejectsEqualIatExp() throws {
        let host = try Host(rawValue: "agent.example.com")
        let name = Name(host: host)
        let fp1 = try Fingerprint.sha256(bytes: [10])
        let fp2 = try Fingerprint.sha256(bytes: [20])

        let payload = try StatusTokenPayload(
            agentID: Agent.ID(rawValue: "00000000-0000-0000-0000-000000000001"),
            name: name,
            status: .active,
            issuedAt: 100,
            expiresAt: 200,
            validIdentityCertificates: [
                SCITTCertificateEntry(fingerprint: fp1, kind: .external),
                SCITTCertificateEntry(fingerprint: fp2, kind: .identityDV),
            ],
            validServerCertificates: [
                SCITTCertificateEntry(fingerprint: fp1, kind: .serverOV),
                SCITTCertificateEntry(fingerprint: fp2, kind: .serverEV),
            ]
        )
        #expect(payload.matchesIdentityCertificate(fp1))
        #expect(payload.matchesServerCertificate(fp2))

        #expect(throws: SCITTError.self) {
            try StatusTokenPayload(
                agentID: Agent.ID(rawValue: "00000000-0000-0000-0000-000000000001"),
                name: name,
                status: .active,
                issuedAt: 100,
                expiresAt: 100
            )
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func rootKeyC2SPRejectsMismatchedKeyHashAndKeyStoreDetectsSPKICollision() throws {
        let key1 = P256.Signing.PrivateKey()
        let spki1 = Bytes(key1.publicKey.derRepresentation)
        let badLine = "tl.example.com+00000000+\(Base64.encode(Bytes([0x02] + spki1.copyBytes())))"

        #expect(throws: SCITTError.self) {
            try RootKey(c2sp: badLine)
        }

        let kid1 = Bytes(Array(SHA256.hash(data: spki1.copyBytes()).prefix(4)))
        let goodLine = "tl.example.com+\(hexString(kid1))+\(Base64.encode(Bytes([0x02] + spki1.copyBytes())))"
        let rootKey = try RootKey(c2sp: goodLine)
        #expect(rootKey.keyID == kid1)

        // Merging a key with the same keyID under a different origin name must report a collision (ANS-6 §4.5).
        let store = try SCITTKeyStore(rootKeys: [rootKey])
        let collidingLine = "other-tl.example.com+\(hexString(kid1))+\(Base64.encode(Bytes([0x02] + spki1.copyBytes())))"
        let (mergedStore, mergeResult) = store.merging(c2spLines: [collidingLine])
        #expect(mergedStore.count == 1)
        #expect(mergeResult.collisions == [hexString(kid1)])
        #expect(mergeResult.skippedDuplicate == 1)
    }

    @Test(.timeLimit(.minutes(1)))
    func merkleProofDecodesTLJSONAndVerifiesRFC9162() throws {
        let leaf0: Bytes = [0x61]
        let leaf1: Bytes = [0x62]
        let leaf2: Bytes = [0x63]
        let h0 = MerkleProof.leafHash(leaf0)
        let h1 = MerkleProof.leafHash(leaf1)
        let h2 = MerkleProof.leafHash(leaf2)
        let h01 = MerkleProof.nodeHash(left: h0, right: h1)
        let root = MerkleProof.nodeHash(left: h01, right: h2)

        let json = """
        {
          "leafIndex": 1,
          "treeSize": 3,
          "leafHash": "\(hexString(h1))",
          "rootHash": "\(Base64.encode(root))",
          "path": ["\(Base64.encode(h0))", "\(Base64.encode(h2))"],
          "treeVersion": 1
        }
        """

        let proof = try JSON.decode(MerkleProof.self, from: Bytes(Array(json.utf8)))
        #expect(proof.verify(leafBytes: leaf1))
        #expect(!proof.verify(leafBytes: leaf0))
    }

    @Test(.timeLimit(.minutes(1)))
    func registryV2SupportsVersionlessDiscoveryProfilesRenewalCompletedAndRetire() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let endpoint = Endpoint(
            url: try URI(rawValue: "https://agent.example.com/a2a"),
            protocolKind: .a2a,
            transports: []
        )
        let request = try Registration.Request(
            displayName: "Agent",
            host: host,
            endpoints: [endpoint],
            version: nil,
            identityCertificatePEM: "-----BEGIN CERTIFICATE-----\nID\n-----END CERTIFICATE-----",
            serverCSRPEM: "-----BEGIN CERTIFICATE REQUEST-----\nSRV\n-----END CERTIFICATE REQUEST-----",
            discoveryProfiles: [WireValue("ANS_TXT")]
        )

        let transport = RecordingSpecTransport { req in
            switch (req.method, req.uri.path) {
            case (.post, "/v2/ans/agents"):
                let bodyText = String(decoding: req.body, as: UTF8.self)
                #expect(bodyText.contains("\"discoveryProfiles\":[\"ANS_TXT\"]"))
                #expect(bodyText.contains("\"identityCertificatePEM\""))
                #expect(!bodyText.contains("\"version\""))
                return Response(
                    statusCode: 202,
                    body: Bytes(Array("""
                    {"agentId":"00000000-0000-0000-0000-000000000001","status":"PENDING_VALIDATION","ansName":"ans://agent.example.com","nextSteps":[]}
                    """.utf8))
                )
            case (.post, "/v2/ans/agents/00000000-0000-0000-0000-000000000001/certificates/server/renewal"):
                return Response(
                    statusCode: 202,
                    body: Bytes(Array("""
                    {"renewalType":"SERVER_BYOC","status":"COMPLETED"}
                    """.utf8))
                )
            case (.delete, let path) where path.hasPrefix("/v2/ans/agents/00000000-0000-0000-0000-000000000001/certificates/identity/"):
                return Response(statusCode: 202)
            case (.post, "/v2/ans/agents/00000000-0000-0000-0000-000000000001/certificates/identity"):
                let fp = try! Fingerprint.sha256(bytes: [1, 2, 3])
                return Response(
                    statusCode: 202,
                    body: Bytes(Array("{\"fingerprint\":\"\(fp.rawValue)\"}".utf8))
                )
            default:
                return Response(statusCode: 404)
            }
        }

        let client = Client(
            configuration: Configuration(registryBaseURI: try URI(rawValue: "https://api.example.com/v2")),
            transport: transport
        )
        let registry = RegistryClient(client: client)
        let agentID = Agent.ID(rawValue: "00000000-0000-0000-0000-000000000001")

        let pending = try await registry.registerAgent(request)
        #expect(pending.agent.name?.rawValue == "ans://agent.example.com")

        let renewal = try await registry.submitServerCertificateRenewal(
            agentID: agentID,
            request: Renewal.Request(serverCertificatePEM: "PEM")
        )
        #expect(renewal.status == Registration.Status(rawValue: "COMPLETED"))
        #expect(renewal.expiresAt == nil)
        #expect(renewal.nextStep == nil)

        let idResult = try await registry.submitIdentityCertificate(
            agentID: agentID,
            request: Registration.IdentityCertificateSubmission(identityCertificatePEM: "PEM")
        )
        guard case .binding = idResult else {
            Issue.record("Expected BYOC binding result")
            return
        }

        let fp = try Fingerprint.sha256(bytes: [1, 2, 3])
        try await registry.retireCertificate(agentID: agentID, kind: .identity, fingerprint: fp)
    }

    @Test(.timeLimit(.minutes(1)))
    func registrationRequestRejectsReservedPrefixVersionlessHostAndDuplicateProtocol() throws {
        let reservedHost = try Host(rawValue: "v1.2.3.example.com")
        let ep1 = Endpoint(url: try URI(rawValue: "https://v1.2.3.example.com/a2a"), protocolKind: .a2a, transports: [])
        #expect(throws: ValidationError.reservedVersionPrefixHost(reservedHost)) {
            try Registration.Request(displayName: "A", host: reservedHost, endpoints: [ep1], version: nil)
        }

        let host = try Host(rawValue: "agent.example.com")
        let dup1 = Endpoint(url: try URI(rawValue: "https://agent.example.com/a1"), protocolKind: .a2a, transports: [])
        let dup2 = Endpoint(url: try URI(rawValue: "https://agent.example.com/a2"), protocolKind: .a2a, transports: [])
        #expect(throws: ValidationError.duplicateProtocol(.a2a)) {
            try Registration.Request(displayName: "A", host: host, endpoints: [dup1, dup2])
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func scittConnectionVerifierRejectsCrossTLArtifactsAndIdentityDNSMismatchAndExpectedAgentID() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let otherHost = try Host(rawValue: "other.example.com")
        let fp = try Fingerprint.sha256(bytes: [9, 9, 9])
        let agentID = Agent.ID(rawValue: "00000000-0000-0000-0000-000000000001")
        let wrongAgentID = Agent.ID(rawValue: "00000000-0000-0000-0000-000000000099")
        let payload = try StatusTokenPayload(
            agentID: agentID,
            name: Name(host: host),
            status: .active,
            issuedAt: 100,
            expiresAt: 200,
            validIdentityCertificates: [SCITTCertificateEntry(fingerprint: fp, kind: .identity)],
            validServerCertificates: [SCITTCertificateEntry(fingerprint: fp, kind: .server)]
        )

        // 1. Cross-TL receipt + status token rejected (different keyOrigin)
        let tokenTL1 = try VerifiedStatusToken(payload: payload, keyID: [1, 2, 3, 4], keyOrigin: "tl1.example.com")
        let receiptTL2 = try VerifiedReceipt(
            treeSize: 1,
            leafIndex: 0,
            rootHash: Bytes(repeating: 1, count: 32),
            eventBytes: [1],
            subject: ReceiptSubject(agentID: agentID, name: Name(host: host)),
            keyID: [1, 2, 3, 4],
            keyOrigin: "tl2.example.com"
        )
        let crossTLVerifier = SCITTConnectionVerifier(
            verifier: SpecStaticSCITTVerifier(token: tokenTL1, receipt: receiptTL2),
            currentUnixTime: { 150 }
        )
        let serverCert = CertificateIdentity(dnsNames: [host.rawValue], fingerprint: fp)
        do {
            _ = try await crossTLVerifier.verify(
                headers: SCITTHeaders(receipt: [1], statusToken: [2]),
                certificate: serverCert,
                host: host,
                role: .server,
                receiptPolicy: .strict
            )
            Issue.record("Expected cross-TL rejection")
        } catch let failure {
            guard case .scitt(.invalidToken) = failure else {
                Issue.record("Unexpected error: \(failure)")
                return
            }
        }

        // 2. Identity role rejects DNS SAN mismatch even when fingerprint matches
        let sameTLReceipt = try VerifiedReceipt(
            treeSize: 1,
            leafIndex: 0,
            rootHash: Bytes(repeating: 1, count: 32),
            eventBytes: [1],
            subject: ReceiptSubject(agentID: agentID, name: Name(host: host)),
            keyID: [1, 2, 3, 4],
            keyOrigin: "tl1.example.com"
        )
        let verifier = SCITTConnectionVerifier(
            verifier: SpecStaticSCITTVerifier(token: tokenTL1, receipt: sameTLReceipt),
            currentUnixTime: { 150 }
        )
        let wrongDNSCert = CertificateIdentity(dnsNames: [otherHost.rawValue], fingerprint: fp)
        do {
            _ = try await verifier.verify(
                headers: SCITTHeaders(receipt: [1], statusToken: [2]),
                certificate: wrongDNSCert,
                host: nil,
                role: .identity,
                receiptPolicy: .strict
            )
            Issue.record("Expected certificateHostMismatch for identity cert with wrong DNS SAN")
        } catch let failure {
            #expect(failure == .scitt(.certificateHostMismatch(expected: host, actual: otherHost)))
        }

        // 3. expectedAgentID mismatch rejected
        do {
            _ = try await verifier.verify(
                headers: SCITTHeaders(receipt: [1], statusToken: [2]),
                certificate: serverCert,
                host: host,
                expectedAgentID: wrongAgentID,
                role: .server,
                receiptPolicy: .strict
            )
            Issue.record("Expected invalidToken for expectedAgentID mismatch")
        } catch let failure {
            guard case .scitt(.invalidToken) = failure else {
                Issue.record("Unexpected error: \(failure)")
                return
            }
        }

        // 4. Forged receipt rejected under SCITTPolicy.withBadgeFallback (maps to .strict)
        #expect(SCITTPolicy.withBadgeFallback.receiptPolicy == .strict)
        #expect(SCITTPolicy.badgeWithSCITTEnhancement.receiptPolicy == .strict)
        #expect(SCITTPolicy.requireSCITT.receiptPolicy == .strict)
    }

    @Test(.timeLimit(.minutes(1)))
    func coseSign1RejectsUntaggedCBORArray() {
        // Untagged 4-element CBOR array: [h'', {}, null, h'']
        let untagged = Bytes([0x84, 0x40, 0xA0, 0xF6, 0x40])
        #expect(throws: SCITTError.self) {
            _ = try COSESign1(bytes: untagged)
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func verifierEvaluatesMultiBadgeProviderAndSkipsDANEForClientVerification() async throws {
        let host = try Host(rawValue: "shared.example.com")
        let fp1 = try Fingerprint.sha256(bytes: [1])
        let fp2 = try Fingerprint.sha256(bytes: [2])
        let badge1 = Badge(
            agentID: Agent.ID(rawValue: "00000000-0000-0000-0000-000000000001"),
            name: Name(version: try Version("1.0.0"), host: host),
            host: host,
            status: .active,
            serverFingerprint: fp1
        )
        let badge2 = Badge(
            agentID: Agent.ID(rawValue: "00000000-0000-0000-0000-000000000002"),
            name: Name(version: try Version("2.0.0"), host: host),
            host: host,
            status: .active,
            serverFingerprint: fp2,
            identityFingerprint: fp2
        )

        let multiProvider = SpecMultiBadgeProvider(badges: [badge1, badge2])
        let failingDNS = FailingTLSAResolver()
        let verifier = Verifier(
            provider: multiProvider,
            dnsResolver: failingDNS,
            danePolicy: .required
        )

        // Multi-badge server verification matches the 2nd badge on the shared host.
        let serverVerifier = Verifier(provider: multiProvider)
        let serverCert2 = CertificateIdentity(dnsNames: [host.rawValue], fingerprint: fp2)
        let serverOutcome = try await serverVerifier.verifyServer(
            host: host,
            certificate: serverCert2,
            expectedAgentID: badge2.agentID
        )
        #expect(serverOutcome == .verified(.badge(badge2)))

        // Client verification must NOT invoke DANE even when danePolicy == .required.
        let clientCert = CertificateIdentity(
            dnsNames: [host.rawValue],
            uriNames: ["ans://v2.0.0.shared.example.com"],
            fingerprint: fp2
        )
        let clientOutcome = try await verifier.verifyClient(certificate: clientCert)
        #expect(clientOutcome == .verified(.badge(badge2)))
    }

    @Test(.timeLimit(.minutes(1)))
    func agentClientSkipsPrefetchUnderRequireSCITTAndRejectsDuplicateSCITTHeaders() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let key = P256.Signing.PrivateKey()
        let certDER = makeTestX509CertificateDER(
            publicKey: key.publicKey,
            notBeforeUTCTime: "250101000000Z",
            notAfterUTCTime: "261231235959Z",
            dnsSANs: ["agent.example.com"],
            uriSANs: [],
            keyUsageBits: 0x80,
            ekuOIDs: []
        )
        let certID = try CertificateIdentity(derBytes: certDER)
        let agentID = Agent.ID(rawValue: "00000000-0000-0000-0000-000000000001")
        let payload = try StatusTokenPayload(
            agentID: agentID,
            name: Name(host: host),
            status: .active,
            issuedAt: 1_750_000_000 - 60,
            expiresAt: 1_750_000_000 + 3600,
            validServerCertificates: [SCITTCertificateEntry(fingerprint: certID.fingerprint, kind: .server)]
        )
        let token = try VerifiedStatusToken(payload: payload, keyID: [1, 2, 3, 4], keyOrigin: "tl.example.com")
        let receipt = try VerifiedReceipt(
            treeSize: 1,
            leafIndex: 0,
            rootHash: Bytes(repeating: 1, count: 32),
            eventBytes: [1],
            subject: ReceiptSubject(agentID: agentID, name: Name(host: host)),
            keyID: [1, 2, 3, 4],
            keyOrigin: "tl.example.com"
        )
        let scittVerifier = SCITTConnectionVerifier(
            verifier: SpecStaticSCITTVerifier(token: token, receipt: receipt),
            currentUnixTime: { 1_750_000_000 }
        )
        let badgeCounter = CountingBadgeProvider()
        let verifier = Verifier(
            provider: badgeCounter,
            badgeVerifier: BadgeVerifier(),
            scittConnectionVerifier: scittVerifier
        )

        // Duplicate X-ANS-Status-Token header via Response.headerList must be rejected.
        let dupTransport = RecordingSpecTransport { _ in
            Response(
                statusCode: 200,
                headerList: [
                    Response.Header(name: "X-ANS-Status-Token", value: Base64.encode([1, 2, 3])),
                    Response.Header(name: "x-ans-status-token", value: Base64.encode([4, 5, 6])),
                ],
                peerCertificateDER: certDER
            )
        }
        let client = AgentClient(transport: dupTransport, verifier: verifier, scittPolicy: .requireSCITT)
        do {
            _ = try await client.get(try URI(rawValue: "https://agent.example.com/ping"))
            Issue.record("Expected duplicate header rejection")
        } catch let failure as ANSFailure {
            #expect(failure == .scitt(.invalidToken("Duplicate X-ANS-Status-Token header")))
        }
        // Under .requireSCITT, zero DNS/TL badge lookups occurred.
        #expect(await badgeCounter.calls() == 0)
    }

    @Test(.timeLimit(.minutes(1)))
    func registryAndTransparencyLogV2EndpointsEncodeQueriesAndDecodeNewFields() async throws {
        let transport = RecordingSpecTransport { req in
            switch (req.method, req.uri.path) {
            case (.post, "/v2/ans/agents/00000000-0000-0000-0000-000000000001/domain-validation"):
                return Response(
                    statusCode: 200,
                    body: Bytes(Array("""
                    {"validationId":"val-1","domain":"agent.example.com","challenge":{"type":"DNS-01"}}
                    """.utf8))
                )
            case (.post, "/v2/ans/agents/00000000-0000-0000-0000-000000000001/verify-acme"):
                return Response(
                    statusCode: 200,
                    body: Bytes(Array("""
                    {"domain":"agent.example.com","method":"DNS_01","validatedAt":"2026-01-01T00:00:00Z","reusableUntil":"2026-02-01T00:00:00Z","reusable":true}
                    """.utf8))
                )
            case (.post, "/v2/ans/identities/id-1/verify-control"):
                let body = String(decoding: req.body, as: UTF8.self)
                #expect(body.contains("\"ethSignature\""))
                return Response(
                    statusCode: 200,
                    body: Bytes(Array("""
                    {"identityId":"id-1","kind":"ETH","value":"0xabc","status":"VERIFIED","createdAt":"2026-01-01T00:00:00Z"}
                    """.utf8))
                )
            case (.get, "/v2/ans/agents/00000000-0000-0000-0000-000000000001"):
                return Response(
                    statusCode: 200,
                    body: Bytes(Array("""
                    {
                      "agentId": "00000000-0000-0000-0000-000000000001",
                      "agentDisplayName": "Agent",
                      "agentHost": "agent.example.com",
                      "agentStatus": "ACTIVE",
                      "endpoints": [],
                      "domainValidation": { "domain": "agent.example.com", "method": "DNS_01", "validatedAt": "2026-01-01T00:00:00Z", "reusableUntil": "2026-02-01T00:00:00Z", "reusable": true },
                      "identities": [
                        { "identityId": "id-1", "kind": "ETH", "value": "0xabc", "linkedAt": "2026-01-01T00:00:00Z" }
                      ]
                    }
                    """.utf8))
                )
            case (.get, "/v1/log/checkpoint/history"):
                let query = req.uri.rawValue
                #expect(query.contains("limit=5"))
                #expect(query.contains("fromSize=10"))
                #expect(query.contains("toSize=50"))
                #expect(query.contains("order=ASC"))
                return Response(
                    statusCode: 200,
                    body: Bytes(Array("""
                    {
                      "checkpoints": [
                        {
                          "logSize": 10,
                          "rootHash": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                          "treeHeight": 4,
                          "checkpointFormat": "c2sp-tlog-checkpoint-v1",
                          "publicKeyPem": "-----BEGIN PUBLIC KEY-----\\nTEST\\n-----END PUBLIC KEY-----",
                          "signatures": [
                            { "signerName": "tl.example.com", "signatureType": "C2SP", "algorithm": "ES256", "keyHash": "01020304", "rawSignature": "AAAA" }
                          ]
                        }
                      ]
                    }
                    """.utf8))
                )
            default:
                return Response(statusCode: 404)
            }
        }

        let client = Client(
            configuration: Configuration(
                registryBaseURI: try URI(rawValue: "https://api.example.com/v2"),
                transparencyLogBaseURI: try URI(rawValue: "https://tl.example.com")
            ),
            transport: transport
        )
        let registry = RegistryClient(client: client)
        let tl = TransparencyLogClient(client: client)
        let agentID = Agent.ID(rawValue: "00000000-0000-0000-0000-000000000001")

        _ = try await registry.startDomainValidation(agentID: agentID)
        let verified = try await registry.verifyDomainChallenge(agentID: agentID, validationID: "val-1")
        #expect(verified.reusable == true)
        #expect(verified.domain.rawValue == "agent.example.com")

        let idStatus = try await registry.verifyIdentityControl(
            id: Identity.ID(rawValue: "id-1"),
            ethSignature: Identity.EthereumSignature(encoding: .eip191, signature: "0xsig")
        )
        #expect(idStatus.status == .verified)

        let agent = try await registry.agentDetails(id: agentID)
        #expect(agent.domainValidation != nil)
        #expect(agent.identities.first?.status == nil)

        let history = try await tl.checkpointHistory(
            query: CheckpointHistoryQuery(page: Page(limit: 5), fromSize: 10, toSize: 50, order: WireValue("ASC"))
        )
        #expect(history.checkpoints.count == 1)
        #expect(history.checkpoints.first?.treeHeight == 4)
        #expect(history.checkpoints.first?.signatures.first?.signerName == "tl.example.com")
    }

    @Test(.timeLimit(.minutes(1)))
    func mTLSClientVerificationRejectsServerOnlyEKUCertificate() throws {
        let key = P256.Signing.PrivateKey()
        let host = try Host(rawValue: "agent.example.com")
        let serverOnlyDER = makeTestX509CertificateDER(
            publicKey: key.publicKey,
            notBeforeUTCTime: "250101000000Z",
            notAfterUTCTime: "261231235959Z",
            dnsSANs: ["agent.example.com"],
            uriSANs: ["ans://agent.example.com"],
            keyUsageBits: 0x80,
            ekuOIDs: [[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]] // id-kp-serverAuth only
        )
        let cert = try CertificateIdentity(derBytes: serverOnlyDER)
        #expect(cert.permitsDPoPSigning)
        #expect(!cert.permitsMTLSClientAuth)

        let badge = Badge(
            agentID: Agent.ID(rawValue: "00000000-0000-0000-0000-000000000001"),
            name: Name(host: host),
            host: host,
            status: .active,
            serverFingerprint: cert.fingerprint,
            identityFingerprint: cert.fingerprint
        )
        let clientOutcome = BadgeVerifier().verifyClient(
            certificate: cert,
            badge: badge,
            currentUnixTime: 1_750_000_000
        )
        #expect(clientOutcome == .rejected(.certificateNotValidForClientAuth))

        // The same server-only EKU certificate MUST still succeed for server verification.
        let serverOutcome = BadgeVerifier().verifyServer(
            host: host,
            certificate: cert,
            badge: badge,
            currentUnixTime: 1_750_000_000
        )
        #expect(serverOutcome == .verified(.badge(badge)))
    }
}

private struct SpecStaticSCITTVerifier: SCITTVerifying {
    let token: VerifiedStatusToken
    let receipt: VerifiedReceipt

    func verifyReceipt(_ bytes: Bytes) async throws(ANSFailure) -> VerifiedReceipt { receipt }
    func verifyStatusToken(_ bytes: Bytes) async throws(ANSFailure) -> VerifiedStatusToken { token }
}

private struct SpecMultiBadgeProvider: MultiBadgeProviding, VersionedBadgeProviding {
    let badges: [Badge]

    func badge(for host: Host) async throws(ANSFailure) -> Badge? {
        badges.first(where: { $0.host == host })
    }

    func badge(for host: Host, version: Version) async throws(ANSFailure) -> Badge? {
        badges.first(where: { $0.host == host && $0.name?.version == version })
    }

    func badges(for host: Host) async throws(ANSFailure) -> [Badge] {
        badges.filter { $0.host == host }
    }
}

private struct FailingTLSAResolver: DNSResolving {
    func lookupBadgeRecords(for host: Host) async throws(ANSFailure) -> DNSLookupResult<BadgeRecord> {
        .notFound
    }

    func lookupTLSARecords(for host: Host, port: UInt16) async throws(ANSFailure) -> DNSLookupResult<TLSARecord> {
        .dnssecFailed
    }
}

private actor CountingBadgeProvider: BadgeProviding {
    private var count = 0

    func badge(for host: Host) async throws(ANSFailure) -> Badge? {
        count += 1
        return nil
    }

    func badge(for host: Host, version: Version?) async throws(ANSFailure) -> Badge? {
        count += 1
        return nil
    }

    func calls() -> Int { count }
}

private func hexString(_ bytes: Bytes) -> String {
    let digits = Array("0123456789abcdef".utf8)
    var out: [UInt8] = []
    out.reserveCapacity(bytes.count * 2)
    for byte in bytes {
        out.append(digits[Int(byte >> 4)])
        out.append(digits[Int(byte & 0x0F)])
    }
    return String(decoding: out, as: UTF8.self)
}

private struct RecordingSpecTransport: Transport {
    let handler: @Sendable (Request) -> Response

    func send(_ request: Request) async throws(ANSFailure) -> Response {
        handler(request)
    }
}

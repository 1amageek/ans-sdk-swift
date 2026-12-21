import Crypto
import Testing
@testable import ANS

@Suite("DPoP")
struct DPoPTests {
    private let fixedNow: Int64 = 1_750_000_000 // 2025-06-15T12:26:40Z
    private let validNotBefore = "250101000000Z" // 2025-01-01
    private let validNotAfter = "261231235959Z"  // 2026-12-31
    private let expiredNotAfter = "250601000000Z" // 2025-06-01 (before fixedNow)
    private let agentID = Agent.ID(rawValue: "00000000-0000-0000-0000-000000000042")

    @Test(.timeLimit(.minutes(1)))
    func verifiesRevision2ProofWithReceiptStatusTokenContentDigestAndOAuthATH() async throws {
        let key = P256.Signing.PrivateKey()
        let host = try Host(rawValue: "agent.example.com")
        let certDER = makeTestX509CertificateDER(
            publicKey: key.publicKey,
            notBeforeUTCTime: validNotBefore,
            notAfterUTCTime: validNotAfter,
            dnsSANs: ["agent.example.com"],
            uriSANs: [],
            keyUsageBits: 0x80, // digitalSignature
            ekuOIDs: [[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]] // id-kp-clientAuth
        )
        let certIdentity = try CertificateIdentity(derBytes: certDER)
        #expect(certIdentity.isValid(at: fixedNow))
        #expect(certIdentity.permitsDPoPSigning)

        let statusTokenBytes: Bytes = [0xAA, 0xBB, 0xCC, 0xDD]
        let receiptBytes: Bytes = [0x11, 0x22, 0x33, 0x44]
        let scittVerifier = try makeDPoPSCITTConnectionVerifier(
            agentID: agentID,
            name: Name(host: host),
            identityFingerprint: certIdentity.fingerprint,
            now: fixedNow
        )

        let signer = try DPoP.Signer(privateKey: key, certificateDER: certDER)
        let body: Bytes = Bytes(Array("{\"hello\":\"world\"}".utf8))
        let accessToken = "eyJhbGciOiJSUzI1NiJ9.payload.sig"
        let proof = try signer.sign(
            method: "POST",
            targetURI: "https://API.EXAMPLE.COM:443/v1/invoke?foo=bar#frag",
            content: body,
            agentID: agentID,
            statusTokenBytes: statusTokenBytes,
            accessToken: accessToken,
            revision: .v2,
            jti: "jti-001",
            issuedAt: fixedNow
        )

        let verifier = try DPoP.Verifier(
            trustedAuthorities: ["api.example.com"],
            scittConnectionVerifier: scittVerifier,
            replayCache: DPoPReplayCache(currentUnixTime: { [fixedNow] in fixedNow }),
            requireRevision2: true,
            requireReceipt: true,
            currentUnixTime: { [fixedNow] in fixedNow }
        )

        let headers: [(String, String)] = [
            ("DPoP", proof),
            ("Authorization", "DPoP \(accessToken)"),
            ("X-ANS-Status-Token", Base64.encode(statusTokenBytes)),
            ("X-SCITT-Receipt", Base64.encode(receiptBytes)),
        ]

        let result = try await verifier.verify(
            method: "POST",
            targetURI: "https://api.example.com/v1/invoke?ignored=1",
            headers: headers,
            content: body
        )

        #expect(result.revision == .v2)
        #expect(result.agentID == agentID)
        #expect(result.name == Name(host: host))
        #expect(result.tlOrigin == "tl.example.com")
        #expect(result.certificateFingerprint == certIdentity.fingerprint)
        #expect(result.jwkThumbprint == DPoP.jwkThumbprint(publicKey: key.publicKey))
        if case .verified(.scitt(_, let tier, _, _)) = result.outcome {
            #expect(tier == .fullSCITT)
        } else {
            Issue.record("Expected fullSCITT outcome, got \(result.outcome)")
        }

        // Replay of the same jti must be rejected.
        do {
            _ = try await verifier.verify(
                method: "POST",
                targetURI: "https://api.example.com/v1/invoke",
                headers: headers,
                content: body
            )
            Issue.record("Expected replayDetected")
        } catch let failure {
            #expect(failure == .dpop(.replayDetected))
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsConformanceHeaderVectors() async throws {
        let key = P256.Signing.PrivateKey()
        let host = try Host(rawValue: "agent.example.com")
        let certDER = makeTestX509CertificateDER(
            publicKey: key.publicKey,
            notBeforeUTCTime: validNotBefore,
            notAfterUTCTime: validNotAfter,
            dnsSANs: ["agent.example.com"],
            uriSANs: ["ans://agent.example.com"],
            keyUsageBits: 0x80,
            ekuOIDs: []
        )
        let certIdentity = try CertificateIdentity(derBytes: certDER)
        let statusTokenBytes: Bytes = [1, 2, 3, 4]
        let receiptBytes: Bytes = [5, 6, 7, 8]
        let scittVerifier = try makeDPoPSCITTConnectionVerifier(
            agentID: agentID,
            name: Name(host: host),
            identityFingerprint: certIdentity.fingerprint,
            now: fixedNow
        )
        let verifier = try DPoP.Verifier(
            trustedAuthorities: ["api.example.com"],
            scittConnectionVerifier: scittVerifier,
            replayCache: DPoPReplayCache(currentUnixTime: { [fixedNow] in fixedNow }),
            currentUnixTime: { [fixedNow] in fixedNow }
        )
        let (x, y) = p256Coords(key.publicKey)
        let basePayload: [String: JSONValue] = [
            "ans_profile": .number("2"),
            "ans_agent_id": .string(agentID.rawValue),
            "ans_status_digest": .string(DPoP.statusDigest(statusTokenBytes)),
            "ans_content_digest": .string(DPoP.contentDigest([])),
            "htm": .string("GET"),
            "htu": .string("https://api.example.com/resource"),
            "iat": .number(String(fixedNow)),
            "jti": .string("hdr-test-jti"),
        ]
        let baseSCITTHeaders: [(String, String)] = [
            ("X-ANS-Status-Token", Base64.encode(statusTokenBytes)),
            ("X-SCITT-Receipt", Base64.encode(receiptBytes)),
        ]

        // 1. Forbidden extra header parameter (`kid`) — ANS-6 §10
        let kidHeader: [String: JSONValue] = [
            "typ": .string("dpop+jwt"),
            "alg": .string("ES256"),
            "kid": .string("extra-kid"),
            "jwk": .object(["kty": .string("EC"), "crv": .string("P-256"), "x": .string(x), "y": .string(y)]),
            "x5c": .array([.string(Base64.encode(certDER))]),
        ]
        let kidProof = try signRawJWT(header: kidHeader, payload: basePayload, key: key)
        do {
            _ = try await verifier.verify(
                method: "GET",
                targetURI: "https://api.example.com/resource",
                headers: [("DPoP", kidProof)] + baseSCITTHeaders
            )
            Issue.record("Expected invalidHeader for kid")
        } catch let failure {
            guard case .dpop(.invalidHeader) = failure else {
                Issue.record("Unexpected error: \(failure)")
                return
            }
        }

        // 2. Multi-entry x5c — ANS-6 §10
        let multiX5CHeader: [String: JSONValue] = [
            "typ": .string("dpop+jwt"),
            "alg": .string("ES256"),
            "jwk": .object(["kty": .string("EC"), "crv": .string("P-256"), "x": .string(x), "y": .string(y)]),
            "x5c": .array([.string(Base64.encode(certDER)), .string(Base64.encode(certDER))]),
        ]
        let multiX5CProof = try signRawJWT(header: multiX5CHeader, payload: basePayload, key: key)
        do {
            _ = try await verifier.verify(
                method: "GET",
                targetURI: "https://api.example.com/resource",
                headers: [("DPoP", multiX5CProof)] + baseSCITTHeaders
            )
            Issue.record("Expected invalidHeader for multi-entry x5c")
        } catch let failure {
            guard case .dpop(.invalidHeader) = failure else {
                Issue.record("Unexpected error: \(failure)")
                return
            }
        }

        // 3. Private key `d` in jwk — ANS-6 §10
        let privJWKHeader: [String: JSONValue] = [
            "typ": .string("dpop+jwt"),
            "alg": .string("ES256"),
            "jwk": .object([
                "kty": .string("EC"),
                "crv": .string("P-256"),
                "x": .string(x),
                "y": .string(y),
                "d": .string(Base64.encodeURL(Array(key.rawRepresentation))),
            ]),
            "x5c": .array([.string(Base64.encode(certDER))]),
        ]
        let privJWKProof = try signRawJWT(header: privJWKHeader, payload: basePayload, key: key)
        do {
            _ = try await verifier.verify(
                method: "GET",
                targetURI: "https://api.example.com/resource",
                headers: [("DPoP", privJWKProof)] + baseSCITTHeaders
            )
            Issue.record("Expected invalidHeader for private key d")
        } catch let failure {
            guard case .dpop(.invalidHeader) = failure else {
                Issue.record("Unexpected error: \(failure)")
                return
            }
        }

        // 4. Duplicate DPoP header — ANS-6 §7.14
        let validProof = try DPoP.Signer(privateKey: key, certificateDER: certDER).sign(
            method: "GET",
            targetURI: "https://api.example.com/resource",
            agentID: agentID,
            statusTokenBytes: statusTokenBytes,
            jti: "dup-jti",
            issuedAt: fixedNow
        )
        do {
            _ = try await verifier.verify(
                method: "GET",
                targetURI: "https://api.example.com/resource",
                headers: [
                    ("DPoP", validProof),
                    ("dpop", validProof),
                ] + baseSCITTHeaders
            )
            Issue.record("Expected duplicateHeader")
        } catch let failure {
            #expect(failure == .dpop(.duplicateHeader("DPoP")))
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func verifiesUnknownPayloadClaimAndRejectsSubstitutedStatusTokenOrBadDigestWithoutConsumingJTI() async throws {
        let key = P256.Signing.PrivateKey()
        let host = try Host(rawValue: "agent.example.com")
        let certDER = makeTestX509CertificateDER(
            publicKey: key.publicKey,
            notBeforeUTCTime: validNotBefore,
            notAfterUTCTime: validNotAfter,
            dnsSANs: ["agent.example.com"],
            uriSANs: [],
            keyUsageBits: 0x80,
            ekuOIDs: []
        )
        let certIdentity = try CertificateIdentity(derBytes: certDER)
        let statusTokenBytes: Bytes = [10, 20, 30, 40]
        let otherStatusTokenBytes: Bytes = [99, 98, 97, 96]
        let receiptBytes: Bytes = [50, 60, 70, 80]
        let scittVerifier = try makeDPoPSCITTConnectionVerifier(
            agentID: agentID,
            name: Name(host: host),
            identityFingerprint: certIdentity.fingerprint,
            now: fixedNow
        )
        let verifier = try DPoP.Verifier(
            trustedAuthorities: ["api.example.com"],
            scittConnectionVerifier: scittVerifier,
            replayCache: DPoPReplayCache(currentUnixTime: { [fixedNow] in fixedNow }),
            currentUnixTime: { [fixedNow] in fixedNow }
        )

        let (x, y) = p256Coords(key.publicKey)
        let header: [String: JSONValue] = [
            "typ": .string("dpop+jwt"),
            "alg": .string("ES256"),
            "jwk": .object(["kty": .string("EC"), "crv": .string("P-256"), "x": .string(x), "y": .string(y)]),
            "x5c": .array([.string(Base64.encode(certDER))]),
        ]
        // Include an unknown payload claim — ANS-6 §10 says unknown payload claims are ignored.
        let payload: [String: JSONValue] = [
            "ans_profile": .number("2"),
            "ans_agent_id": .string(agentID.rawValue),
            "ans_status_digest": .string(DPoP.statusDigest(statusTokenBytes)),
            "ans_content_digest": .string(DPoP.contentDigest([])),
            "htm": .string("GET"),
            "htu": .string("https://api.example.com/items"),
            "iat": .number(String(fixedNow)),
            "jti": .string("shared-jti-check"),
            "future_ext": .string("ignored"),
        ]
        let proof = try signRawJWT(header: header, payload: payload, key: key)

        // Substituted status token must fail with statusDigestMismatch and NOT consume jti.
        do {
            _ = try await verifier.verify(
                method: "GET",
                targetURI: "https://api.example.com/items",
                headers: [
                    ("DPoP", proof),
                    ("X-ANS-Status-Token", Base64.encode(otherStatusTokenBytes)),
                    ("X-SCITT-Receipt", Base64.encode(receiptBytes)),
                ]
            )
            Issue.record("Expected statusDigestMismatch")
        } catch let failure {
            #expect(failure == .dpop(.statusDigestMismatch))
        }

        // Wrong content body must fail with contentDigestMismatch and NOT consume jti.
        do {
            _ = try await verifier.verify(
                method: "GET",
                targetURI: "https://api.example.com/items",
                headers: [
                    ("DPoP", proof),
                    ("X-ANS-Status-Token", Base64.encode(statusTokenBytes)),
                    ("X-SCITT-Receipt", Base64.encode(receiptBytes)),
                ],
                content: Bytes([1, 2, 3])
            )
            Issue.record("Expected contentDigestMismatch")
        } catch let failure {
            #expect(failure == .dpop(.contentDigestMismatch))
        }

        // Now with the real status token and empty content, the same jti succeeds (was not consumed by failed attempts).
        let verified = try await verifier.verify(
            method: "GET",
            targetURI: "https://api.example.com/items",
            headers: [
                ("DPoP", proof),
                ("X-ANS-Status-Token", Base64.encode(statusTokenBytes)),
                ("X-SCITT-Receipt", Base64.encode(receiptBytes)),
            ]
        )
        #expect(verified.agentID == agentID)
    }

    @Test(.timeLimit(.minutes(1)))
    func supportsRevision1WhenAllowedAndRejectsWithoutANSURISAN() async throws {
        let key = P256.Signing.PrivateKey()
        let host = try Host(rawValue: "agent.example.com")
        let certWithURI = makeTestX509CertificateDER(
            publicKey: key.publicKey,
            notBeforeUTCTime: validNotBefore,
            notAfterUTCTime: validNotAfter,
            dnsSANs: ["agent.example.com"],
            uriSANs: ["ans://agent.example.com"],
            keyUsageBits: 0x80,
            ekuOIDs: []
        )
        let certWithoutURI = makeTestX509CertificateDER(
            publicKey: key.publicKey,
            notBeforeUTCTime: validNotBefore,
            notAfterUTCTime: validNotAfter,
            dnsSANs: ["agent.example.com"],
            uriSANs: [],
            keyUsageBits: 0x80,
            ekuOIDs: []
        )
        let statusTokenBytes: Bytes = [1, 2, 3]
        let receiptBytes: Bytes = [4, 5, 6]

        // 1. Revision 1 accepted when requireRevision2 == false and cert has matching ans:// URI SAN.
        let idWithURI = try CertificateIdentity(derBytes: certWithURI)
        let verifier1 = try DPoP.Verifier(
            trustedAuthorities: ["api.example.com"],
            scittConnectionVerifier: try makeDPoPSCITTConnectionVerifier(
                agentID: agentID,
                name: Name(host: host),
                identityFingerprint: idWithURI.fingerprint,
                now: fixedNow
            ),
            replayCache: DPoPReplayCache(currentUnixTime: { [fixedNow] in fixedNow }),
            requireRevision2: false,
            currentUnixTime: { [fixedNow] in fixedNow }
        )
        let rev1Proof = try DPoP.Signer(privateKey: key, certificateDER: certWithURI).sign(
            method: "GET",
            targetURI: "https://api.example.com/r1",
            revision: .v1,
            jti: "rev1-ok",
            issuedAt: fixedNow
        )
        let verified = try await verifier1.verify(
            method: "GET",
            targetURI: "https://api.example.com/r1",
            headers: [
                ("DPoP", rev1Proof),
                ("X-ANS-Status-Token", Base64.encode(statusTokenBytes)),
                ("X-SCITT-Receipt", Base64.encode(receiptBytes)),
            ]
        )
        #expect(verified.revision == .v1)

        // 2. Revision 1 rejected when cert lacks matching ans:// URI SAN.
        let idWithoutURI = try CertificateIdentity(derBytes: certWithoutURI)
        let verifier2 = try DPoP.Verifier(
            trustedAuthorities: ["api.example.com"],
            scittConnectionVerifier: try makeDPoPSCITTConnectionVerifier(
                agentID: agentID,
                name: Name(host: host),
                identityFingerprint: idWithoutURI.fingerprint,
                now: fixedNow
            ),
            replayCache: DPoPReplayCache(currentUnixTime: { [fixedNow] in fixedNow }),
            requireRevision2: false,
            currentUnixTime: { [fixedNow] in fixedNow }
        )
        let rev1BadProof = try DPoP.Signer(privateKey: key, certificateDER: certWithoutURI).sign(
            method: "GET",
            targetURI: "https://api.example.com/r1",
            revision: .v1,
            jti: "rev1-no-uri",
            issuedAt: fixedNow
        )
        do {
            _ = try await verifier2.verify(
                method: "GET",
                targetURI: "https://api.example.com/r1",
                headers: [
                    ("DPoP", rev1BadProof),
                    ("X-ANS-Status-Token", Base64.encode(statusTokenBytes)),
                    ("X-SCITT-Receipt", Base64.encode(receiptBytes)),
                ]
            )
            Issue.record("Expected certificateNotValidForDPoP for Revision 1 without ans:// URI SAN")
        } catch let failure {
            guard case .dpop(.certificateNotValidForDPoP) = failure else {
                Issue.record("Unexpected error: \(failure)")
                return
            }
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func enforcesEmptyAuthoritiesFailClosedReplaySaturationAndCertificateConstraints() async throws {
        let key = P256.Signing.PrivateKey()
        let host = try Host(rawValue: "agent.example.com")
        let expiredCertDER = makeTestX509CertificateDER(
            publicKey: key.publicKey,
            notBeforeUTCTime: validNotBefore,
            notAfterUTCTime: expiredNotAfter,
            dnsSANs: ["agent.example.com"],
            uriSANs: [],
            keyUsageBits: 0x80,
            ekuOIDs: []
        )
        let expiredIdentity = try CertificateIdentity(derBytes: expiredCertDER)
        #expect(!expiredIdentity.isValid(at: fixedNow))

        let scittVerifier = try makeDPoPSCITTConnectionVerifier(
            agentID: agentID,
            name: Name(host: host),
            identityFingerprint: expiredIdentity.fingerprint,
            now: fixedNow
        )

        // Empty trustedAuthorities fails closed in init (ANS-6 §7.7).
        #expect(throws: DPoPError.self) {
            _ = try DPoP.Verifier(
                trustedAuthorities: [],
                scittConnectionVerifier: scittVerifier,
                replayCache: DPoPReplayCache(currentUnixTime: { [fixedNow] in fixedNow })
            )
        }

        // Expired leaf certificate rejected.
        let verifier = try DPoP.Verifier(
            trustedAuthorities: ["api.example.com"],
            scittConnectionVerifier: scittVerifier,
            replayCache: DPoPReplayCache(currentUnixTime: { [fixedNow] in fixedNow }),
            currentUnixTime: { [fixedNow] in fixedNow }
        )
        let statusTokenBytes: Bytes = [1, 2, 3]
        let receiptBytes: Bytes = [4, 5, 6]
        let expiredProof = try DPoP.Signer(privateKey: key, certificateDER: expiredCertDER).sign(
            method: "GET",
            targetURI: "https://api.example.com/x",
            agentID: agentID,
            statusTokenBytes: statusTokenBytes,
            jti: "exp-jti",
            issuedAt: fixedNow
        )
        do {
            _ = try await verifier.verify(
                method: "GET",
                targetURI: "https://api.example.com/x",
                headers: [
                    ("DPoP", expiredProof),
                    ("X-ANS-Status-Token", Base64.encode(statusTokenBytes)),
                    ("X-SCITT-Receipt", Base64.encode(receiptBytes)),
                ]
            )
            Issue.record("Expected certificateNotValidForDPoP for expired leaf")
        } catch let failure {
            guard case .dpop(.certificateNotValidForDPoP) = failure else {
                Issue.record("Unexpected error: \(failure)")
                return
            }
        }

        // Replay cache saturation fails closed (ANS-6 §7.10).
        let tinyCache = DPoPReplayCache(maxEntries: 1, currentUnixTime: { [fixedNow] in fixedNow })
        #expect(tinyCache.claim(jti: "a", expiresAt: fixedNow + 60))
        #expect(!tinyCache.claim(jti: "b", expiresAt: fixedNow + 60))

        // KeyUsage without digitalSignature rejected.
        let noDigSigCert = makeTestX509CertificateDER(
            publicKey: key.publicKey,
            notBeforeUTCTime: validNotBefore,
            notAfterUTCTime: validNotAfter,
            dnsSANs: ["agent.example.com"],
            uriSANs: [],
            keyUsageBits: 0x20, // keyEncipherment only
            ekuOIDs: []
        )
        #expect(!(try CertificateIdentity(derBytes: noDigSigCert)).permitsDPoPSigning)

        // EKU without anyExtendedKeyUsage, serverAuth, or clientAuth (e.g. emailProtection) rejected.
        let emailOnlyEKUCert = makeTestX509CertificateDER(
            publicKey: key.publicKey,
            notBeforeUTCTime: validNotBefore,
            notAfterUTCTime: validNotAfter,
            dnsSANs: ["agent.example.com"],
            uriSANs: [],
            keyUsageBits: 0x80,
            ekuOIDs: [[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04]] // id-kp-emailProtection only
        )
        #expect(!(try CertificateIdentity(derBytes: emailOnlyEKUCert)).permitsDPoPSigning)

        // Empty DPoP Authorization token ("Authorization: DPoP ") rejected as accessTokenHashMismatch.
        let validCertDER = makeTestX509CertificateDER(
            publicKey: key.publicKey,
            notBeforeUTCTime: validNotBefore,
            notAfterUTCTime: validNotAfter,
            dnsSANs: ["agent.example.com"],
            uriSANs: [],
            keyUsageBits: 0x80,
            ekuOIDs: []
        )
        let validCertID = try CertificateIdentity(derBytes: validCertDER)
        let authVerifier = try DPoP.Verifier(
            trustedAuthorities: ["api.example.com"],
            scittConnectionVerifier: try makeDPoPSCITTConnectionVerifier(
                agentID: agentID,
                name: Name(host: host),
                identityFingerprint: validCertID.fingerprint,
                now: fixedNow
            ),
            replayCache: DPoPReplayCache(currentUnixTime: { [fixedNow] in fixedNow }),
            currentUnixTime: { [fixedNow] in fixedNow }
        )
        let noATHProof = try DPoP.Signer(privateKey: key, certificateDER: validCertDER).sign(
            method: "GET",
            targetURI: "https://api.example.com/auth",
            agentID: agentID,
            statusTokenBytes: statusTokenBytes,
            jti: "empty-auth-jti",
            issuedAt: fixedNow
        )
        do {
            _ = try await authVerifier.verify(
                method: "GET",
                targetURI: "https://api.example.com/auth",
                headers: [
                    ("DPoP", noATHProof),
                    ("Authorization", "DPoP   "),
                    ("X-ANS-Status-Token", Base64.encode(statusTokenBytes)),
                    ("X-SCITT-Receipt", Base64.encode(receiptBytes)),
                ]
            )
            Issue.record("Expected accessTokenHashMismatch for empty DPoP Authorization")
        } catch let failure {
            #expect(failure == .dpop(.accessTokenHashMismatch))
        }
    }
}

// MARK: - Test Helpers

private func p256Coords(_ publicKey: P256.Signing.PublicKey) -> (String, String) {
    let raw = Array(publicKey.rawRepresentation)
    return (
        Base64.encodeURL(Array(raw.prefix(32))),
        Base64.encodeURL(Array(raw.suffix(32)))
    )
}

private func signRawJWT(
    header: [String: JSONValue],
    payload: [String: JSONValue],
    key: P256.Signing.PrivateKey
) throws -> String {
    let h = Base64.encodeURL(try JSON.encode(JSONValue.object(header)))
    let p = Base64.encodeURL(try JSON.encode(JSONValue.object(payload)))
    let input = "\(h).\(p)"
    let digest = SHA256.hash(bytes: Bytes(Array(input.utf8)))
    let sig = try key.signature(for: digest)
    return "\(input).\(Base64.encodeURL(Array(sig.rawRepresentation)))"
}

private func makeDPoPSCITTConnectionVerifier(
    agentID: Agent.ID,
    name: Name,
    identityFingerprint: Fingerprint,
    now: Int64
) throws -> SCITTConnectionVerifier {
    let payload = try StatusTokenPayload(
        agentID: agentID,
        name: name,
        status: .active,
        issuedAt: now - 60,
        expiresAt: now + 3600,
        validIdentityCertificates: [
            SCITTCertificateEntry(fingerprint: identityFingerprint, kind: .identity),
        ]
    )
    let token = try VerifiedStatusToken(payload: payload, keyID: [1, 2, 3, 4], keyOrigin: "tl.example.com")
    let receipt = try VerifiedReceipt(
        treeSize: 1,
        leafIndex: 0,
        rootHash: Bytes(repeating: 1, count: 32),
        eventBytes: [1, 2, 3],
        subject: ReceiptSubject(agentID: agentID, name: name),
        keyID: [1, 2, 3, 4],
        keyOrigin: "tl.example.com"
    )
    return SCITTConnectionVerifier(
        verifier: StaticDPoPSCITTVerifier(token: token, receipt: receipt),
        currentUnixTime: { now }
    )
}

private struct StaticDPoPSCITTVerifier: SCITTVerifying {
    let token: VerifiedStatusToken
    let receipt: VerifiedReceipt

    func verifyReceipt(_ bytes: Bytes) async throws(ANSFailure) -> VerifiedReceipt {
        receipt
    }

    func verifyStatusToken(_ bytes: Bytes) async throws(ANSFailure) -> VerifiedStatusToken {
        token
    }
}

/// Builds a minimal valid DER-encoded X.509 v3 certificate containing the given P-256 public key,
/// UTCTime validity window, SAN DNS/URI entries, KeyUsage, and ExtendedKeyUsage extensions.
func makeTestX509CertificateDER(
    publicKey: P256.Signing.PublicKey,
    notBeforeUTCTime: String,
    notAfterUTCTime: String,
    dnsSANs: [String],
    uriSANs: [String],
    keyUsageBits: UInt8?,
    ekuOIDs: [[UInt8]]
) -> Bytes {
    let version = derTag(0xA0, derTag(0x02, [0x02])) // [0] EXPLICIT INTEGER 2 (v3)
    let serial = derTag(0x02, [0x01])
    let sigAlg = derSeq(derTag(0x06, [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])) // ecdsa-with-SHA256
    let issuer = derSeq(derTag(0x31, derSeq(derTag(0x06, [0x55, 0x04, 0x03]) + derTag(0x0C, Array("Test CA".utf8)))))
    let validity = derSeq(
        derTag(0x17, Array(notBeforeUTCTime.utf8)) +
        derTag(0x17, Array(notAfterUTCTime.utf8))
    )
    let subject = derSeq(derTag(0x31, derSeq(derTag(0x06, [0x55, 0x04, 0x03]) + derTag(0x0C, Array("agent".utf8)))))
    let spki = Array(publicKey.derRepresentation)

    var extensions: [UInt8] = []
    if !dnsSANs.isEmpty || !uriSANs.isEmpty {
        var sanEntries: [UInt8] = []
        for dns in dnsSANs {
            sanEntries += derTag(0x82, Array(dns.utf8))
        }
        for uri in uriSANs {
            sanEntries += derTag(0x86, Array(uri.utf8))
        }
        extensions += derSeq(
            derTag(0x06, [0x55, 0x1D, 0x11]) + // id-ce-subjectAltName
            derTag(0x04, derSeq(sanEntries))
        )
    }
    if let ku = keyUsageBits {
        extensions += derSeq(
            derTag(0x06, [0x55, 0x1D, 0x0F]) + // id-ce-keyUsage
            derTag(0x01, [0xFF]) + // critical = true
            derTag(0x04, derTag(0x03, [0x00, ku]))
        )
    }
    if !ekuOIDs.isEmpty {
        var oids: [UInt8] = []
        for oid in ekuOIDs {
            oids += derTag(0x06, oid)
        }
        extensions += derSeq(
            derTag(0x06, [0x55, 0x1D, 0x25]) + // id-ce-extKeyUsage
            derTag(0x04, derSeq(oids))
        )
    }
    let extWrapper = extensions.isEmpty ? [] : derTag(0xA3, derSeq(extensions))

    let tbs = derSeq(version + serial + sigAlg + issuer + validity + subject + spki + extWrapper)
    let dummySig = derTag(0x03, [0x00, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01])
    return Bytes(derSeq(tbs + sigAlg + dummySig))
}

private func derSeq(_ content: [UInt8]) -> [UInt8] {
    derTag(0x30, content)
}

private func derTag(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
    var out: [UInt8] = [tag]
    let len = content.count
    if len < 0x80 {
        out.append(UInt8(len))
    } else if len < 0x100 {
        out.append(0x81)
        out.append(UInt8(len))
    } else {
        out.append(0x82)
        out.append(UInt8((len >> 8) & 0xFF))
        out.append(UInt8(len & 0xFF))
    }
    out.append(contentsOf: content)
    return out
}

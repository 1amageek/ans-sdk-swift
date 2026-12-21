#if !hasFeature(Embedded)
import Crypto

public enum DPoP {
    public static let headerName = "DPoP"
    public static let emptyContentDigest = "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
    public static let defaultFreshnessWindowSeconds: Int64 = 120
    public static let maximumJTILength = 128

    public enum Revision: Int, Sendable, Hashable {
        case v1 = 1
        case v2 = 2
    }

    public struct VerifiedCaller: Sendable, Hashable {
        public let agentID: Agent.ID
        public let name: Name
        public let tlOrigin: String?
        public let certificateFingerprint: Fingerprint
        public let jwkThumbprint: String
        public let revision: Revision
        public let outcome: Outcome

        public init(
            agentID: Agent.ID,
            name: Name,
            tlOrigin: String?,
            certificateFingerprint: Fingerprint,
            jwkThumbprint: String,
            revision: Revision,
            outcome: Outcome
        ) {
            self.agentID = agentID
            self.name = name
            self.tlOrigin = tlOrigin
            self.certificateFingerprint = certificateFingerprint
            self.jwkThumbprint = jwkThumbprint
            self.revision = revision
            self.outcome = outcome
        }
    }

    /// ANS-6 §7.3 / RFC 9449 §4.3: Normalizes scheme & host to lowercase, drops default port,
    /// strips query & fragment, normalizes empty path to `/`, and preserves path bytes verbatim.
    public static func normalizeHTU(_ rawURI: String) throws(DPoPError) -> String {
        let parsed: URI
        do {
            parsed = try URI(rawValue: rawURI)
        } catch {
            throw .malformedProof("Invalid htu URI: \(rawURI)")
        }
        guard parsed.scheme == "https" || parsed.scheme == "http" else {
            throw .malformedProof("Unsupported htu scheme: \(parsed.scheme)")
        }
        let authority = canonicalAuthority(scheme: parsed.scheme, host: parsed.host, port: parsed.port)
        let path = parsed.path.isEmpty ? "/" : parsed.path
        return "\(parsed.scheme)://\(authority)\(path)"
    }

    /// ANS-6 §7.13: Unpadded base64url(SHA-256(content)).
    public static func contentDigest(_ content: Bytes) -> String {
        if content.isEmpty {
            return emptyContentDigest
        }
        let digest = SHA256.hash(bytes: content)
        return Base64.encodeURL(Array(digest))
    }

    /// ANS-6 §7.5: Unpadded base64url(SHA-256(statusTokenCOSEBytes)).
    public static func statusDigest(_ statusTokenCOSEBytes: Bytes) -> String {
        let digest = SHA256.hash(bytes: statusTokenCOSEBytes)
        return Base64.encodeURL(Array(digest))
    }

    /// ANS-6 §7.8 / RFC 7638: Canonical JWK thumbprint for an EC P-256 public key.
    public static func jwkThumbprint(publicKey: P256.Signing.PublicKey) -> String {
        let (x, y) = p256Coordinates(publicKey: publicKey)
        let canonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"\(x)\",\"y\":\"\(y)\"}"
        let digest = SHA256.hash(bytes: Bytes(Array(canonical.utf8)))
        return Base64.encodeURL(Array(digest))
    }

    static func canonicalAuthority(scheme: String, host: Host, port: Int?) -> String {
        if let port {
            let isDefault = (scheme == "https" && port == 443) || (scheme == "http" && port == 80)
            if !isDefault {
                return "\(host.rawValue):\(port)"
            }
        }
        return host.rawValue
    }

    static func normalizeAuthority(_ rawAuthority: String) -> String {
        let lower = rawAuthority.lowercased()
        if lower.hasSuffix(":443") {
            return String(lower.dropLast(4))
        }
        if lower.hasSuffix(":80") {
            return String(lower.dropLast(3))
        }
        return lower
    }

    static func p256Coordinates(publicKey: P256.Signing.PublicKey) -> (x: String, y: String) {
        let raw = Array(publicKey.rawRepresentation)
        let x = Base64.encodeURL(raw[0..<32])
        let y = Base64.encodeURL(raw[32..<64])
        return (x, y)
    }

    public struct Signer: Sendable {
        private let privateKey: P256.Signing.PrivateKey
        public let certificateDER: Bytes
        public let jwkThumbprint: String

        public init(privateKey: P256.Signing.PrivateKey, certificateDER: Bytes) throws(DPoPError) {
            let certificate: CertificateIdentity
            do {
                certificate = try CertificateIdentity(derBytes: certificateDER)
            } catch {
                throw .invalidKeyBinding("Invalid DER identity certificate")
            }
            guard let spki = certificate.subjectPublicKeyInfoBytes,
                  let certKey = try? P256.Signing.PublicKey(derRepresentation: spki.copyBytes()),
                  certKey.rawRepresentation == privateKey.publicKey.rawRepresentation else {
                throw .invalidKeyBinding("Certificate public key does not match P-256 signing key")
            }
            self.privateKey = privateKey
            self.certificateDER = certificateDER
            self.jwkThumbprint = DPoP.jwkThumbprint(publicKey: privateKey.publicKey)
        }

        public func sign(
            method: String,
            targetURI: String,
            content: Bytes = [],
            agentID: Agent.ID? = nil,
            statusTokenBytes: Bytes? = nil,
            accessToken: String? = nil,
            revision: Revision = .v2,
            jti: String,
            issuedAt: Int64 = SCITTClock.unixTime()
        ) throws(DPoPError) -> String {
            guard !jti.isEmpty, jti.utf8.count <= DPoP.maximumJTILength else {
                throw .invalidJTI
            }
            let htu = try DPoP.normalizeHTU(targetURI)
            let (x, y) = DPoP.p256Coordinates(publicKey: privateKey.publicKey)

            let headerObject: JSONValue = .object([
                "typ": .string("dpop+jwt"),
                "alg": .string("ES256"),
                "jwk": .object([
                    "kty": .string("EC"),
                    "crv": .string("P-256"),
                    "x": .string(x),
                    "y": .string(y),
                ]),
                "x5c": .array([.string(Base64.encode(certificateDER))]),
            ])

            var claims: [String: JSONValue] = [
                "htm": .string(method),
                "htu": .string(htu),
                "iat": .number(String(issuedAt)),
                "jti": .string(jti),
                "ans_content_digest": .string(DPoP.contentDigest(content)),
            ]

            if let accessToken {
                let ath = Base64.encodeURL(Array(SHA256.hash(bytes: Bytes(Array(accessToken.utf8)))))
                claims["ath"] = .string(ath)
            }

            switch revision {
            case .v1:
                claims["ans_profile"] = .number("1")
            case .v2:
                guard let agentID, agentID.isUUID else {
                    throw .agentIDMismatch
                }
                guard let statusTokenBytes, !statusTokenBytes.isEmpty else {
                    throw .statusDigestMismatch
                }
                claims["ans_profile"] = .number("2")
                claims["ans_agent_id"] = .string(agentID.rawValue)
                claims["ans_status_digest"] = .string(DPoP.statusDigest(statusTokenBytes))
            }

            let headerBytes: Bytes
            let payloadBytes: Bytes
            do {
                headerBytes = try JSON.encode(headerObject)
                payloadBytes = try JSON.encode(JSONValue.object(claims))
            } catch {
                throw .malformedProof("Failed to encode DPoP JWS JSON")
            }

            let encodedHeader = Base64.encodeURL(headerBytes)
            let encodedPayload = Base64.encodeURL(payloadBytes)
            let signingInput = "\(encodedHeader).\(encodedPayload)"
            let digest = SHA256.hash(bytes: Bytes(Array(signingInput.utf8)))
            let signature: P256.Signing.ECDSASignature
            do {
                signature = try privateKey.signature(for: digest)
            } catch {
                throw .invalidSignature
            }
            let encodedSig = Base64.encodeURL(Array(signature.rawRepresentation))
            return "\(signingInput).\(encodedSig)"
        }
    }

    public struct Verifier: Sendable {
        private let trustedAuthorities: [String]
        private let scittConnectionVerifier: SCITTConnectionVerifier
        private let replayCache: any DPoPReplayCaching
        private let requireRevision2: Bool
        private let requireReceipt: Bool
        private let freshnessWindowSeconds: Int64
        private let maximumProofBytes: Int
        private let currentUnixTime: @Sendable () -> Int64

        /// ANS-6 §7.7: Fails closed if `trustedAuthorities` is empty.
        public init(
            trustedAuthorities: [String],
            scittConnectionVerifier: SCITTConnectionVerifier,
            replayCache: any DPoPReplayCaching,
            requireRevision2: Bool = true,
            requireReceipt: Bool = true,
            freshnessWindowSeconds: Int64 = DPoP.defaultFreshnessWindowSeconds,
            maximumProofBytes: Int = 16_384,
            currentUnixTime: @escaping @Sendable () -> Int64 = SCITTClock.unixTime
        ) throws(DPoPError) {
            let normalized = trustedAuthorities
                .map { DPoP.normalizeAuthority($0) }
                .filter { !$0.isEmpty }
            guard !normalized.isEmpty else {
                throw .missingTrustedAuthorities
            }
            self.trustedAuthorities = normalized
            self.scittConnectionVerifier = scittConnectionVerifier
            self.replayCache = replayCache
            self.requireRevision2 = requireRevision2
            self.requireReceipt = requireReceipt
            self.freshnessWindowSeconds = max(0, freshnessWindowSeconds)
            self.maximumProofBytes = max(1, maximumProofBytes)
            self.currentUnixTime = currentUnixTime
        }

        public func verify(
            method: String,
            targetURI: String,
            headers: [(String, String)],
            content: Bytes = [],
            expectedAgentID: Agent.ID? = nil,
            expectedName: Name? = nil
        ) async throws(ANSFailure) -> VerifiedCaller {
            // 1. Single-valued security headers (ANS-6 §4.6, §7.4 step 1).
            let dpopHeader = try withANSFailure {
                try Self.singleHeader(named: DPoP.headerName, in: headers, required: true)!
            }
            let authorizationHeader = try withANSFailure {
                try Self.singleHeader(named: "Authorization", in: headers, required: false)
            }
            let scittHeaders = try withANSFailure {
                try SCITTHeaders(httpHeaderList: headers)
            }

            // 2. Trusted authority check (ANS-6 §7.7).
            let expectedHTU = try withANSFailure {
                let parsed = try URI(rawValue: targetURI)
                let authority = DPoP.canonicalAuthority(scheme: parsed.scheme, host: parsed.host, port: parsed.port)
                guard trustedAuthorities.contains(authority) else {
                    throw DPoPError.untrustedAuthority(authority)
                }
                return try DPoP.normalizeHTU(targetURI)
            }

            // 3. Size bound & compact JWS structure (ANS-6 §7.2).
            let parsed = try withANSFailure {
                try parseAndVerifySignature(dpopHeader: dpopHeader)
            }

            // 4. Leaf validity & Method B signing purpose (ANS-2 §3.2, ANS-6 §7.5).
            let now = currentUnixTime()
            try withANSFailure {
                guard parsed.certificate.isValid(at: now) else {
                    throw DPoPError.certificateNotValidForDPoP("Identity certificate is expired or not yet valid")
                }
                guard parsed.certificate.permitsDPoPSigning else {
                    throw DPoPError.certificateNotValidForDPoP("Certificate KeyUsage/EKU does not permit Method B signing")
                }
            }

            // 5. Payload claims: revision, htm, htu, ath, iat, jti, ans_content_digest (ANS-6 §7.2-§7.8, §7.12-§7.13).
            let claims = try withANSFailure {
                try validateClaims(
                    parsed.payloadObject,
                    expectedMethod: method,
                    expectedHTU: expectedHTU,
                    authorizationHeader: authorizationHeader,
                    now: now
                )
            }

            // 6. Verify SCITT status token (+ receipt) and identity certificate binding (ANS-6 §7.5).
            let receiptPolicy: ReceiptPolicy = requireReceipt ? .required : .strict
            let outcome = try await scittConnectionVerifier.verify(
                headers: scittHeaders,
                certificate: parsed.certificate,
                host: expectedName?.host,
                expectedAgentID: expectedAgentID,
                expectedName: expectedName,
                role: .identity,
                receiptPolicy: receiptPolicy
            )
            guard case .verified(.scitt(let verifiedToken, _, _, _)) = outcome else {
                throw .dpop(.invalidKeyBinding("SCITT verification did not produce verified status token"))
            }

            // 7. Revision-specific registration & status-token binding (ANS-6 §7.5).
            try withANSFailure {
                switch claims.revision {
                case .v2:
                    guard let claimAgentID = claims.agentID, claimAgentID == verifiedToken.payload.agentID else {
                        throw DPoPError.agentIDMismatch
                    }
                    let expectedStatusDigest = DPoP.statusDigest(scittHeaders.statusToken)
                    guard let claimStatusDigest = claims.statusDigest, claimStatusDigest == expectedStatusDigest else {
                        throw DPoPError.statusDigestMismatch
                    }
                case .v1:
                    let uriNames: [Name]
                    do {
                        uriNames = try parsed.certificate.ansNames()
                    } catch {
                        throw DPoPError.certificateNotValidForDPoP("Invalid ANS URI SAN on legacy revision 1 leaf")
                    }
                    guard !uriNames.isEmpty, uriNames.allSatisfy({ $0 == verifiedToken.payload.name }) else {
                        throw DPoPError.certificateNotValidForDPoP("Revision 1 proof requires matching ANS URI SAN")
                    }
                }
            }

            // 8. Request-content binding AFTER caller verification (ANS-6 §7.4 step 6, §7.13).
            let actualContentDigest = DPoP.contentDigest(content)
            guard claims.contentDigest == actualContentDigest else {
                throw .dpop(.contentDigestMismatch)
            }

            // 9. Single-use jti replay check LAST so unverified proofs never pollute the cache (ANS-6 §7.4 step 7, §7.6).
            let expiresAt = SCITTClock.adding(now, freshnessWindowSeconds)
            guard replayCache.claim(jti: claims.jti, expiresAt: expiresAt) else {
                throw .dpop(.replayDetected)
            }

            return VerifiedCaller(
                agentID: verifiedToken.payload.agentID,
                name: verifiedToken.payload.name,
                tlOrigin: verifiedToken.keyOrigin,
                certificateFingerprint: parsed.certificate.fingerprint,
                jwkThumbprint: parsed.jwkThumbprint,
                revision: claims.revision,
                outcome: outcome
            )
        }

        private struct ParsedProof {
            let certificate: CertificateIdentity
            let jwkThumbprint: String
            let payloadObject: [String: JSONValue]
        }

        private struct ValidatedClaims {
            let revision: Revision
            let jti: String
            let agentID: Agent.ID?
            let statusDigest: String?
            let contentDigest: String
        }

        private func parseAndVerifySignature(dpopHeader: String) throws(DPoPError) -> ParsedProof {
            guard dpopHeader.utf8.count <= maximumProofBytes else {
                throw .proofTooLarge
            }
            let segments = dpopHeader.split(separator: ".", omittingEmptySubsequences: false)
            guard segments.count == 3,
                  !segments[0].isEmpty,
                  !segments[1].isEmpty,
                  !segments[2].isEmpty else {
                throw .malformedProof("DPoP header must be a 3-segment compact JWS")
            }

            let headerBytes: Bytes
            let payloadBytes: Bytes
            let signatureBytes: Bytes
            do {
                headerBytes = try Base64.decodeURL(String(segments[0]))
                payloadBytes = try Base64.decodeURL(String(segments[1]))
                signatureBytes = try Base64.decodeURL(String(segments[2]))
            } catch {
                throw .malformedProof("Invalid base64url segment in DPoP JWS")
            }
            guard signatureBytes.count == 64 else {
                throw .invalidSignature
            }

            let headerValue: JSONValue
            let payloadValue: JSONValue
            do {
                headerValue = try JSON.decode(JSONValue.self, from: headerBytes)
                payloadValue = try JSON.decode(JSONValue.self, from: payloadBytes)
            } catch {
                throw .malformedProof("Invalid JSON in DPoP JWS")
            }

            // ANS-6 §7.2: Closed 4-member protected header {typ, alg, jwk, x5c}.
            guard case .object(let header) = headerValue, header.count == 4 else {
                throw .invalidHeader("DPoP protected header must contain exactly typ, alg, jwk, and x5c")
            }
            guard case .string("dpop+jwt") = header["typ"],
                  case .string("ES256") = header["alg"] else {
                throw .invalidHeader("DPoP header must have typ=dpop+jwt and alg=ES256")
            }

            // JWK: exactly {kty: "EC", crv: "P-256", x, y} with 32-byte base64url coordinates (no d, no extras).
            guard case .object(let jwk) = header["jwk"],
                  jwk.count == 4,
                  case .string("EC") = jwk["kty"],
                  case .string("P-256") = jwk["crv"],
                  case .string(let xStr) = jwk["x"],
                  case .string(let yStr) = jwk["y"] else {
                throw .invalidHeader("DPoP jwk must contain exactly kty=EC, crv=P-256, x, y")
            }
            let xBytes: Bytes
            let yBytes: Bytes
            do {
                xBytes = try Base64.decodeURL(xStr)
                yBytes = try Base64.decodeURL(yStr)
            } catch {
                throw .invalidHeader("Invalid base64url JWK coordinates")
            }
            guard xBytes.count == 32, yBytes.count == 32 else {
                throw .invalidHeader("P-256 JWK coordinates must be 32 bytes each")
            }
            let jwkRaw = xBytes.copyBytes() + yBytes.copyBytes()
            let publicKey: P256.Signing.PublicKey
            do {
                publicKey = try P256.Signing.PublicKey(rawRepresentation: jwkRaw)
            } catch {
                throw .invalidHeader("Invalid P-256 public key in JWK")
            }

            // x5c: exactly 1 DER leaf certificate whose P-256 key matches JWK.
            guard case .array(let x5c) = header["x5c"],
                  x5c.count == 1,
                  case .string(let certBase64) = x5c[0] else {
                throw .invalidHeader("DPoP x5c must contain exactly one certificate")
            }
            let certDER: Bytes
            do {
                certDER = try Base64.decode(certBase64)
            } catch {
                throw .invalidHeader("Invalid base64 in DPoP x5c")
            }
            let certificate: CertificateIdentity
            do {
                certificate = try CertificateIdentity(derBytes: certDER)
            } catch {
                throw .invalidKeyBinding("Malformed X.509 certificate in DPoP x5c")
            }
            guard let spki = certificate.subjectPublicKeyInfoBytes,
                  let certKey = try? P256.Signing.PublicKey(derRepresentation: spki.copyBytes()),
                  certKey.rawRepresentation == publicKey.rawRepresentation else {
                throw .invalidKeyBinding("DPoP x5c leaf key does not match JWK")
            }

            // Verify ES256 signature over "<header>.<payload>".
            let signingInput = "\(segments[0]).\(segments[1])"
            let digest = SHA256.hash(bytes: Bytes(Array(signingInput.utf8)))
            let signature: P256.Signing.ECDSASignature
            do {
                signature = try P256.Signing.ECDSASignature(rawRepresentation: signatureBytes.copyBytes())
            } catch {
                throw .invalidSignature
            }
            guard publicKey.isValidSignature(signature, for: digest) else {
                throw .invalidSignature
            }

            guard case .object(let payload) = payloadValue else {
                throw .malformedProof("DPoP payload must be a JSON object")
            }
            return ParsedProof(
                certificate: certificate,
                jwkThumbprint: DPoP.jwkThumbprint(publicKey: publicKey),
                payloadObject: payload
            )
        }

        private func validateClaims(
            _ payload: [String: JSONValue],
            expectedMethod: String,
            expectedHTU: String,
            authorizationHeader: String?,
            now: Int64
        ) throws(DPoPError) -> ValidatedClaims {
            // Revision selection (ANS-6 §7.12).
            let revision: Revision
            if let profileValue = payload["ans_profile"] {
                guard case .number(let numString) = profileValue,
                      let intVal = Int(numString),
                      let parsedRev = Revision(rawValue: intVal) else {
                    throw .invalidProfile("Unsupported or malformed ans_profile")
                }
                revision = parsedRev
            } else {
                revision = .v1
            }
            if requireRevision2, revision != .v2 {
                throw .invalidProfile("Revision 2 is required")
            }

            // htm & htu
            guard case .string(let htm) = payload["htm"] else {
                throw .malformedProof("Missing htm claim")
            }
            guard htm == expectedMethod else {
                throw .methodMismatch(expected: expectedMethod, actual: htm)
            }
            guard case .string(let rawHTU) = payload["htu"] else {
                throw .malformedProof("Missing htu claim")
            }
            let normalizedClaimHTU = try DPoP.normalizeHTU(rawHTU)
            guard normalizedClaimHTU == expectedHTU else {
                throw .targetURIMismatch(expected: expectedHTU, actual: normalizedClaimHTU)
            }

            // iat freshness window (±freshnessWindowSeconds)
            guard case .number(let iatString) = payload["iat"],
                  let iat = Int64(iatString) else {
                throw .malformedProof("Missing or invalid iat claim")
            }
            let minAllowed = now - freshnessWindowSeconds
            let maxAllowed = SCITTClock.adding(now, freshnessWindowSeconds)
            guard iat >= minAllowed, iat <= maxAllowed else {
                throw .staleProof
            }

            // jti
            guard case .string(let jti) = payload["jti"],
                  !jti.isEmpty,
                  jti.utf8.count <= DPoP.maximumJTILength else {
                throw .invalidJTI
            }

            // Bidirectional OAuth ath check (ANS-6 §7.8).
            let presentedAccessToken = try Self.extractDPoPAccessToken(from: authorizationHeader)
            if let athValue = payload["ath"] {
                guard case .string(let ath) = athValue, let token = presentedAccessToken else {
                    throw .accessTokenHashMismatch
                }
                let expectedATH = Base64.encodeURL(Array(SHA256.hash(bytes: Bytes(Array(token.utf8)))))
                guard ath == expectedATH else {
                    throw .accessTokenHashMismatch
                }
            } else if presentedAccessToken != nil {
                throw .accessTokenHashMismatch
            }

            // Required ans_content_digest (ANS-6 §7.13).
            guard case .string(let contentDigest) = payload["ans_content_digest"],
                  !contentDigest.isEmpty else {
                throw .contentDigestMismatch
            }

            // Revision 2 claims
            let agentID: Agent.ID?
            let statusDigest: String?
            if revision == .v2 {
                guard case .string(let rawAgentID) = payload["ans_agent_id"],
                      Agent.ID(rawValue: rawAgentID).isUUID else {
                    throw .agentIDMismatch
                }
                guard case .string(let rawStatusDigest) = payload["ans_status_digest"],
                      !rawStatusDigest.isEmpty else {
                    throw .statusDigestMismatch
                }
                agentID = Agent.ID(rawValue: rawAgentID)
                statusDigest = rawStatusDigest
            } else {
                agentID = nil
                statusDigest = nil
            }

            return ValidatedClaims(
                revision: revision,
                jti: jti,
                agentID: agentID,
                statusDigest: statusDigest,
                contentDigest: contentDigest
            )
        }

        private static func singleHeader(
            named name: String,
            in headers: [(String, String)],
            required: Bool
        ) throws(DPoPError) -> String? {
            let lowercase = name.lowercased()
            var found: String?
            for (key, value) in headers where key.lowercased() == lowercase {
                guard found == nil else {
                    throw .duplicateHeader(name)
                }
                found = value
            }
            if required, found == nil {
                throw .missingHeader(name)
            }
            return found
        }

        private static func extractDPoPAccessToken(from authorizationHeader: String?) throws(DPoPError) -> String? {
            guard let raw = authorizationHeader else {
                return nil
            }
            let trimmed = raw.trimmingDPoPWhitespace()
            let lower = trimmed.lowercased()
            if lower == "dpop" {
                throw .accessTokenHashMismatch
            }
            guard lower.hasPrefix("dpop "), trimmed.count > 5 else {
                return nil
            }
            let token = String(trimmed.dropFirst(5)).trimmingDPoPWhitespace()
            guard !token.isEmpty else {
                throw .accessTokenHashMismatch
            }
            return token
        }
    }
}

private extension String {
    func trimmingDPoPWhitespace() -> String {
        let bytes = utf8
        var start = bytes.startIndex
        var end = bytes.endIndex
        while start < end, bytes[start] == 32 || bytes[start] == 9 {
            start = bytes.index(after: start)
        }
        while end > start {
            let prev = bytes.index(before: end)
            guard bytes[prev] == 32 || bytes[prev] == 9 else { break }
            end = prev
        }
        return String(decoding: bytes[start..<end], as: UTF8.self)
    }
}
#endif

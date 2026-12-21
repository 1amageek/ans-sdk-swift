import Crypto

struct COSESign1: Sendable, Hashable {
    struct ProtectedHeader: Sendable, Hashable {
        let algorithm: Int64
        let keyID: Bytes
        let contentType: String?
        let vds: Int64?
        let issuer: String?
        let issuedAt: Int64?
    }

    let protectedBytes: Bytes
    let protectedHeader: ProtectedHeader
    let unprotected: CBOR.Item
    let payload: Bytes
    let signature: Bytes

    init(bytes: Bytes) throws(SCITTError) {
        guard bytes.count <= 1 << 20 else {
            throw .invalidToken("COSE_Sign1 input exceeds 1 MiB")
        }

        let outer: CBOR.Item
        do {
            outer = try CBOR.decode(bytes)
        } catch {
            throw .invalidToken("Invalid COSE_Sign1 CBOR: \(error)")
        }

        guard case .tag(let tag, let arrayItem) = outer.value, tag == 18 else {
            throw .invalidToken("COSE_Sign1 must carry CBOR tag 18")
        }

        guard case .array(let elements) = arrayItem.value, elements.count == 4 else {
            throw .invalidToken("COSE_Sign1 must be a four element array")
        }
        guard let protectedBytes = elements[0].value.bytesSlice else {
            throw .invalidToken("COSE protected header must be a byte string")
        }
        guard let payload = elements[2].value.bytesSlice, !payload.isEmpty else {
            throw .invalidToken("COSE payload must be a non-empty byte string")
        }
        guard let signature = elements[3].value.bytesSlice, signature.count == 64 else {
            throw .invalidToken("COSE ES256 signature must be 64-byte P1363")
        }
        guard case .map = elements[1].value else {
            throw .invalidToken("COSE unprotected header must be a map")
        }

        self.protectedBytes = protectedBytes
        self.protectedHeader = try Self.parseProtectedHeader(protectedBytes)
        self.unprotected = elements[1]
        self.payload = payload
        self.signature = signature
    }

    init(bytes: [UInt8]) throws(SCITTError) {
        try self.init(bytes: Bytes(bytes))
    }

    func verifySignature(with key: TrustedSCITTKey) throws(SCITTError) {
        var hasher = SHA256()
        hasher.update(data: Self.signatureContextPrefix)
        hasher.update(data: Self.byteStringHeader(count: protectedBytes.count))
        protectedBytes.withUnsafeBytes { buffer in
            hasher.update(bufferPointer: buffer)
        }
        hasher.update(data: [0x40])
        hasher.update(data: Self.byteStringHeader(count: payload.count))
        payload.withUnsafeBytes { buffer in
            hasher.update(bufferPointer: buffer)
        }
        let digest = hasher.finalize()
        let signature = try Self.signature(from: self.signature)

        guard key.publicKey.isValidSignature(signature, for: digest) else {
            throw .invalidToken("COSE signature verification failed")
        }

        if let issuer = protectedHeader.issuer, issuer != key.name {
            throw .issuerMismatch(claimed: issuer, keyName: key.name)
        }
    }

    private static func signature(from bytes: Bytes) throws(SCITTError) -> P256.Signing.ECDSASignature {
        do {
#if canImport(FoundationEssentials) || canImport(Foundation)
            return try P256.Signing.ECDSASignature(rawRepresentation: bytes)
#else
            return try P256.Signing.ECDSASignature(rawRepresentation: bytes.arraySlice)
#endif
        } catch {
            throw .invalidToken("Invalid ES256 signature encoding")
        }
    }

    private static func parseProtectedHeader(_ bytes: Bytes) throws(SCITTError) -> ProtectedHeader {
        let item: CBOR.Item
        do {
            item = try CBOR.decode(bytes)
        } catch {
            throw .invalidToken("Invalid COSE protected header CBOR: \(error)")
        }

        guard case .map(let map) = item.value else {
            throw .invalidToken("COSE protected header must be a map")
        }

        let algorithm = map[.int(1)]?.value.intValue
        guard algorithm == -7 else {
            throw .invalidToken("Unsupported COSE algorithm")
        }

        guard let keyID = map[.int(4)]?.value.bytesSlice, keyID.count == 4 else {
            throw .invalidToken("COSE protected header missing 4-byte kid")
        }

        let cwtClaims = try cwtClaims(from: map[.int(15)])
        return ProtectedHeader(
            algorithm: -7,
            keyID: keyID,
            contentType: map[.int(3)]?.value.textValue,
            vds: map[.int(395)]?.value.intValue,
            issuer: cwtClaims.issuer,
            issuedAt: cwtClaims.issuedAt
        )
    }

    private static func cwtClaims(from item: CBOR.Item?) throws(SCITTError) -> (issuer: String?, issuedAt: Int64?) {
        guard let item else {
            return (nil, nil)
        }
        guard case .map(let map) = item.value else {
            throw .invalidToken("COSE CWT claims must be a map")
        }

        let issuer: String?
        if let item = map[.int(1)] {
            guard let value = item.value.textValue else {
                throw .invalidToken("COSE CWT issuer must be text")
            }
            issuer = value
        } else {
            issuer = nil
        }

        let issuedAt: Int64?
        if let item = map[.int(6)] {
            guard let value = item.value.intValue else {
                throw .invalidToken("COSE CWT issued-at must be an integer")
            }
            issuedAt = value
        } else {
            issuedAt = nil
        }
        return (issuer, issuedAt)
    }

    private static let signatureContextPrefix: [UInt8] = [
        0x84,
        0x6A, 0x53, 0x69, 0x67, 0x6E, 0x61, 0x74, 0x75, 0x72, 0x65, 0x31,
    ]

    private static func byteStringHeader(count: Int) -> [UInt8] {
        let value = UInt64(count)
        switch value {
        case 0..<24:
            return [0x40 | UInt8(value)]
        case 24...UInt64(UInt8.max):
            return [0x58, UInt8(value)]
        case 256...UInt64(UInt16.max):
            return [0x59, UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)]
        case 65_536...UInt64(UInt32.max):
            return [
                0x5A,
                UInt8((value >> 24) & 0xFF),
                UInt8((value >> 16) & 0xFF),
                UInt8((value >> 8) & 0xFF),
                UInt8(value & 0xFF),
            ]
        default:
            return [
                0x5B,
                UInt8((value >> 56) & 0xFF),
                UInt8((value >> 48) & 0xFF),
                UInt8((value >> 40) & 0xFF),
                UInt8((value >> 32) & 0xFF),
                UInt8((value >> 24) & 0xFF),
                UInt8((value >> 16) & 0xFF),
                UInt8((value >> 8) & 0xFF),
                UInt8(value & 0xFF),
            ]
        }
    }
}

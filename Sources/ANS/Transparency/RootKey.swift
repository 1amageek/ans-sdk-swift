import Crypto

public struct RootKey: Sendable, Hashable, Identifiable {
    public let id: String
    public let name: String
    public let keyID: Bytes
    public let spkiDER: Bytes
    public let algorithm: WireValue

    public init(id: String, spkiDER: Bytes, algorithm: WireValue = WireValue("ES256")) throws(SCITTError) {
        self.id = id
        self.name = id
        do {
            self.keyID = Bytes(try Hex.decode(id))
        } catch {
            throw .invalidToken("Invalid SCITT root key id")
        }
        guard keyID.count == 4 else {
            throw .invalidToken("SCITT root key id must be 4 bytes")
        }
        self.spkiDER = spkiDER
        self.algorithm = algorithm
    }

    public init(
        name: String,
        keyID: Bytes,
        spkiDER: Bytes,
        algorithm: WireValue = WireValue("ES256")
    ) throws(SCITTError) {
        guard keyID.count == 4 else {
            throw .invalidToken("SCITT root key id must be 4 bytes")
        }
        self.id = Hex.encode(keyID)
        self.name = name
        self.keyID = keyID
        self.spkiDER = spkiDER
        self.algorithm = algorithm
    }

    public init(c2sp: String) throws(SCITTError) {
        let parts = c2sp.split(separator: "+", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count == 3, !parts[0].isEmpty else {
            throw SCITTError.invalidToken("Invalid C2SP root key format")
        }
        let keyID: Bytes
        do {
            keyID = Bytes(try Hex.decode(String(parts[1])))
        } catch {
            throw SCITTError.invalidToken("Invalid C2SP key id")
        }
        guard keyID.count == 4 else {
            throw SCITTError.invalidToken("Invalid C2SP key id length")
        }

        var spkiDER: Bytes
        do {
            spkiDER = try Base64.decode(String(parts[2]))
        } catch {
            throw SCITTError.invalidToken("Invalid C2SP public key")
        }
        if spkiDER.first == 0x02 {
            spkiDER = spkiDER.slice(1..<spkiDER.count)
        }
        // ANS-6 §4.5: Parsers MUST recompute SHA-256(SPKI-DER)[0:4] and reject a disagreeing key_hash.
        guard SHA256.hash(bytes: spkiDER).prefix(4).elementsEqual(keyID) else {
            throw SCITTError.invalidToken("C2SP key_hash does not match SHA-256(SPKI-DER) prefix")
        }

        try self.init(name: String(parts[0]), keyID: keyID, spkiDER: spkiDER)
    }
}

#if !hasFeature(Embedded)
extension RootKey: Codable {
    private enum CodingKeys: String, CodingKey {
        case id
        case name
        case keyID
        case spkiDER
        case algorithm
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let id = try container.decode(String.self, forKey: .id)
        let name = try container.decodeIfPresent(String.self, forKey: .name) ?? id
        let keyID: Bytes
        do {
            keyID = try container.decodeIfPresent(Bytes.self, forKey: .keyID) ?? Bytes(Hex.decode(id))
        } catch {
            throw DecodingError.dataCorruptedError(forKey: .id, in: container, debugDescription: "\(error)")
        }
        let spkiDER = try container.decode(Bytes.self, forKey: .spkiDER)
        let algorithm = try container.decodeIfPresent(WireValue.self, forKey: .algorithm) ?? WireValue("ES256")
        do {
            try self.init(name: name, keyID: keyID, spkiDER: spkiDER, algorithm: algorithm)
        } catch {
            throw DecodingError.dataCorruptedError(forKey: .keyID, in: container, debugDescription: "\(error)")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(name, forKey: .name)
        try container.encode(keyID, forKey: .keyID)
        try container.encode(spkiDER, forKey: .spkiDER)
        try container.encode(algorithm, forKey: .algorithm)
    }
}
#endif

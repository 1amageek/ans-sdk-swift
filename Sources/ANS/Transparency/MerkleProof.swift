import Crypto

public struct MerkleProof: Sendable, Hashable {
    public let leafIndex: UInt64
    public let treeSize: UInt64
    public let leafHash: Bytes?
    public let rootHash: Bytes
    public let path: [Bytes]
    public let treeVersion: Int?

    public init(
        leafIndex: UInt64,
        treeSize: UInt64,
        leafHash: Bytes? = nil,
        rootHash: Bytes,
        path: [Bytes],
        treeVersion: Int? = nil
    ) {
        self.leafIndex = leafIndex
        self.treeSize = treeSize
        self.leafHash = leafHash
        self.rootHash = rootHash
        self.path = path
        self.treeVersion = treeVersion
    }

    /// RFC 9162 §2.1.3.2 / ANS-6 §4.3 inclusion proof verification.
    public func verify(leafBytes: Bytes) -> Bool {
        let computedLeafHash = Self.leafHash(leafBytes)
        if let leafHash, leafHash != computedLeafHash {
            return false
        }
        return verify(leafHash: computedLeafHash)
    }

    public func verify(leafHash: Bytes) -> Bool {
        guard treeSize > 0, leafIndex < treeSize, leafHash.count == 32, rootHash.count == 32 else {
            return false
        }
        var fn = leafIndex
        var sn = treeSize - 1
        var current = leafHash
        for sibling in path {
            guard sibling.count == 32, sn != 0 else {
                return false
            }
            if fn & 1 == 1 || fn == sn {
                current = Self.nodeHash(left: sibling, right: current)
                while fn & 1 == 0 && fn != 0 {
                    fn >>= 1
                    sn >>= 1
                }
            } else {
                current = Self.nodeHash(left: current, right: sibling)
            }
            fn >>= 1
            sn >>= 1
        }
        guard sn == 0 else {
            return false
        }
        return current == rootHash
    }

    public static func leafHash(_ bytes: Bytes) -> Bytes {
        var hasher = SHA256()
        update(&hasher, prefix: 0x00)
        update(&hasher, bytes: bytes)
        return Bytes(Array(hasher.finalize()))
    }

    public static func nodeHash(left: Bytes, right: Bytes) -> Bytes {
        var hasher = SHA256()
        update(&hasher, prefix: 0x01)
        update(&hasher, bytes: left)
        update(&hasher, bytes: right)
        return Bytes(Array(hasher.finalize()))
    }

    private static func update(_ hasher: inout SHA256, prefix: UInt8) {
        var prefix = prefix
        withUnsafePointer(to: &prefix) { pointer in
            let buffer = UnsafeRawBufferPointer(start: pointer, count: 1)
            hasher.update(bufferPointer: buffer)
        }
    }

    private static func update(_ hasher: inout SHA256, bytes: Bytes) {
        bytes.withUnsafeBytes { buffer in
            hasher.update(bufferPointer: buffer)
        }
    }
}

#if !hasFeature(Embedded)
extension MerkleProof: Codable {
    private enum CodingKeys: String, CodingKey {
        case leafIndex
        case treeSize
        case leafHash
        case rootHash
        case path
        case treeVersion
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let leafIndex = try container.decode(UInt64.self, forKey: .leafIndex)
        let treeSize = try container.decode(UInt64.self, forKey: .treeSize)
        let leafHashHex = try container.decodeIfPresent(String.self, forKey: .leafHash)
        let leafHash: Bytes?
        if let leafHashHex {
            do {
                leafHash = Bytes(try Hex.decode(leafHashHex))
            } catch {
                throw DecodingError.dataCorruptedError(
                    forKey: .leafHash,
                    in: container,
                    debugDescription: "Invalid hex leafHash: \(error)"
                )
            }
        } else {
            leafHash = nil
        }

        let rootHashBase64 = try container.decode(String.self, forKey: .rootHash)
        let rootHash: Bytes
        do {
            rootHash = try Base64.decode(rootHashBase64)
        } catch {
            throw DecodingError.dataCorruptedError(
                forKey: .rootHash,
                in: container,
                debugDescription: "Invalid base64 rootHash: \(error)"
            )
        }

        let pathStrings = try container.decode([String].self, forKey: .path)
        var path: [Bytes] = []
        path.reserveCapacity(pathStrings.count)
        for entry in pathStrings {
            do {
                path.append(try Base64.decode(entry))
            } catch {
                throw DecodingError.dataCorruptedError(
                    forKey: .path,
                    in: container,
                    debugDescription: "Invalid base64 path element: \(error)"
                )
            }
        }

        let treeVersion = try container.decodeIfPresent(Int.self, forKey: .treeVersion)
        self.init(
            leafIndex: leafIndex,
            treeSize: treeSize,
            leafHash: leafHash,
            rootHash: rootHash,
            path: path,
            treeVersion: treeVersion
        )
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(leafIndex, forKey: .leafIndex)
        try container.encode(treeSize, forKey: .treeSize)
        if let leafHash {
            try container.encode(Hex.encode(leafHash), forKey: .leafHash)
        }
        try container.encode(Base64.encode(rootHash), forKey: .rootHash)
        try container.encode(path.map { Base64.encode($0) }, forKey: .path)
        try container.encodeIfPresent(treeVersion, forKey: .treeVersion)
    }
}
#endif

import Crypto

public struct MerkleProof: Sendable, Hashable {
    public enum Direction: String, Sendable, Hashable {
        case left
        case right
    }

    public struct Step: Sendable, Hashable {
        public let direction: Direction
        public let hash: Bytes

        public init(direction: Direction, hash: Bytes) {
            self.direction = direction
            self.hash = hash
        }
    }

    public let leafIndex: UInt64
    public let treeSize: UInt64
    public let rootHash: Bytes
    public let steps: [Step]

    public init(leafIndex: UInt64, treeSize: UInt64, rootHash: Bytes, steps: [Step]) {
        self.leafIndex = leafIndex
        self.treeSize = treeSize
        self.rootHash = rootHash
        self.steps = steps
    }

    public func verify(leafBytes: Bytes) -> Bool {
        var current = Self.leafHash(leafBytes)
        for step in steps {
            switch step.direction {
            case .left:
                current = Self.nodeHash(left: step.hash, right: current)
            case .right:
                current = Self.nodeHash(left: current, right: step.hash)
            }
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
extension MerkleProof.Direction: Codable {}
extension MerkleProof.Step: Codable {}
extension MerkleProof: Codable {}
#endif

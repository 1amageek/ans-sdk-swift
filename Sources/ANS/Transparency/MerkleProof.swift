import Crypto

public struct MerkleProof: Sendable, Hashable {
    public enum Direction: String, Sendable, Hashable {
        case left
        case right
    }

    public struct Step: Sendable, Hashable {
        public let direction: Direction
        public let hash: [UInt8]

        public init(direction: Direction, hash: [UInt8]) {
            self.direction = direction
            self.hash = hash
        }
    }

    public let leafIndex: UInt64
    public let treeSize: UInt64
    public let rootHash: [UInt8]
    public let steps: [Step]

    public init(leafIndex: UInt64, treeSize: UInt64, rootHash: [UInt8], steps: [Step]) {
        self.leafIndex = leafIndex
        self.treeSize = treeSize
        self.rootHash = rootHash
        self.steps = steps
    }

    public func verify(leafBytes: [UInt8]) -> Bool {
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

    public static func leafHash(_ bytes: [UInt8]) -> [UInt8] {
        var hasher = SHA256()
        update(&hasher, prefix: 0x00)
        update(&hasher, bytes: bytes)
        return Array(hasher.finalize())
    }

    static func leafHash(_ bytes: ByteSlice) -> [UInt8] {
        var hasher = SHA256()
        update(&hasher, prefix: 0x00)
        update(&hasher, bytes: bytes)
        return Array(hasher.finalize())
    }

    public static func nodeHash(left: [UInt8], right: [UInt8]) -> [UInt8] {
        var hasher = SHA256()
        update(&hasher, prefix: 0x01)
        update(&hasher, bytes: left)
        update(&hasher, bytes: right)
        return Array(hasher.finalize())
    }

    static func nodeHash(left: ByteSlice, right: [UInt8]) -> [UInt8] {
        var hasher = SHA256()
        update(&hasher, prefix: 0x01)
        update(&hasher, bytes: left)
        update(&hasher, bytes: right)
        return Array(hasher.finalize())
    }

    static func nodeHash(left: [UInt8], right: ByteSlice) -> [UInt8] {
        var hasher = SHA256()
        update(&hasher, prefix: 0x01)
        update(&hasher, bytes: left)
        update(&hasher, bytes: right)
        return Array(hasher.finalize())
    }

    private static func update(_ hasher: inout SHA256, prefix: UInt8) {
        var prefix = prefix
        withUnsafePointer(to: &prefix) { pointer in
            let buffer = UnsafeRawBufferPointer(start: pointer, count: 1)
            hasher.update(bufferPointer: buffer)
        }
    }

    private static func update(_ hasher: inout SHA256, bytes: ByteSlice) {
        bytes.withUnsafeBuffer { buffer in
            hasher.update(bufferPointer: buffer)
        }
    }

    private static func update(_ hasher: inout SHA256, bytes: [UInt8]) {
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

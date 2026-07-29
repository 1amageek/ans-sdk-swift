import Crypto

extension HashFunction {
    static func hash(bytes: Bytes) -> Digest {
        var hasher = Self()
        bytes.withUnsafeBytes { buffer in
            hasher.update(bufferPointer: buffer)
        }
        return hasher.finalize()
    }
}

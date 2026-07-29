import Crypto
import Testing
@testable import ANS

@Suite("COSESign1")
struct COSESign1Tests {
    @Test(.timeLimit(.minutes(1)))
    func verifiesIncrementallyHashedSignatureStructure() throws {
        let privateKey = P256.Signing.PrivateKey()
        let spki = Array(privateKey.publicKey.derRepresentation)
        let keyID = Array(SHA256.hash(data: spki).prefix(4))
        let trustedKey = try TrustedSCITTKey(name: "tl.example.com", keyID: keyID, spkiDER: spki)
        let payload: [UInt8] = [1, 2, 3, 4]
        let protected = protectedHeader(keyID: keyID)
        let signatureStructure = signatureStructure(protected: protected, payload: payload)
        let digest = SHA256.hash(data: signatureStructure)
        let signature = Array(try privateKey.signature(for: digest).rawRepresentation)
        let bytes = coseSign1(protected: protected, payload: payload, signature: signature)

        let cose = try COSESign1(bytes: bytes)

        try cose.verifySignature(with: trustedKey)
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsTamperedPayload() throws {
        let privateKey = P256.Signing.PrivateKey()
        let spki = Array(privateKey.publicKey.derRepresentation)
        let keyID = Array(SHA256.hash(data: spki).prefix(4))
        let trustedKey = try TrustedSCITTKey(name: "tl.example.com", keyID: keyID, spkiDER: spki)
        let protected = protectedHeader(keyID: keyID)
        let signedPayload: [UInt8] = [1, 2, 3, 4]
        let digest = SHA256.hash(data: signatureStructure(protected: protected, payload: signedPayload))
        let signature = Array(try privateKey.signature(for: digest).rawRepresentation)
        let bytes = coseSign1(protected: protected, payload: [1, 2, 3, 5], signature: signature)
        let cose = try COSESign1(bytes: bytes)

        #expect(throws: SCITTError.self) {
            try cose.verifySignature(with: trustedKey)
        }
    }
}

private func protectedHeader(keyID: [UInt8]) -> [UInt8] {
    [0xA2, 0x01, 0x26, 0x04, 0x44] + keyID
}

private func signatureStructure(protected: [UInt8], payload: [UInt8]) -> [UInt8] {
    [0x84, 0x6A] + Array("Signature1".utf8)
        + encodedByteString(protected)
        + [0x40]
        + encodedByteString(payload)
}

private func coseSign1(protected: [UInt8], payload: [UInt8], signature: [UInt8]) -> [UInt8] {
    [0xD2, 0x84]
        + encodedByteString(protected)
        + [0xA0]
        + encodedByteString(payload)
        + encodedByteString(signature)
}

private func encodedByteString(_ bytes: [UInt8]) -> [UInt8] {
    if bytes.count < 24 {
        return [0x40 | UInt8(bytes.count)] + bytes
    }
    return [0x58, UInt8(bytes.count)] + bytes
}

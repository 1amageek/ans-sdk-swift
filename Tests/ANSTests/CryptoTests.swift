import Crypto
import Testing
@testable import ANS

@Suite("Crypto")
struct CryptoTests {
    @Test(.timeLimit(.minutes(1)))
    func generatesP256KeyPairPEM() throws {
        let keyPair = KeyGenerator().p256()

        #expect(keyPair.privateKeyPEM.contains("BEGIN PRIVATE KEY"))
        #expect(keyPair.publicKeyPEM.contains("BEGIN PUBLIC KEY"))
        #expect(!keyPair.privateKeyDER.isEmpty)
        #expect(!keyPair.publicKeyDER.isEmpty)
    }

    @Test(.timeLimit(.minutes(1)))
    func generatesAdditionalECKeyPairs() throws {
        let generator = KeyGenerator()

        #expect(generator.p384().algorithm == .p384)
        #expect(generator.p521().algorithm == .p521)
    }

    @Test(.timeLimit(.minutes(1)))
    func serverCSRContainsDNSSubjectAlternativeName() throws {
        let host = try Host(rawValue: "agent.example.com")
        let keyPair = KeyGenerator().p256()

        let csr = try CSRGenerator().serverCSR(host: host, keyPair: keyPair)

        #expect(csr.pem.contains("BEGIN CERTIFICATE REQUEST"))
        #expect(csr.der.containsSubsequence(Array("agent.example.com".utf8)))
    }

    @Test(.timeLimit(.minutes(1)))
    func identityCSRContainsANSNameSubjectAlternativeName() throws {
        let host = try Host(rawValue: "agent.example.com")
        let name = Name(version: try Version("1.2.3"), host: host)
        let keyPair = KeyGenerator().p256()

        let csr = try CSRGenerator().identityCSR(name: name, keyPair: keyPair)

        #expect(csr.der.containsSubsequence(Array(host.rawValue.utf8)))
        #expect(csr.der.containsSubsequence(Array(name.rawValue.utf8)))
    }

    @Test(.timeLimit(.minutes(1)))
    func generatedCSRSignatureVerifiesAgainstItsKeyPair() throws {
        let host = try Host(rawValue: "agent.example.com")
        let keyPair = KeyGenerator().p256()
        let csr = try CSRGenerator().serverCSR(host: host, keyPair: keyPair)

        var outer = TestDERReader(csr.der)
        let request = try outer.read(tag: 0x30)
        #expect(outer.isAtEnd)

        var body = TestDERReader(request.content)
        let info = try body.read(tag: 0x30)
        _ = try body.read(tag: 0x30)
        let signatureBitString = try body.read(tag: 0x03)
        #expect(body.isAtEnd)
        #expect(signatureBitString.content.first == 0)

        let signatureBytes = signatureBitString.content.slice(1..<signatureBitString.content.count)
        let signature = try P256.Signing.ECDSASignature(derRepresentation: signatureBytes)
        guard case .p256(let privateKey) = keyPair.storage else {
            Issue.record("Expected P-256 key storage")
            return
        }
        #expect(privateKey.publicKey.isValidSignature(signature, for: SHA256.hash(data: info.full)))
    }
}

private extension Bytes {
    func containsSubsequence(_ candidate: [UInt8]) -> Bool {
        guard !candidate.isEmpty, candidate.count <= count else {
            return false
        }

        for offset in 0...(count - candidate.count) {
            if candidate.indices.allSatisfy({ self[offset + $0] == candidate[$0] }) {
                return true
            }
        }
        return false
    }
}

private struct TestDERReader {
    struct Element {
        let content: Bytes
        let full: Bytes
    }

    private let bytes: Bytes
    private var offset = 0

    init(_ bytes: Bytes) {
        self.bytes = bytes
    }

    var isAtEnd: Bool {
        offset == bytes.count
    }

    mutating func read(tag: UInt8) throws -> Element {
        let start = offset
        guard offset < bytes.count, bytes[offset] == tag else {
            throw TestDERError.invalidTag
        }
        offset += 1
        let length = try readLength()
        guard length <= bytes.count - offset else {
            throw TestDERError.truncated
        }
        let contentStart = offset
        offset += length
        return Element(
            content: bytes.slice(contentStart..<offset),
            full: bytes.slice(start..<offset)
        )
    }

    private mutating func readLength() throws -> Int {
        guard offset < bytes.count else {
            throw TestDERError.truncated
        }
        let first = bytes[offset]
        offset += 1
        guard first & 0x80 != 0 else {
            return Int(first)
        }

        let byteCount = Int(first & 0x7F)
        guard byteCount > 0, byteCount <= MemoryLayout<Int>.size, byteCount <= bytes.count - offset else {
            throw TestDERError.invalidLength
        }
        var length = 0
        for _ in 0..<byteCount {
            let (shifted, shiftOverflow) = length.multipliedReportingOverflow(by: 256)
            let (next, additionOverflow) = shifted.addingReportingOverflow(Int(bytes[offset]))
            guard !shiftOverflow, !additionOverflow else {
                throw TestDERError.invalidLength
            }
            length = next
            offset += 1
        }
        return length
    }
}

private enum TestDERError: Error {
    case invalidTag
    case invalidLength
    case truncated
}

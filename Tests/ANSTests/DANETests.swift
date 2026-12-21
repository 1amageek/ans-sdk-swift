import Testing
import ANS

@Suite("DANE")
struct DANETests {
    @Test(.timeLimit(.minutes(1)))
    func verifiesFullCertificateSHA256Record() throws {
        let der: Bytes = [1, 2, 3, 4, 5]
        let fingerprint = try Fingerprint.sha256(bytes: der)
        let certificate = CertificateIdentity(
            commonName: "agent.example.com",
            dnsNames: ["agent.example.com"],
            fingerprint: fingerprint,
            derBytes: der
        )
        let record = TLSARecord(
            usage: .domainIssuedCertificate,
            selector: .fullCertificate,
            matchingType: .sha256,
            certificateAssociationData: fingerprint.bytes,
            dnssecSecure: true
        )

        let result = DANE.verify(certificate: certificate, records: [record], policy: .required)

        #expect(result.isAcceptable(for: .required))
    }

    @Test(.timeLimit(.minutes(1)))
    func skipsUnsignedRecordsWhenValidateIfPresentAndRejectsWhenRequired() throws {
        let der: Bytes = [1, 2, 3, 4, 5]
        let fingerprint = try Fingerprint.sha256(bytes: der)
        let otherFingerprint = try Fingerprint.sha256(bytes: [9, 9, 9])
        let certificate = CertificateIdentity(
            dnsNames: ["agent.example.com"],
            fingerprint: fingerprint,
            derBytes: der
        )
        let unsignedMismatch = TLSARecord(
            usage: .domainIssuedCertificate,
            selector: .fullCertificate,
            matchingType: .sha256,
            certificateAssociationData: otherFingerprint.bytes,
            dnssecSecure: false
        )

        let optionalResult = DANE.verify(certificate: certificate, records: [unsignedMismatch], policy: .validateIfPresent)
        #expect(optionalResult == .skipped)
        #expect(optionalResult.isAcceptable(for: .validateIfPresent))

        let requiredResult = DANE.verify(certificate: certificate, records: [unsignedMismatch], policy: .required)
        #expect(requiredResult == .dnssecFailed)
        #expect(!requiredResult.isAcceptable(for: .required))
    }
}

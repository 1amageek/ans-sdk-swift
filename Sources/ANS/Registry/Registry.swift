public protocol Registry: Sendable {
    func register(_ request: Registration.Request) async throws(ANSFailure) -> Registration.Pending
    func registerAgent(_ request: Registration.Request) async throws(ANSFailure) -> Registration.Pending
    func listAgents(
        page: Page?,
        statuses: [Registration.Status],
        host: Host?
    ) async throws(ANSFailure) -> Agent.Page
    func agent(id: Agent.ID) async throws(ANSFailure) -> Agent
    func agentDetails(id: Agent.ID) async throws(ANSFailure) -> Agent
    func challengeDetails(agentID: Agent.ID) async throws(ANSFailure) -> [Registration.Challenge]
    func verifyACME(agentID: Agent.ID) async throws(ANSFailure) -> Registration.Status
    func validateRegistration(agentID: Agent.ID) async throws(ANSFailure) -> Registration.Status
    func startDomainValidation(
        agentID: Agent.ID,
        domain: Host?,
        method: Registration.DomainValidationMethod
    ) async throws(ANSFailure) -> Registration.DomainValidationChallenge
    func verifyDomainChallenge(agentID: Agent.ID, validationID: String) async throws(ANSFailure) -> Registration.DomainProof
    func verifyDNS(agentID: Agent.ID) async throws(ANSFailure) -> Registration.Status
    func verifyDNSRecords(agentID: Agent.ID) async throws(ANSFailure) -> Registration.Status
    func search(_ search: Search) async throws(ANSFailure) -> Search.Result
    func resolve(host: Host, version: VersionRequirement) async throws(ANSFailure) -> Resolution?
    func certificates(agentID: Agent.ID, kind: Certificate.Kind) async throws(ANSFailure) -> [Certificate]
    func agentCertificates(agentID: Agent.ID, kind: Certificate.Kind) async throws(ANSFailure) -> [Certificate]
    func submitCSR(agentID: Agent.ID, kind: Certificate.Kind, pem: String) async throws(ANSFailure) -> CSRSubmission
    func submitAgentCSR(agentID: Agent.ID, kind: Certificate.Kind, pem: String) async throws(ANSFailure) -> CSRSubmission
    func submitIdentityCertificate(
        agentID: Agent.ID,
        request: Registration.IdentityCertificateSubmission
    ) async throws(ANSFailure) -> Registration.IdentityCertificateResult
    func retireCertificate(
        agentID: Agent.ID,
        kind: Certificate.Kind,
        fingerprint: Fingerprint
    ) async throws(ANSFailure)
    func csrStatus(agentID: Agent.ID, csrID: String) async throws(ANSFailure) -> CSR
    func agentCSRStatus(agentID: Agent.ID, csrID: String) async throws(ANSFailure) -> CSR
    func submitServerCertificateRenewal(
        agentID: Agent.ID,
        request: Renewal.Request
    ) async throws(ANSFailure) -> Renewal.Submission
    func serverCertificateRenewalStatus(agentID: Agent.ID) async throws(ANSFailure) -> Renewal.Status
    func cancelServerCertificateRenewal(agentID: Agent.ID) async throws(ANSFailure)
    func verifyRenewalACME(agentID: Agent.ID) async throws(ANSFailure) -> Renewal.Verification
    func events(page: Page?, providerID: String?, lastLogID: String?) async throws(ANSFailure) -> EventPage
    func revoke(agentID: Agent.ID, request: RevocationRequest) async throws(ANSFailure) -> RevocationResponse
    func revokeAgent(agentID: Agent.ID, request: RevocationRequest) async throws(ANSFailure) -> RevocationResponse
    func registerIdentity(value: String) async throws(ANSFailure) -> Identity.ChallengeRound
    func listIdentities(page: Page?) async throws(ANSFailure) -> Identity.Page
    func identity(id: Identity.ID) async throws(ANSFailure) -> Identity.Details
    func rotateIdentity(id: Identity.ID, value: String) async throws(ANSFailure) -> Identity.ChallengeRound
    func verifyIdentityControl(id: Identity.ID, signedProofs: [String]) async throws(ANSFailure) -> Identity.Details
    func verifyIdentityControl(id: Identity.ID, ethSignature: Identity.EthereumSignature) async throws(ANSFailure) -> Identity.Details
    func revokeIdentity(id: Identity.ID) async throws(ANSFailure) -> Identity.Details
    func linkIdentity(id: Identity.ID, agentIDs: [Agent.ID]) async throws(ANSFailure) -> Identity.LinkResult
    func unlinkIdentity(id: Identity.ID, agentID: Agent.ID) async throws(ANSFailure)
}

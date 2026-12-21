#if !hasFeature(Embedded)
public struct RegistryClient: Registry {
    private let client: Client

    public init(client: Client) {
        self.client = client
    }

    public func register(_ request: Registration.Request) async throws(ANSFailure) -> Registration.Pending {
        guard let version = request.version else {
            throw .validation(.missingVersion)
        }
        guard request.identityCSRPEM != nil else {
            throw .validation(.missingIdentityCSRPEM)
        }

        let response = try await client.post(
            RegistrationPendingDTO.self,
            path: client.paths.registerPath,
            body: RegistrationRequestDTO(request, version: version)
        )
        return try response.pending(requiresAgentID: false)
    }

    public func registerAgent(_ request: Registration.Request) async throws(ANSFailure) -> Registration.Pending {
        let response = try await client.post(
            RegistrationPendingDTO.self,
            path: client.paths.agentsPath,
            body: AgentRegistrationRequestDTO(request)
        )
        return try response.pending(requiresAgentID: true)
    }

    public func listAgents(
        page: Page? = nil,
        statuses: [Registration.Status] = [],
        host: Host? = nil
    ) async throws(ANSFailure) -> Agent.Page {
        var queryItems: [(String, String?)] = [
            ("limit", page?.limit.map(String.init)),
            ("cursor", page?.cursor),
            ("agentHost", host?.rawValue),
        ]
        queryItems.append(contentsOf: statuses.map { ("status", $0.rawValue) })
        return try await client.get(AgentListResponseDTO.self, path: client.paths.agentsPath, queryItems: queryItems).page()
    }

    public func agent(id: Agent.ID) async throws(ANSFailure) -> Agent {
        try await client.get(AgentDetailsDTO.self, path: client.paths.agentPath(id: id)).agent()
    }

    public func agentDetails(id: Agent.ID) async throws(ANSFailure) -> Agent {
        try await client.get(AgentDetailsDTO.self, path: client.paths.v2AgentPath(id: id)).agent()
    }

    public func challengeDetails(agentID: Agent.ID) async throws(ANSFailure) -> [Registration.Challenge] {
        try await client.get(
            ChallengeDetailsDTO.self,
            path: client.paths.challengePath(agentID: agentID)
        ).challenges.map { $0.challenge() }
    }

    public func verifyACME(agentID: Agent.ID) async throws(ANSFailure) -> Registration.Status {
        try await client.post(StatusDTO.self, path: client.paths.verifyACMEPath(agentID: agentID)).status
    }

    public func validateRegistration(agentID: Agent.ID) async throws(ANSFailure) -> Registration.Status {
        try await client.post(StatusDTO.self, path: client.paths.validateRegistrationPath(agentID: agentID)).status
    }

    public func startDomainValidation(
        agentID: Agent.ID,
        domain: Host? = nil,
        method: Registration.DomainValidationMethod = .dns01
    ) async throws(ANSFailure) -> Registration.DomainValidationChallenge {
        let body = DomainValidationStartRequestDTO(domain: domain?.rawValue, method: method.rawValue)
        let response = try await client.post(
            DomainValidationChallengeDTO.self,
            path: client.paths.domainValidationPath(agentID: agentID),
            body: body
        )
        return try response.domainValidationChallenge()
    }

    public func verifyDomainChallenge(
        agentID: Agent.ID,
        validationID: String
    ) async throws(ANSFailure) -> Registration.DomainProof {
        let body = VerifyDomainChallengeRequestDTO(validationId: validationID)
        return try await client.post(
            Registration.DomainProof.self,
            path: client.paths.validateRegistrationPath(agentID: agentID),
            body: body
        )
    }

    public func verifyDNS(agentID: Agent.ID) async throws(ANSFailure) -> Registration.Status {
        try await client.post(StatusDTO.self, path: client.paths.verifyDNSPath(agentID: agentID)).status
    }

    public func verifyDNSRecords(agentID: Agent.ID) async throws(ANSFailure) -> Registration.Status {
        try await client.post(StatusDTO.self, path: client.paths.verifyDNSRecordsPath(agentID: agentID)).status
    }

    public func search(_ search: Search) async throws(ANSFailure) -> Search.Result {
        let queryItems = search.queryItems()
        let response = try await client.get(SearchResponseDTO.self, path: client.paths.searchPath, queryItems: queryItems)
        return try response.result()
    }

    public func resolve(host: Host, version: VersionRequirement) async throws(ANSFailure) -> Resolution? {
        let body = ResolutionRequestDTO(agentHost: host.rawValue, version: version.rawValue)
        let response = try await client.post(ResolutionResponseDTO.self, path: client.paths.resolutionPath, body: body)
        return try response.resolution()
    }

    public func certificates(agentID: Agent.ID, kind: Certificate.Kind) async throws(ANSFailure) -> [Certificate] {
        let response = try await client.get(
            [CertificateDTO].self,
            path: client.paths.certificatesPath(agentID: agentID, kind: kind)
        )
        return response.map { $0.certificate() }
    }

    public func agentCertificates(agentID: Agent.ID, kind: Certificate.Kind) async throws(ANSFailure) -> [Certificate] {
        let response = try await client.get(
            [CertificateDTO].self,
            path: client.paths.agentCertificatesPath(agentID: agentID, kind: kind)
        )
        return response.map { $0.certificate() }
    }

    public func submitCSR(agentID: Agent.ID, kind: Certificate.Kind, pem: String) async throws(ANSFailure) -> CSRSubmission {
        let response = try await client.post(
            CSRSubmissionDTO.self,
            path: client.paths.certificatesPath(agentID: agentID, kind: kind),
            body: CSRRequestDTO(csrPEM: pem)
        )
        return response.submission()
    }

    public func submitAgentCSR(agentID: Agent.ID, kind: Certificate.Kind, pem: String) async throws(ANSFailure) -> CSRSubmission {
        let response = try await client.post(
            CSRSubmissionDTO.self,
            path: client.paths.agentCertificatesPath(agentID: agentID, kind: kind),
            body: CSRRequestDTO(csrPEM: pem)
        )
        return response.submission()
    }

    public func submitIdentityCertificate(
        agentID: Agent.ID,
        request: Registration.IdentityCertificateSubmission
    ) async throws(ANSFailure) -> Registration.IdentityCertificateResult {
        let response = try await client.post(
            IdentityCertificateSubmissionResponseDTO.self,
            path: client.paths.agentCertificatesPath(agentID: agentID, kind: .identity),
            body: request
        )
        return try response.result()
    }

    public func retireCertificate(
        agentID: Agent.ID,
        kind: Certificate.Kind,
        fingerprint: Fingerprint
    ) async throws(ANSFailure) {
        try await client.delete(
            path: client.paths.retireCertificatePath(agentID: agentID, kind: kind, fingerprint: fingerprint)
        )
    }

    public func csrStatus(agentID: Agent.ID, csrID: String) async throws(ANSFailure) -> CSR {
        try await client.get(CSRStatusDTO.self, path: client.paths.csrStatusPath(agentID: agentID, csrID: csrID)).csr()
    }

    public func agentCSRStatus(agentID: Agent.ID, csrID: String) async throws(ANSFailure) -> CSR {
        try await client.get(CSRStatusDTO.self, path: client.paths.agentCSRStatusPath(agentID: agentID, csrID: csrID)).csr()
    }

    public func submitServerCertificateRenewal(
        agentID: Agent.ID,
        request: Renewal.Request
    ) async throws(ANSFailure) -> Renewal.Submission {
        try await client.post(
            Renewal.Submission.self,
            path: client.paths.serverCertificateRenewalPath(agentID: agentID),
            body: request
        )
    }

    public func serverCertificateRenewalStatus(agentID: Agent.ID) async throws(ANSFailure) -> Renewal.Status {
        try await client.get(Renewal.Status.self, path: client.paths.serverCertificateRenewalPath(agentID: agentID))
    }

    public func cancelServerCertificateRenewal(agentID: Agent.ID) async throws(ANSFailure) {
        try await client.delete(path: client.paths.serverCertificateRenewalPath(agentID: agentID))
    }

    public func verifyRenewalACME(agentID: Agent.ID) async throws(ANSFailure) -> Renewal.Verification {
        try await client.post(Renewal.Verification.self, path: client.paths.verifyRenewalACMEPath(agentID: agentID))
    }

    public func events(page: Page? = nil, providerID: String? = nil, lastLogID: String? = nil) async throws(ANSFailure) -> EventPage {
        var queryItems: [(String, String?)] = []
        queryItems.append(("limit", page?.limit.map(String.init)))
        queryItems.append(("providerId", providerID))
        queryItems.append(("lastLogId", lastLogID))
        let response = try await client.get(EventPageDTO.self, path: client.paths.eventsPath, queryItems: queryItems)
        return try response.page()
    }

    public func revoke(agentID: Agent.ID, request: RevocationRequest) async throws(ANSFailure) -> RevocationResponse {
        let response = try await client.post(
            RevocationResponseDTO.self,
            path: client.paths.revokePath(agentID: agentID),
            body: RevocationRequestDTO(request)
        )
        return try response.response()
    }

    public func revokeAgent(agentID: Agent.ID, request: RevocationRequest) async throws(ANSFailure) -> RevocationResponse {
        let response = try await client.post(
            RevocationResponseDTO.self,
            path: client.paths.v2RevokePath(agentID: agentID),
            body: RevocationRequestDTO(request)
        )
        return try response.response()
    }

    public func registerIdentity(value: String) async throws(ANSFailure) -> Identity.ChallengeRound {
        try await client.post(
            Identity.ChallengeRound.self,
            path: client.paths.identitiesPath,
            body: IdentityRegistrationRequestDTO(value: value)
        )
    }

    public func listIdentities(page: Page? = nil) async throws(ANSFailure) -> Identity.Page {
        let queryItems = [
            ("limit", page?.limit.map(String.init)),
            ("cursor", page?.cursor),
        ]
        return try await client.get(Identity.Page.self, path: client.paths.identitiesPath, queryItems: queryItems)
    }

    public func identity(id: Identity.ID) async throws(ANSFailure) -> Identity.Details {
        try await client.get(Identity.Details.self, path: client.paths.identityPath(id: id))
    }

    public func rotateIdentity(id: Identity.ID, value: String) async throws(ANSFailure) -> Identity.ChallengeRound {
        try await client.put(
            Identity.ChallengeRound.self,
            path: client.paths.identityPath(id: id),
            body: IdentityRegistrationRequestDTO(value: value)
        )
    }

    public func verifyIdentityControl(id: Identity.ID, signedProofs: [String]) async throws(ANSFailure) -> Identity.Details {
        try await client.post(
            Identity.Details.self,
            path: client.paths.verifyIdentityControlPath(id: id),
            body: VerifyControlRequestDTO(signedProofs: signedProofs, ethSignature: nil)
        )
    }

    public func verifyIdentityControl(
        id: Identity.ID,
        ethSignature: Identity.EthereumSignature
    ) async throws(ANSFailure) -> Identity.Details {
        try await client.post(
            Identity.Details.self,
            path: client.paths.verifyIdentityControlPath(id: id),
            body: VerifyControlRequestDTO(signedProofs: nil, ethSignature: ethSignature)
        )
    }

    public func revokeIdentity(id: Identity.ID) async throws(ANSFailure) -> Identity.Details {
        try await client.post(Identity.Details.self, path: client.paths.revokeIdentityPath(id: id))
    }

    public func linkIdentity(id: Identity.ID, agentIDs: [Agent.ID]) async throws(ANSFailure) -> Identity.LinkResult {
        try await client.post(
            Identity.LinkResult.self,
            path: client.paths.identityLinksPath(id: id),
            body: IdentityLinkRequestDTO(agentIds: agentIDs)
        )
    }

    public func unlinkIdentity(id: Identity.ID, agentID: Agent.ID) async throws(ANSFailure) {
        try await client.delete(path: client.paths.identityLinkPath(id: id, agentID: agentID))
    }
}

private extension Search {
    func queryItems() -> [(String, String?)] {
        var items: [(String, String?)] = []
        items.append(("agentHost", host?.rawValue))
        items.append(("agentDisplayName", displayName))
        items.append(("version", version?.rawValue))
        items.append(("protocol", protocolKind?.rawValue))
        for status in statuses {
            items.append(("status", status.rawValue))
        }
        items.append(("limit", page?.limit.map(String.init)))
        items.append(("offset", page?.offset.map(String.init)))
        return items
    }
}

private struct RegistrationRequestDTO: Encodable {
    let agentDisplayName: String
    let agentHost: String
    let agentDescription: String?
    let identityCsrPEM: String?
    let serverCertificatePEM: String?
    let serverCertificateChainPEM: String?
    let serverCsrPEM: String?
    let version: String
    let endpoints: [EndpointDTO]

    init(_ request: Registration.Request, version: Version) {
        self.agentDisplayName = request.displayName
        self.agentHost = request.host.rawValue
        self.agentDescription = request.description
        self.identityCsrPEM = request.identityCSRPEM
        self.serverCertificatePEM = request.serverCertificatePEM
        self.serverCertificateChainPEM = request.serverCertificateChainPEM
        self.serverCsrPEM = request.serverCSRPEM
        self.version = version.rawValue
        self.endpoints = request.endpoints.map(EndpointDTO.init)
    }
}

private struct AgentRegistrationRequestDTO: Encodable {
    let agentDisplayName: String
    let agentHost: String
    let agentDescription: String?
    let identityCsrPEM: String?
    let identityCertificatePEM: String?
    let identityCertificateChainPEM: String?
    let serverCertificatePEM: String?
    let serverCertificateChainPEM: String?
    let serverCsrPEM: String?
    let version: String?
    let discoveryProfiles: [String]?
    let endpoints: [EndpointDTO]

    init(_ request: Registration.Request) {
        self.agentDisplayName = request.displayName
        self.agentHost = request.host.rawValue
        self.agentDescription = request.description
        self.identityCsrPEM = request.identityCSRPEM
        self.identityCertificatePEM = request.identityCertificatePEM
        self.identityCertificateChainPEM = request.identityCertificateChainPEM
        self.serverCertificatePEM = request.serverCertificatePEM
        self.serverCertificateChainPEM = request.serverCertificateChainPEM
        self.serverCsrPEM = request.serverCSRPEM
        self.version = request.version?.rawValue
        self.discoveryProfiles = request.discoveryProfiles.isEmpty ? nil : request.discoveryProfiles.map(\.rawValue)
        self.endpoints = request.endpoints.map(EndpointDTO.init)
    }
}

private struct EndpointDTO: Codable {
    let agentUrl: String
    let metaDataUrl: String?
    let metaDataHash: String?
    let documentationUrl: String?
    let `protocol`: String
    let transports: [String]?
    let functions: [FunctionDTO]?

    init(_ endpoint: Endpoint) {
        self.agentUrl = endpoint.url.rawValue
        self.metaDataUrl = endpoint.metadataURL?.rawValue
        self.metaDataHash = endpoint.metadataHash?.rawValue
        self.documentationUrl = endpoint.documentationURL?.rawValue
        self.protocol = endpoint.protocolKind.rawValue
        self.transports = endpoint.transports.isEmpty ? nil : endpoint.transports.map(\.rawValue)
        self.functions = endpoint.functions.isEmpty ? nil : endpoint.functions.map(FunctionDTO.init)
    }

    func endpoint() throws(ANSFailure) -> Endpoint {
        try withANSFailure {
            try Endpoint(
                url: URI(rawValue: agentUrl),
                protocolKind: Endpoint.ProtocolKind(rawValue: `protocol`),
                transports: (transports ?? []).map(Endpoint.TransportKind.init(rawValue:)),
                metadataURL: metaDataUrl.map { try URI(rawValue: $0) },
                metadataHash: try metaDataHash.map(Fingerprint.init(rawValue:)),
                documentationURL: documentationUrl.map { try URI(rawValue: $0) },
                functions: (functions ?? []).map { $0.function() }
            )
        }
    }
}

private struct FunctionDTO: Codable {
    let id: String
    let name: String
    let tags: [String]?

    init(_ function: Function) {
        self.id = function.id
        self.name = function.name
        self.tags = function.tags
    }

    func function() -> Function {
        Function(id: id, name: name, tags: tags ?? [])
    }
}

private struct RegistrationPendingDTO: Decodable {
    let status: String?
    let ansName: String
    let agentId: String?
    let challenges: [ChallengeDTO]?
    let dnsRecords: [DNSRecordDTO]?
    let expiresAt: String?
    let links: [LinkDTO]?
    let nextSteps: [NextStepDTO]?

    func pending(requiresAgentID: Bool) throws(ANSFailure) -> Registration.Pending {
        try withANSFailure {
            let name = try Name(rawValue: ansName)
            if requiresAgentID, agentId == nil {
                throw ValidationError.missingAgentID
            }
            let agent = Agent(
                id: Agent.ID(rawValue: agentId ?? ansName),
                name: name,
                host: name.host,
                displayName: name.host.rawValue,
                version: name.version,
                status: status.map(Registration.Status.init(rawValue:)) ?? .pendingValidation,
                endpoints: []
            )
            return Registration.Pending(
                agent: agent,
                status: status.map(Registration.Status.init(rawValue:)),
                expiresAt: expiresAt,
                challenges: (challenges ?? []).map { $0.challenge() },
                dnsRecords: (dnsRecords ?? []).map { $0.record() },
                links: (links ?? []).map { $0.link() },
                steps: (nextSteps ?? []).map { $0.step() }
            )
        }
    }
}

private struct ChallengeDetailsDTO: Decodable {
    let challenges: [ChallengeDTO]
}

private struct ChallengeDTO: Decodable {
    let type: String
    let token: String?
    let keyAuthorization: String?
    let httpPath: String?
    let dnsRecord: DNSRecordDTO?
    let expiresAt: String?

    func challenge() -> Registration.Challenge {
        Registration.Challenge(
            type: WireValue(type),
            token: token,
            keyAuthorization: keyAuthorization,
            httpPath: httpPath,
            dnsRecord: dnsRecord?.record(),
            expiresAt: expiresAt
        )
    }
}

private struct DNSRecordDTO: Codable {
    let name: String
    let type: String
    let value: String
    let purpose: String?
    let ttl: Int?
    let priority: Int?
    let required: Bool?

    func record() -> Registration.DNSRecord {
        Registration.DNSRecord(
            name: name,
            type: WireValue(type),
            value: value,
            purpose: purpose.map { WireValue($0) },
            ttl: ttl,
            priority: priority,
            required: required ?? false
        )
    }
}

private struct NextStepDTO: Decodable {
    let action: String
    let description: String?
    let endpoint: String?

    func step() -> Registration.Step {
        Registration.Step(kind: WireValue(action), message: description ?? endpoint ?? action)
    }
}

private struct LinkDTO: Codable {
    let href: String
    let rel: String

    func link() -> Registration.Link {
        Registration.Link(href: href, rel: rel)
    }
}

private struct StatusDTO: Decodable {
    let status: Registration.Status

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        do {
            let value = try container.decode(String.self)
            self.status = Registration.Status(rawValue: value)
            return
        } catch {
            let object = try decoder.container(keyedBy: CodingKeys.self)
            self.status = Registration.Status(rawValue: try object.decode(String.self, forKey: .status))
        }
    }

    private enum CodingKeys: String, CodingKey {
        case status
    }
}

private struct AgentDetailsDTO: Decodable {
    let agentId: String
    let agentDisplayName: String
    let agentHost: String
    let agentDescription: String?
    let ansName: String?
    let version: String?
    let ttl: Int?
    let registrationTimestamp: String?
    let lastRenewalTimestamp: String?
    let domainValidation: Registration.DomainProof?
    let agentStatus: StatusDTO?
    let status: StatusDTO?
    let endpoints: [EndpointDTO]
    let links: [LinkDTO]?
    let identities: [Identity.LinkedIdentity]?

    func agent() throws(ANSFailure) -> Agent {
        try withANSFailure {
            let host = try Host(rawValue: agentHost)
            let versionValue: Version?
            if let version {
                versionValue = try Version(version)
            } else {
                versionValue = nil
            }
            let name = try ansName.map { try Name(rawValue: $0) }
            return Agent(
                id: Agent.ID(rawValue: agentId),
                name: name,
                host: host,
                displayName: agentDisplayName,
                description: agentDescription,
                version: versionValue,
                status: agentStatus?.status ?? status?.status ?? .active,
                endpoints: try endpoints.map { try $0.endpoint() },
                ttl: ttl,
                registrationTimestamp: registrationTimestamp,
                lastRenewalTimestamp: lastRenewalTimestamp,
                domainValidation: domainValidation,
                links: (links ?? []).map { $0.link() },
                identities: identities ?? []
            )
        }
    }
}

private struct AgentListResponseDTO: Decodable {
    let items: [AgentDetailsDTO]
    let returnedCount: Int
    let limit: Int
    let nextCursor: String?
    let hasMore: Bool

    func page() throws(ANSFailure) -> Agent.Page {
        try withANSFailure {
            try Agent.Page(
                items: items.map { try $0.agent() },
                returnedCount: returnedCount,
                limit: limit,
                nextCursor: nextCursor,
                hasMore: hasMore
            )
        }
    }
}

private struct SearchResponseDTO: Decodable {
    let agents: [SearchAgentDTO]
    let totalCount: Int?
    let returnedCount: Int?
    let hasMore: Bool?

    func result() throws(ANSFailure) -> Search.Result {
        try withANSFailure {
            try Search.Result(
                agents: agents.map { try $0.agent() },
                totalCount: totalCount,
                returnedCount: returnedCount,
                hasMore: hasMore ?? false
            )
        }
    }
}

private struct SearchAgentDTO: Decodable {
    let agentDisplayName: String
    let agentHost: String
    let agentDescription: String?
    let ansName: String?
    let version: String?
    let endpoints: [EndpointDTO]

    func agent() throws(ANSFailure) -> Agent {
        try withANSFailure {
            let host = try Host(rawValue: agentHost)
            let parsedName = try ansName.map { try Name(rawValue: $0) }
            return Agent(
                id: Agent.ID(rawValue: ansName ?? agentHost),
                name: parsedName,
                host: host,
                displayName: agentDisplayName,
                description: agentDescription,
                version: try version.map { try Version($0) },
                status: .active,
                endpoints: try endpoints.map { try $0.endpoint() }
            )
        }
    }
}

private struct ResolutionRequestDTO: Encodable {
    let agentHost: String
    let version: String
}

private struct ResolutionResponseDTO: Decodable {
    let agent: AgentDetailsDTO?
    let endpoint: EndpointDTO?

    func resolution() throws(ANSFailure) -> Resolution? {
        try withANSFailure {
            guard let agent else {
                return nil
            }
            return try Resolution(agent: agent.agent(), endpoint: endpoint?.endpoint())
        }
    }
}

private struct CertificateDTO: Decodable {
    let certificatePEM: String
    let chainPEM: String?
    let certificateIssuer: String?
    let certificateSubject: String?
    let certificateSerialNumber: String?
    let certificatePublicKeyAlgorithm: String?
    let certificateSignatureAlgorithm: String?
    let certificateValidFrom: String?
    let certificateValidTo: String?
    let csrId: String?

    func certificate() -> Certificate {
        Certificate(
            pem: certificatePEM,
            chainPEM: chainPEM,
            issuer: certificateIssuer,
            subject: certificateSubject,
            serialNumber: certificateSerialNumber,
            validFrom: certificateValidFrom,
            validTo: certificateValidTo,
            csrID: csrId,
            publicKeyAlgorithm: certificatePublicKeyAlgorithm,
            signatureAlgorithm: certificateSignatureAlgorithm
        )
    }
}

private struct DomainValidationStartRequestDTO: Encodable {
    let domain: String?
    let method: String
}

private struct DomainValidationChallengeDTO: Decodable {
    let validationId: String
    let domain: String
    let challenge: ChallengeDTO

    func domainValidationChallenge() throws(ANSFailure) -> Registration.DomainValidationChallenge {
        try withANSFailure {
            Registration.DomainValidationChallenge(
                validationID: validationId,
                domain: try Host(rawValue: domain),
                challenge: challenge.challenge()
            )
        }
    }
}

private struct VerifyDomainChallengeRequestDTO: Encodable {
    let validationId: String
}

private struct IdentityCertificateSubmissionResponseDTO: Decodable {
    let csrId: String?
    let message: String?
    let fingerprint: String?

    func result() throws(ANSFailure) -> Registration.IdentityCertificateResult {
        try withANSFailure {
            if let fingerprint {
                return .binding(try Fingerprint(rawValue: fingerprint))
            }
            if let csrId {
                return .csr(CSRSubmission(csrID: csrId, message: message))
            }
            throw ParsingError.missingField("csrId or fingerprint")
        }
    }
}

private struct CSRRequestDTO: Encodable {
    let csrPEM: String
}

private struct CSRSubmissionDTO: Decodable {
    let csrId: String
    let message: String?

    func submission() -> CSRSubmission {
        CSRSubmission(csrID: csrId, message: message)
    }
}

private struct CSRStatusDTO: Decodable {
    let csrId: String
    let type: String
    let status: String
    let submittedAt: String?
    let updatedAt: String?
    let failureReason: String?

    func csr() -> CSR {
        CSR(
            id: csrId,
            kind: Certificate.Kind(rawValue: type) ?? .server,
            status: CSR.Status(rawValue: status) ?? .pending,
            submittedAt: submittedAt,
            updatedAt: updatedAt,
            failureReason: failureReason
        )
    }
}

private struct EventPageDTO: Decodable {
    let items: [EventDTO]
    let lastLogId: String?

    func page() throws(ANSFailure) -> EventPage {
        try withANSFailure {
            try EventPage(items: items.map { try $0.event() }, lastLogID: lastLogId)
        }
    }
}

private struct EventDTO: Decodable {
    let logId: String
    let eventType: String
    let createdAt: String?
    let expiresAt: String?
    let agentId: String?
    let ansName: String?
    let agentHost: String?
    let version: String?
    let providerId: String?
    let endpoints: [EndpointDTO]?

    func event() throws(ANSFailure) -> Event {
        try withANSFailure {
            Event(
                id: logId,
                type: WireValue(eventType),
                createdAt: createdAt,
                expiresAt: expiresAt,
                agentID: agentId.map(Agent.ID.init(rawValue:)),
                name: try ansName.map { try Name(rawValue: $0) },
                host: try agentHost.map { try Host(rawValue: $0) },
                version: try version.map { try Version($0) },
                providerID: providerId,
                endpoints: try (endpoints ?? []).map { try $0.endpoint() }
            )
        }
    }
}

private struct RevocationRequestDTO: Encodable {
    let reason: String
    let comments: String?

    init(_ request: RevocationRequest) {
        self.reason = request.reason.rawValue
        self.comments = request.comments
    }
}

private struct RevocationResponseDTO: Decodable {
    let agentId: String?
    let ansName: String?
    let status: String?
    let revokedAt: String?
    let reason: String?
    let dnsRecordsToRemove: [DNSRecordDTO]?
    let links: [LinkDTO]?
    let message: String?

    func response() throws(ANSFailure) -> RevocationResponse {
        try withANSFailure {
            RevocationResponse(
                agentID: Agent.ID(rawValue: agentId ?? ""),
                name: try ansName.map { try Name(rawValue: $0) },
                status: status.map(Registration.Status.init(rawValue:)) ?? .revoked,
                revokedAt: revokedAt,
                reason: reason.map(RevocationReason.init(rawValue:)),
                dnsRecordsToRemove: (dnsRecordsToRemove ?? []).map { $0.record() },
                links: (links ?? []).map { $0.link() },
                message: message
            )
        }
    }
}

private struct IdentityRegistrationRequestDTO: Encodable {
    let value: String
}

private struct VerifyControlRequestDTO: Encodable {
    let signedProofs: [String]?
    let ethSignature: Identity.EthereumSignature?
}

private struct IdentityLinkRequestDTO: Encodable {
    let agentIds: [Agent.ID]
}
#endif

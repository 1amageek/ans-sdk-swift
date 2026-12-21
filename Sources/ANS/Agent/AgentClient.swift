#if !hasFeature(Embedded)
public struct AgentResponse: Sendable, Hashable {
    public let response: Response
    public let outcome: Outcome?

    public init(response: Response, outcome: Outcome?) {
        self.response = response
        self.outcome = outcome
    }
}

public struct AgentClient: Sendable {
    private let transport: any Transport
    private let verifier: Verifier
    private let verifyServer: Bool
    private let scittPolicy: SCITTPolicy
    private let headerSupplier: SCITTHeaderSupplier?

    public init(
        transport: any Transport,
        verifier: Verifier,
        verifyServer: Bool = true,
        scittPolicy: SCITTPolicy = .withBadgeFallback,
        headerSupplier: SCITTHeaderSupplier? = nil
    ) {
        self.transport = transport
        self.verifier = verifier
        self.verifyServer = verifyServer
        self.scittPolicy = scittPolicy
        self.headerSupplier = headerSupplier
    }

    @discardableResult
    public func prefetch(host: Host) async throws(ANSFailure) -> Badge? {
        try await verifier.prefetch(host: host)
    }

    public func get(_ uri: URI, headers: [String: String] = [:]) async throws(ANSFailure) -> AgentResponse {
        try await send(Request(method: .get, uri: uri, headers: headers))
    }

    public func post(_ uri: URI, headers: [String: String] = [:], body: Bytes = []) async throws(ANSFailure) -> AgentResponse {
        try await send(Request(method: .post, uri: uri, headers: headers, body: body))
    }

    public func put(_ uri: URI, headers: [String: String] = [:], body: Bytes = []) async throws(ANSFailure) -> AgentResponse {
        try await send(Request(method: .put, uri: uri, headers: headers, body: body))
    }

    public func delete(_ uri: URI, headers: [String: String] = [:]) async throws(ANSFailure) -> AgentResponse {
        try await send(Request(method: .delete, uri: uri, headers: headers))
    }

    public func send(_ request: Request) async throws(ANSFailure) -> AgentResponse {
        if verifyServer {
            guard request.uri.scheme == "https" else {
                throw .agentClient(.verificationRequiresHTTPS(request.uri.rawValue))
            }
            // ANS-6 §3.2 & §5.2: SCITT tier requires zero per-request DNS/TL lookups.
            // Only prefetch when badge-first enhancement is selected; do not abort SCITT-capable requests on prefetch failure.
            if scittPolicy == .badgeWithSCITTEnhancement {
                _ = try await verifier.prefetch(host: request.uri.host)
            }
        }

        var outgoingRequest = request
        if let headerSupplier {
            let scittOutgoing = await headerSupplier.currentHeaders().httpHeaders()
            if !scittOutgoing.isEmpty {
                var mergedHeaders = request.headers
                for (key, value) in scittOutgoing where mergedHeaders[key] == nil {
                    mergedHeaders[key] = value
                }
                outgoingRequest = Request(
                    method: request.method,
                    uri: request.uri,
                    headers: mergedHeaders,
                    body: request.body
                )
            }
        }

        let response = try await transport.send(outgoingRequest)
        guard verifyServer else {
            return AgentResponse(response: response, outcome: nil)
        }

        guard let certificateDER = response.peerCertificateDER else {
            throw .agentClient(.missingPeerCertificate(request.uri.host))
        }
        let certificate = try withANSFailure {
            try CertificateIdentity(derBytes: certificateDER)
        }

        let scittHeaders = try withANSFailure {
            try SCITTHeaders(httpHeaderList: response.headerList.map { ($0.name, $0.value) })
        }
        let port = UInt16(request.uri.port ?? 443)
        let outcome: Outcome
        if scittHeaders.isEmpty, scittPolicy == .withBadgeFallback {
            outcome = try await verifier.verifyServer(
                host: request.uri.host,
                certificate: certificate,
                port: port
            )
        } else {
            outcome = try await verifier.verifyServerWithSCITT(
                host: request.uri.host,
                certificate: certificate,
                headers: scittHeaders,
                port: port,
                scittPolicy: scittPolicy
            )
        }

        guard outcome.allowsConnection else {
            throw .agentClient(.verificationRejected(outcome))
        }

        return AgentResponse(response: response, outcome: outcome)
    }

    public func getJSON<Value: Decodable>(_ type: Value.Type, uri: URI, headers: [String: String] = [:]) async throws(ANSFailure) -> (Value, AgentResponse) {
        let agentResponse = try await get(uri, headers: headers)
        let value = try decodeJSON(type, from: agentResponse.response)
        return (value, agentResponse)
    }

    public func postJSON<RequestBody: Encodable, Value: Decodable>(
        _ type: Value.Type,
        uri: URI,
        body: RequestBody,
        headers: [String: String] = [:]
    ) async throws(ANSFailure) -> (Value, AgentResponse) {
        var jsonHeaders = headers
        jsonHeaders["Content-Type"] = "application/json"
        jsonHeaders["Accept"] = "application/json"
        let body = try withANSFailure {
            try JSON.encode(body)
        }
        let agentResponse = try await post(uri, headers: jsonHeaders, body: body)
        let value = try decodeJSON(type, from: agentResponse.response)
        return (value, agentResponse)
    }

    public func putJSON<RequestBody: Encodable, Value: Decodable>(
        _ type: Value.Type,
        uri: URI,
        body: RequestBody,
        headers: [String: String] = [:]
    ) async throws(ANSFailure) -> (Value, AgentResponse) {
        var jsonHeaders = headers
        jsonHeaders["Content-Type"] = "application/json"
        jsonHeaders["Accept"] = "application/json"
        let body = try withANSFailure {
            try JSON.encode(body)
        }
        let agentResponse = try await put(uri, headers: jsonHeaders, body: body)
        let value = try decodeJSON(type, from: agentResponse.response)
        return (value, agentResponse)
    }

    private func decodeJSON<Value: Decodable>(_ type: Value.Type, from response: Response) throws(ANSFailure) -> Value {
        guard response.statusCode >= 200, response.statusCode < 300 else {
            throw .agentClient(.invalidResponseStatus(response.statusCode))
        }
        return try withANSFailure {
            try JSON.decode(type, from: response.body)
        }
    }
}
#endif

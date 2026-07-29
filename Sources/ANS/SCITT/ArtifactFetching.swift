public protocol SCITTArtifactFetching: Sendable {
    func receipt(agentID: Agent.ID) async throws(ANSFailure) -> Bytes
    func statusToken(agentID: Agent.ID) async throws(ANSFailure) -> Bytes
    func rootKeys() async throws(ANSFailure) -> [RootKey]
}

#if !hasFeature(Embedded)
extension TransparencyLogClient: SCITTArtifactFetching {}
#endif

public protocol TransparencyLog: Sendable {
    func badge(for agentID: Agent.ID) async throws(ANSFailure) -> Badge
    func badge(at uri: URI) async throws(ANSFailure) -> Badge
    func audit(agentID: Agent.ID, page: Page?) async throws(ANSFailure) -> TransparencyAudit
    func checkpoint() async throws(ANSFailure) -> Checkpoint
    func checkpointHistory(query: CheckpointHistoryQuery) async throws(ANSFailure) -> CheckpointHistory
    func checkpointHistory(page: Page?) async throws(ANSFailure) -> CheckpointHistory
    func schema(version: String) async throws(ANSFailure) -> Bytes
    func receipt(agentID: Agent.ID) async throws(ANSFailure) -> Bytes
    func statusToken(agentID: Agent.ID) async throws(ANSFailure) -> Bytes
    func rootKeys() async throws(ANSFailure) -> [RootKey]
    func identityBadge(for identityID: Identity.ID) async throws(ANSFailure) -> TransparencyRecord
    func identityAudit(identityID: Identity.ID, page: Page?) async throws(ANSFailure) -> TransparencyRecordAudit
    func identityReceipt(identityID: Identity.ID) async throws(ANSFailure) -> Bytes
    func identityAgents(identityID: Identity.ID, page: Page?) async throws(ANSFailure) -> Identity.LinkedAgentPage
    func agentIdentities(agentID: Agent.ID, page: Page?) async throws(ANSFailure) -> Identity.LinkedIdentityPage
    func agentIdentityHistory(agentID: Agent.ID, page: Page?) async throws(ANSFailure) -> TransparencyRecordAudit
    func rawCheckpoint() async throws(ANSFailure) -> Bytes
    func tile(level: Int, index: Int) async throws(ANSFailure) -> Bytes
    func partialTile(level: Int, index: Int, width: Int) async throws(ANSFailure) -> Bytes
    func entryTile(index: Int) async throws(ANSFailure) -> Bytes
    func partialEntryTile(index: Int, width: Int) async throws(ANSFailure) -> Bytes
}

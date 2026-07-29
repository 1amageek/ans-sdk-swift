public struct ReceiptSubject: Sendable, Hashable {
    public let agentID: Agent.ID
    public let name: Name

    public init(agentID: Agent.ID, name: Name) {
        self.agentID = agentID
        self.name = name
    }
}

#if !hasFeature(Embedded)
extension ReceiptSubject: Codable {}
#endif

public enum DPoPError: Error, Sendable, Equatable {
    case missingTrustedAuthorities
    case untrustedAuthority(String)
    case missingHeader(String)
    case duplicateHeader(String)
    case proofTooLarge
    case malformedProof(String)
    case invalidHeader(String)
    case invalidKeyBinding(String)
    case invalidSignature
    case invalidProfile(String)
    case methodMismatch(expected: String, actual: String)
    case targetURIMismatch(expected: String, actual: String)
    case staleProof
    case invalidJTI
    case accessTokenHashMismatch
    case contentDigestMismatch
    case statusDigestMismatch
    case agentIDMismatch
    case certificateNotValidForDPoP(String)
    case replayDetected
}

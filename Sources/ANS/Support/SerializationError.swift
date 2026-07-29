public enum SerializationError: Error, Sendable, Equatable {
    case encodingFailed(String)
    case decodingFailed(String)
}

public enum ANSFailure: Error, Sendable, Equatable {
    case parsing(ParsingError)
    case validation(ValidationError)
    case certificate(CertificateError)
    case verification(VerificationError)
    case crypto(CryptoError)
    case scitt(SCITTError)
    case dpop(DPoPError)
    case serialization(SerializationError)
    case http(HTTPError)
    case agentClient(AgentClientError)
    case dependency(type: String, message: String)

    public init(capturing error: any Error) {
        switch error {
        case let failure as ANSFailure:
            self = failure
        case let error as ParsingError:
            self = .parsing(error)
        case let error as ValidationError:
            self = .validation(error)
        case let error as CertificateError:
            self = .certificate(error)
        case let error as VerificationError:
            self = .verification(error)
        case let error as CryptoError:
            self = .crypto(error)
        case let error as SCITTError:
            self = .scitt(error)
        case let error as DPoPError:
            self = .dpop(error)
        case let error as SerializationError:
            self = .serialization(error)
        case let error as HTTPError:
            self = .http(error)
        case let error as AgentClientError:
            self = .agentClient(error)
        default:
#if hasFeature(Embedded)
            // Embedded Swift does not provide runtime reflection for existential errors.
            self = .dependency(
                type: "UnavailableErrorMetadata",
                message: "An external dependency failed"
            )
#else
            self = .dependency(
                type: String(reflecting: type(of: error)),
                message: String(describing: error)
            )
#endif
        }
    }
}

func withANSFailure<Value>(_ operation: () throws -> Value) throws(ANSFailure) -> Value {
    do {
        return try operation()
    } catch {
        throw ANSFailure(capturing: error)
    }
}

func withANSFailure<Value>(_ operation: () async throws -> Value) async throws(ANSFailure) -> Value {
    do {
        return try await operation()
    } catch {
        throw ANSFailure(capturing: error)
    }
}

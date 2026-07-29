#if canImport(FoundationEssentials)
import FoundationEssentials
#elseif canImport(Foundation)
import Foundation
#endif

#if canImport(FoundationEssentials) || canImport(Foundation)
#if !hasFeature(Embedded)
public enum JSON {
    public static func decode<Value: Decodable>(_ type: Value.Type, from bytes: Bytes) throws(SerializationError) -> Value {
        do {
            return try bytes.withData { data in
                try JSONDecoder().decode(type, from: data)
            }
        } catch {
            throw .decodingFailed(String(describing: error))
        }
    }

    public static func encode<Value: Encodable>(_ value: Value) throws(SerializationError) -> Bytes {
        do {
            return Bytes(try JSONEncoder().encode(value))
        } catch {
            throw .encodingFailed(String(describing: error))
        }
    }
}
#endif

public extension Fingerprint {
    static func sha256(der: Data) throws(ParsingError) -> Fingerprint {
        try sha256(bytes: Bytes(der))
    }
}

public extension Request {
    init(method: Method, uri: URI, headers: [String: String] = [:], body: Data) {
        self.init(method: method, uri: uri, headers: headers, body: Bytes(body))
    }
}

public extension Response {
    var data: Data {
        body.withData { $0 }
    }
}
#endif

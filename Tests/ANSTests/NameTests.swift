import Testing
import ANS

@Suite("Name")
struct NameTests {
    @Test(.timeLimit(.minutes(1)))
    func parsesVersionedName() throws {
        let name = try Name(rawValue: "ans://v1.2.3.agent.example.com")

        #expect(name.version == (try Version(major: 1, minor: 2, patch: 3)))
        #expect(name.host == (try Host(rawValue: "agent.example.com")))
        #expect(name.rawValue == "ans://v1.2.3.agent.example.com")
    }

    @Test(.timeLimit(.minutes(1)))
    func constructsCanonicalName() throws {
        let version = try Version("1.2.3")
        let host = try Host(rawValue: "Agent.Example.COM.")

        let name = Name(version: version, host: host)

        #expect(name.rawValue == "ans://v1.2.3.agent.example.com")
    }

    @Test(.timeLimit(.minutes(1)))
    func normalizesHostInRawName() throws {
        let name = try Name(rawValue: "ans://v1.2.3.Agent.Example.COM.")

        #expect(name.host == (try Host(rawValue: "agent.example.com")))
        #expect(name.rawValue == "ans://v1.2.3.agent.example.com")
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsInvalidScheme() throws {
        #expect(throws: ParsingError.self) {
            try Name(rawValue: "https://v1.2.3.agent.example.com")
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsInvalidHost() throws {
        #expect(throws: ParsingError.self) {
            try Name(rawValue: "ans://v1.2.3.localhost")
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func parsesVersionlessAndCaseInsensitiveNames() throws {
        let versionless = try Name(rawValue: "ans://Agent.Example.COM.")
        #expect(versionless.version == nil)
        #expect(versionless.host == (try Host(rawValue: "agent.example.com")))
        #expect(versionless.rawValue == "ans://agent.example.com")

        let nonReservedV = try Name(rawValue: "ans://v1.payments.example.com")
        #expect(nonReservedV.version == nil)
        #expect(nonReservedV.host == (try Host(rawValue: "v1.payments.example.com")))

        let uppercase = try Name(rawValue: "ANS://V1.2.3.Agent.Example.COM")
        #expect(uppercase.version == (try Version("1.2.3")))
        #expect(uppercase.host == (try Host(rawValue: "agent.example.com")))
        #expect(uppercase.rawValue == "ans://v1.2.3.agent.example.com")
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsMalformedNameShapes() {
        let values = [
            "ans://v01.2.3.agent.example.com",
            "ans://v1.2.3.localhost",
            "ans://agent.example.com/path",
            "ans://agent.example.com:443",
            "ans://user@agent.example.com",
            "ans://",
        ]

        for value in values {
            #expect(throws: ParsingError.self) {
                try Name(rawValue: value)
            }
        }
    }
}

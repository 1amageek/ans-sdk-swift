import ANSValidationSupport

@main
enum ANSEmbeddedPlatformValidation {
    static func main() async throws {
        try await PlatformValidator.run()
        print("ANS Embedded platform validation passed")
    }
}

import ANSValidationSupport

@main
enum ANSPlatformValidation {
    static func main() async throws {
        try await PlatformValidator.run()
        print("ANS platform validation passed")
    }
}

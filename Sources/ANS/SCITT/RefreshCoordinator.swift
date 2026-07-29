#if !hasFeature(Embedded)
actor RefreshCoordinator {
    private var inFlight: Task<Result<Void, ANSFailure>, Never>?

    func perform(
        if shouldStart: @Sendable () -> Bool,
        operation: @escaping @Sendable () async throws(ANSFailure) -> Void
    ) async throws(ANSFailure) -> Bool {
        if let inFlight {
            switch await inFlight.value {
            case .success:
                break
            case .failure(let error):
                throw error
            }
            return false
        }
        guard shouldStart() else {
            return false
        }

        let task = Task<Result<Void, ANSFailure>, Never> {
            do {
                try await operation()
                return .success(())
            } catch {
                return .failure(ANSFailure(capturing: error))
            }
        }
        inFlight = task
        let result = await task.value
        inFlight = nil
        switch result {
        case .success:
            break
        case .failure(let error):
            throw error
        }
        return true
    }
}
#endif

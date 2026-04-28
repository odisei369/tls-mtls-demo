import Foundation
import SwiftUI

final class DemoViewModel: ObservableObject {

    // MARK: - TLS Tab

    @Published var tlsLogs: [LogEntry] = []
    @Published var tlsLoading = false

    func connectTLS() {
        guard !tlsLoading else { return }
        tlsLogs.removeAll()
        tlsLoading = true

        Task {
            do {
                guard let ca = CertificateHelper.loadCACertificate() else {
                    throw TLSError.noCACertificate
                }
                let service = TLSService(caCert: ca) { [weak self] entry in
                    self?.append(entry, to: \.tlsLogs)
                }
                _ = try await service.connect(to: ServerConfig.tlsURL)
            } catch {
                append(.error("Connection failed: \(error.localizedDescription)"), to: \.tlsLogs)
            }
            await MainActor.run { self.tlsLoading = false }
        }
    }

    // MARK: - mTLS Tab

    @Published var mtlsLogs: [LogEntry] = []
    @Published var mtlsLoading = false

    func connectMTLS(withClientCert: Bool = true) {
        guard !mtlsLoading else { return }
        mtlsLogs.removeAll()
        mtlsLoading = true

        Task {
            do {
                guard let ca = CertificateHelper.loadCACertificate() else {
                    throw TLSError.noCACertificate
                }

                var identity: SecIdentity?
                if withClientCert {
                    identity = CertificateHelper.loadIdentity(from: "client", password: "demo")
                    if identity == nil { throw TLSError.noClientIdentity }
                    append(.info("Loaded client identity (Keychain or P12 import)"), to: \.mtlsLogs)
                } else {
                    append(.info("Skipping client certificate (will fail)"), to: \.mtlsLogs)
                }

                let service = MTLSService(caCert: ca, clientIdentity: identity) { [weak self] entry in
                    self?.append(entry, to: \.mtlsLogs)
                }
                _ = try await service.connect(to: ServerConfig.mtlsURL)
            } catch {
                append(.error("Connection failed: \(error.localizedDescription)"), to: \.mtlsLogs)
            }
            await MainActor.run { self.mtlsLoading = false }
        }
    }

    // MARK: - Helpers

    private func append(_ entry: LogEntry, to keyPath: ReferenceWritableKeyPath<DemoViewModel, [LogEntry]>) {
        Task { @MainActor in
            self[keyPath: keyPath].append(entry)
        }
    }
}

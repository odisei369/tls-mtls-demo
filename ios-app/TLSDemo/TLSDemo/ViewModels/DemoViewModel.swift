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

    // MARK: - Secure Enclave Tab

    @Published var seLogs: [LogEntry] = []
    @Published var seLoading = false
    @Published var seProvisioned = false
    @Published var seBackend: SEBackend = .unknown

    init() {
        refreshSEState()
    }

    func refreshSEState() {
        seBackend = SecureEnclaveService.isSecureEnclaveAvailable ? .hardware : .software
        seProvisioned = SecureEnclaveService.loadSEIdentity(
            certLabel: SecureEnclaveService.certLabel
        ) != nil
    }

    func provisionSE() {
        guard !seLoading else { return }
        seLogs.removeAll()
        seLoading = true

        Task {
            do {
                guard let ca = CertificateHelper.loadCACertificate() else {
                    throw TLSError.noCACertificate
                }

                // Always start from a clean slate so "Re-provision" produces a fresh key.
                SecureEnclaveService.deleteSEArtifacts(
                    keyLabel: SecureEnclaveService.keyLabel,
                    certLabel: SecureEnclaveService.certLabel
                )

                let useHardware = SecureEnclaveService.isSecureEnclaveAvailable
                append(.info(useHardware
                             ? "Secure Enclave available — generating hardware-backed EC P-256 key"
                             : "Secure Enclave unavailable — falling back to software EC P-256 key"),
                       to: \.seLogs)
                await MainActor.run {
                    self.seBackend = useHardware ? .hardware : .software
                }

                let key: SecKey
                if useHardware {
                    key = try SecureEnclaveService.generateSecureEnclaveKey(
                        label: SecureEnclaveService.keyLabel
                    )
                } else {
                    key = try SecureEnclaveService.generateSoftwareKey(
                        label: SecureEnclaveService.keyLabel
                    )
                }
                append(.success("Key generated (\(useHardware ? "hardware" : "software"))"),
                       to: \.seLogs)

                let csr = try CSRBuilder.buildCSR(
                    privateKey: key,
                    commonName: SecureEnclaveService.commonName
                )
                append(.success("CSR built: \(csr.count) bytes DER, signed by \(useHardware ? "SE" : "software") key"),
                       to: \.seLogs)
                // Dump base64-encoded CSR to console so it can be verified with `openssl req -text -verify`.
                print("===== CSR base64 (DER) =====")
                print(csr.base64EncodedString())
                print("===== end CSR =====")

                let cert = try await SecureEnclaveService.submitCSR(csr, caCert: ca) { [weak self] entry in
                    self?.append(entry, to: \.seLogs)
                }
                append(.success("Received signed certificate from provisioning server"),
                       to: \.seLogs)

                let status = SecureEnclaveService.storeCertificate(
                    cert,
                    label: SecureEnclaveService.certLabel
                )
                guard status == errSecSuccess || status == errSecDuplicateItem else {
                    append(.error("Failed to store certificate: OSStatus \(status)"), to: \.seLogs)
                    await MainActor.run { self.seLoading = false }
                    return
                }
                append(.success("Certificate stored in Keychain — identity ready"),
                       to: \.seLogs)
                await MainActor.run { self.seProvisioned = true }
            } catch {
                append(.error("Provisioning failed: \(error.localizedDescription)"), to: \.seLogs)
            }
            await MainActor.run { self.seLoading = false }
        }
    }

    func connectSE() {
        guard !seLoading else { return }
        seLoading = true

        Task {
            do {
                guard let ca = CertificateHelper.loadCACertificate() else {
                    throw TLSError.noCACertificate
                }
                guard let identity = SecureEnclaveService.loadSEIdentity(
                    certLabel: SecureEnclaveService.certLabel
                ) else {
                    throw TLSError.noSEIdentity
                }
                append(.info("Loaded SE-backed SecIdentity from Keychain"), to: \.seLogs)

                let service = SecureEnclaveService(caCert: ca, identity: identity) { [weak self] entry in
                    self?.append(entry, to: \.seLogs)
                }
                _ = try await service.connect(to: ServerConfig.mtlsURL)
            } catch {
                append(.error("Connection failed: \(error.localizedDescription)"), to: \.seLogs)
            }
            await MainActor.run { self.seLoading = false }
        }
    }

    func resetSE() {
        SecureEnclaveService.deleteSEArtifacts(
            keyLabel: SecureEnclaveService.keyLabel,
            certLabel: SecureEnclaveService.certLabel
        )
        seLogs.removeAll()
        seProvisioned = false
        append(.info("Deleted SE key reference and certificate from Keychain"), to: \.seLogs)
    }

    // MARK: - Helpers

    private func append(_ entry: LogEntry, to keyPath: ReferenceWritableKeyPath<DemoViewModel, [LogEntry]>) {
        Task { @MainActor in
            self[keyPath: keyPath].append(entry)
        }
    }
}

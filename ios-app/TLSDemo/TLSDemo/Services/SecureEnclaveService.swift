import Foundation
import Security

/// Hardware-backed mTLS: generate an EC P-256 key inside the Secure Enclave,
/// exchange a CSR with the provisioning server for a CA-signed certificate,
/// and present the resulting `SecIdentity` during the TLS handshake.
final class SecureEnclaveService: NSObject, URLSessionDelegate {

    static let keyLabel  = "com.demo.TLSDemo.se-key"
    static let certLabel = "com.demo.TLSDemo.se-cert"
    static let commonName = "TLSDemo-SE-Client"

    private let caCert: SecCertificate
    private let identity: SecIdentity
    private let log: (LogEntry) -> Void

    init(caCert: SecCertificate, identity: SecIdentity, log: @escaping (LogEntry) -> Void) {
        self.caCert = caCert
        self.identity = identity
        self.log = log
    }

    // MARK: - Availability probe

    /// True if `SecKeyCreateRandomKey` accepts `kSecAttrTokenIDSecureEnclave` on this device.
    /// The simulator never has one; some real devices may refuse if the user has no passcode.
    static var isSecureEnclaveAvailable: Bool {
        #if targetEnvironment(simulator)
        return false
        #else
        let attrs: [String: Any] = [
            kSecAttrKeyType as String:      kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String:      kSecAttrTokenIDSecureEnclave
        ]
        var error: Unmanaged<CFError>?
        guard let probe = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
            return false
        }
        SecItemDelete([
            kSecClass as String: kSecClassKey,
            kSecValueRef as String: probe
        ] as CFDictionary)
        return true
        #endif
    }

    // MARK: - Key generation

    /// Generates a non-extractable EC P-256 key inside the Secure Enclave and persists
    /// a reference in the Keychain (the key material itself never enters the Keychain — only a
    /// handle to it inside the SE).
    static func generateSecureEnclaveKey(label: String) throws -> SecKey {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .privateKeyUsage,
            &error
        ) else {
            throw error!.takeRetainedValue() as Error
        }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String:        kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String:  256,
            kSecAttrTokenID as String:        kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String:   true,
                kSecAttrAccessControl as String: access,
                kSecAttrLabel as String:         label
            ]
        ]

        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        return key
    }

    /// Software fallback used by the simulator. Same curve, but the key lives in plain Keychain.
    static func generateSoftwareKey(label: String) throws -> SecKey {
        var error: Unmanaged<CFError>?
        let attributes: [String: Any] = [
            kSecAttrKeyType as String:       kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrLabel as String:       label
            ]
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        return key
    }

    // MARK: - Keychain helpers

    static func storeCertificate(_ cert: SecCertificate, label: String) -> OSStatus {
        let query: [String: Any] = [
            kSecClass as String:           kSecClassCertificate,
            kSecValueRef as String:        cert,
            kSecAttrLabel as String:       label,
            kSecAttrAccessible as String:  kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        return SecItemAdd(query as CFDictionary, nil)
    }

    /// Resolves the SE key + stored certificate into a single `SecIdentity` via the
    /// public-key-hash match that iOS performs automatically.
    static func loadSEIdentity(certLabel: String) -> SecIdentity? {
        let query: [String: Any] = [
            kSecClass as String:      kSecClassIdentity,
            kSecAttrLabel as String:  certLabel,
            kSecReturnRef as String:  true
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let identity = result else { return nil }
        return (identity as! SecIdentity)
    }

    /// Wipes both the SE key reference and the stored certificate.
    /// (The actual SE key material is freed when its handle is removed.)
    static func deleteSEArtifacts(keyLabel: String, certLabel: String) {
        SecItemDelete([
            kSecClass as String:     kSecClassKey,
            kSecAttrLabel as String: keyLabel
        ] as CFDictionary)
        SecItemDelete([
            kSecClass as String:     kSecClassCertificate,
            kSecAttrLabel as String: certLabel
        ] as CFDictionary)
    }

    // MARK: - mTLS connection

    func connect(to url: URL) async throws -> ServerResponse {
        log(.info("Starting SE-backed mTLS connection to \(url.host ?? ""):\(url.port ?? 0)..."))

        let session = URLSession(configuration: .ephemeral, delegate: self, delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        let (data, response) = try await session.data(from: url)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw TLSError.badResponse
        }
        let decoded = try JSONDecoder().decode(ServerResponse.self, from: data)
        log(.success("Response: \(decoded.message)"))
        return decoded
    }

    // MARK: - URLSessionDelegate

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        let method = challenge.protectionSpace.authenticationMethod
        switch method {
        case NSURLAuthenticationMethodServerTrust:
            guard let trust = challenge.protectionSpace.serverTrust else {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
            log(.info("Received server trust challenge"))
            let evaluation = CertificateHelper.evaluateServerTrust(trust, against: caCert)
            if evaluation.success {
                log(.success("Server identity verified"))
                completionHandler(.useCredential, URLCredential(trust: trust))
            } else {
                log(.error("Server cert verification failed: \(evaluation.error ?? "unknown")"))
                completionHandler(.cancelAuthenticationChallenge, nil)
            }

        case NSURLAuthenticationMethodClientCertificate:
            log(.info("Received client certificate challenge"))
            log(.success("Presenting SE-backed client identity (key stays in chip)"))
            let credential = URLCredential(
                identity: identity,
                certificates: nil,
                persistence: .forSession
            )
            completionHandler(.useCredential, credential)

        default:
            log(.error("Unexpected challenge: \(method)"))
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

// MARK: - Provisioning

enum ProvisioningError: LocalizedError {
    case serverRejected(Int, String)
    case invalidCertificate

    var errorDescription: String? {
        switch self {
        case .serverRejected(let code, let body):
            return "Provisioning server rejected request (HTTP \(code)): \(body)"
        case .invalidCertificate:
            return "Could not parse signed certificate from server response"
        }
    }
}

extension SecureEnclaveService {

    /// POSTs a PEM-encoded CSR to the provisioning endpoint and returns the issued certificate.
    /// The TLS connection to the provisioning server is pinned to our custom CA via `caCert`.
    static func submitCSR(
        _ csrDER: Data,
        caCert: SecCertificate,
        log: @escaping (LogEntry) -> Void
    ) async throws -> SecCertificate {
        let pem = pemEncode(csrDER, label: "CERTIFICATE REQUEST")
        log(.info("Submitting CSR to \(ServerConfig.provisioningURL.absoluteString) (\(csrDER.count) bytes DER)"))

        var request = URLRequest(url: ServerConfig.provisioningURL)
        request.httpMethod = "POST"
        request.setValue("application/x-pem-file", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(pem.utf8)

        let delegate = ProvisioningSessionDelegate(caCert: caCert, log: log)
        let session = URLSession(configuration: .ephemeral, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw ProvisioningError.serverRejected(-1, "no HTTP response")
        }
        guard http.statusCode == 200 else {
            let body = String(data: data, encoding: .utf8) ?? "<binary>"
            throw ProvisioningError.serverRejected(http.statusCode, body)
        }

        guard let pemResponse = String(data: data, encoding: .utf8),
              let derCert = extractDER(from: pemResponse, label: "CERTIFICATE"),
              let cert = SecCertificateCreateWithData(nil, derCert as CFData) else {
            throw ProvisioningError.invalidCertificate
        }
        return cert
    }

    private static func pemEncode(_ data: Data, label: String) -> String {
        let base64 = data.base64EncodedString(
            options: [.lineLength64Characters, .endLineWithLineFeed]
        )
        return "-----BEGIN \(label)-----\n\(base64)\n-----END \(label)-----\n"
    }

    private static func extractDER(from pem: String, label: String) -> Data? {
        let header = "-----BEGIN \(label)-----"
        let footer = "-----END \(label)-----"
        guard let start = pem.range(of: header)?.upperBound,
              let end = pem.range(of: footer)?.lowerBound else { return nil }
        let base64 = pem[start..<end].filter { !$0.isWhitespace }
        return Data(base64Encoded: String(base64))
    }
}

/// Trust-only delegate for the provisioning POST (no client cert presented).
private final class ProvisioningSessionDelegate: NSObject, URLSessionDelegate {
    let caCert: SecCertificate
    let log: (LogEntry) -> Void

    init(caCert: SecCertificate, log: @escaping (LogEntry) -> Void) {
        self.caCert = caCert
        self.log = log
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        let evaluation = CertificateHelper.evaluateServerTrust(trust, against: caCert)
        if evaluation.success {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            log(.error("Provisioning server trust failed: \(evaluation.error ?? "unknown")"))
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

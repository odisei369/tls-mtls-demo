import Foundation

/// Performs an mTLS connection — verifies the server AND presents a client certificate.
final class MTLSService: NSObject, URLSessionDelegate {

    private let caCert: SecCertificate
    private let clientIdentity: SecIdentity?
    private let log: (LogEntry) -> Void

    /// Pass `nil` for clientIdentity to intentionally skip client auth (demonstrates failure).
    init(caCert: SecCertificate, clientIdentity: SecIdentity?, log: @escaping (LogEntry) -> Void) {
        self.caCert = caCert
        self.clientIdentity = clientIdentity
        self.log = log
    }

    func connect(to url: URL) async throws -> ServerResponse {
        let mode = clientIdentity != nil ? "mTLS" : "TLS-only (no client cert)"
        log(.info("Starting \(mode) connection to \(url.host ?? ""):\(url.port ?? 0)..."))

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
            guard let serverTrust = challenge.protectionSpace.serverTrust else {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }

            log(.info("Received server trust challenge"))

            let evaluation = CertificateHelper.evaluateServerTrust(serverTrust, against: caCert)
            if evaluation.success {
                log(.success("Server identity verified"))
                completionHandler(.useCredential, URLCredential(trust: serverTrust))
            } else {
                log(.error("Server certificate verification failed: \(evaluation.error ?? "unknown")"))
                completionHandler(.cancelAuthenticationChallenge, nil)
            }

        case NSURLAuthenticationMethodClientCertificate:
            log(.info("Received client certificate challenge"))

            guard let identity = clientIdentity else {
                log(.error("No client identity available — server will reject us"))
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }

            log(.success("Presenting client identity"))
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

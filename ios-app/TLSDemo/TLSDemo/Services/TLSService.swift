import Foundation

/// Performs a plain TLS connection — only verifies the server's identity against our custom CA.
final class TLSService: NSObject, URLSessionDelegate {

    private let caCert: SecCertificate
    private let log: (LogEntry) -> Void

    init(caCert: SecCertificate, log: @escaping (LogEntry) -> Void) {
        self.caCert = caCert
        self.log = log
    }

    func connect(to url: URL) async throws -> ServerResponse {
        log(.info("Starting TLS connection to \(url.host ?? ""):\(url.port ?? 0)..."))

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

        guard method == NSURLAuthenticationMethodServerTrust,
              let serverTrust = challenge.protectionSpace.serverTrust else {
            log(.error("Unexpected challenge: \(method)"))
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        log(.info("Received server trust challenge"))
        log(.info("Evaluating server certificate against custom CA..."))

        let evaluation = CertificateHelper.evaluateServerTrust(serverTrust, against: caCert)
        if evaluation.success {
            log(.success("Server identity verified"))
            completionHandler(.useCredential, URLCredential(trust: serverTrust))
        } else {
            log(.error("Server certificate verification failed: \(evaluation.error ?? "unknown")"))
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

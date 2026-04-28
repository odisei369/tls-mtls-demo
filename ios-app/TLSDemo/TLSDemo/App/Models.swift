import Foundation

// MARK: - Log Entry

enum LogLevel {
    case info, success, error
}

struct LogEntry: Identifiable {
    let id = UUID()
    let level: LogLevel
    let message: String
    let timestamp = Date()

    static func info(_ message: String) -> LogEntry { .init(level: .info, message: message) }
    static func success(_ message: String) -> LogEntry { .init(level: .success, message: message) }
    static func error(_ message: String) -> LogEntry { .init(level: .error, message: message) }
}

// MARK: - Server Response

struct ServerResponse: Codable {
    let message: String
    let auth: String
    let client: String?
}

// MARK: - Errors

enum TLSError: LocalizedError {
    case badResponse
    case noCACertificate
    case noClientIdentity

    var errorDescription: String? {
        switch self {
        case .badResponse: return "Bad HTTP response"
        case .noCACertificate: return "Failed to load CA certificate from bundle"
        case .noClientIdentity: return "Failed to load client identity from P12"
        }
    }
}

// MARK: - Server Config

enum ServerConfig {
    #if targetEnvironment(simulator)
    static let host = "localhost"
    #else
    // Change this to your Mac's LAN IP when testing on a real device
    static let host = "YOUR_MAC_IP"
    #endif

    static var tlsURL: URL { URL(string: "https://\(host):8443/hello")! }
    static var mtlsURL: URL { URL(string: "https://\(host):8444/secure")! }
    static var provisioningURL: URL { URL(string: "https://\(host):8445/sign-csr")! }
}

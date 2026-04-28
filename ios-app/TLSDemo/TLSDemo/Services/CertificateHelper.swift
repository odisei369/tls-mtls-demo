import Foundation
import Security

enum CertificateHelper {

    // MARK: - CA Trust

    /// Loads the bundled CA certificate (DER-encoded) from the app bundle.
    static func loadCACertificate() -> SecCertificate? {
        guard let url = Bundle.main.url(forResource: "ca", withExtension: "der"),
              let data = try? Data(contentsOf: url) else {
            return nil
        }
        return SecCertificateCreateWithData(nil, data as CFData)
    }

    /// Evaluates server trust against our custom CA.
    /// Returns true if the server certificate was signed by our CA.
    static func evaluateServerTrust(_ serverTrust: SecTrust, against caCert: SecCertificate) -> (success: Bool, error: String?) {
        SecTrustSetAnchorCertificates(serverTrust, [caCert] as CFArray)
        SecTrustSetAnchorCertificatesOnly(serverTrust, true)

        var error: CFError?
        let result = SecTrustEvaluateWithError(serverTrust, &error)
        if let error = error {
            let desc = CFErrorCopyDescription(error) as String? ?? "unknown"
            return (false, desc)
        }
        return (result, nil)
    }

    // MARK: - P12 / Client Identity

    /// Loads the client identity: tries the Keychain first, falls back to P12 import + store.
    static func loadIdentity(from p12Name: String, password: String) -> SecIdentity? {
        if let stored = loadIdentityFromKeychain(label: p12Name) {
            return stored
        }

        guard let imported = importIdentityFromP12(named: p12Name, password: password) else {
            return nil
        }

        storeIdentityInKeychain(imported, label: p12Name)
        return imported
    }

    // MARK: - P12 Import

    private static func importIdentityFromP12(named p12Name: String, password: String) -> SecIdentity? {
        guard let url = Bundle.main.url(forResource: p12Name, withExtension: "p12"),
              let data = try? Data(contentsOf: url) else {
            return nil
        }

        let options: [String: Any] = [kSecImportExportPassphrase as String: password]
        var items: CFArray?
        let status = SecPKCS12Import(data as CFData, options as CFDictionary, &items)

        guard status == errSecSuccess,
              let itemArray = items as? [[String: Any]],
              let firstItem = itemArray.first,
              let identity = firstItem[kSecImportItemIdentity as String] else {
            return nil
        }

        return (identity as! SecIdentity)
    }

    // MARK: - Keychain

    private static func storeIdentityInKeychain(_ identity: SecIdentity, label: String) {
        var cert: SecCertificate?
        SecIdentityCopyCertificate(identity, &cert)

        var key: SecKey?
        SecIdentityCopyPrivateKey(identity, &key)

        // Store the private key
        if let key = key {
            let keyQuery: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecValueRef as String: key,
                kSecAttrLabel as String: label,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlocked
            ]
            SecItemAdd(keyQuery as CFDictionary, nil)
        }

        // Store the certificate
        if let cert = cert {
            let certQuery: [String: Any] = [
                kSecClass as String: kSecClassCertificate,
                kSecValueRef as String: cert,
                kSecAttrLabel as String: label,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlocked
            ]
            SecItemAdd(certQuery as CFDictionary, nil)
        }
    }

    private static func loadIdentityFromKeychain(label: String) -> SecIdentity? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassIdentity,
            kSecAttrLabel as String: label,
            kSecReturnRef as String: true
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        guard status == errSecSuccess, result != nil else {
            return nil
        }
        return (result as! SecIdentity)
    }
}

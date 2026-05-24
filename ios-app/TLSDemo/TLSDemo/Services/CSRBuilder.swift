import Foundation
import Security

/// Builds a PKCS#10 Certificate Signing Request (RFC 2986) for an EC P-256 key.
///
/// The shape we assemble:
/// ```
/// CertificationRequest ::= SEQUENCE {
///     certificationRequestInfo  CertificationRequestInfo,
///     signatureAlgorithm        AlgorithmIdentifier,
///     signature                 BIT STRING
/// }
///
/// CertificationRequestInfo ::= SEQUENCE {
///     version       INTEGER (v1 = 0),
///     subject       Name,
///     subjectPKInfo SubjectPublicKeyInfo,
///     attributes    [0] Attributes  -- empty for us
/// }
/// ```
enum CSRBuilder {

    enum CSRError: LocalizedError {
        case noPublicKey
        case cantExportPublicKey(String)
        case unexpectedPublicKeyFormat(Int)
        case signingFailed(String)

        var errorDescription: String? {
            switch self {
            case .noPublicKey:                    return "Could not derive public key from private key"
            case .cantExportPublicKey(let why):   return "Public key export failed: \(why)"
            case .unexpectedPublicKeyFormat(let n): return "Unexpected public key format (\(n) bytes — expected 65 for P-256)"
            case .signingFailed(let why):         return "Signing the CSR failed: \(why)"
            }
        }
    }

    // OIDs used in a P-256 / ECDSA-SHA256 CSR.
    private enum OID {
        static let commonName     = "2.5.4.3"
        static let ecPublicKey    = "1.2.840.10045.2.1"
        static let prime256v1     = "1.2.840.10045.3.1.7"
        static let ecdsaSHA256    = "1.2.840.10045.4.3.2"
    }

    /// Build a DER-encoded CSR. The private key is used only for the final signature —
    /// when it lives in the Secure Enclave, that signature is computed inside the chip.
    static func buildCSR(privateKey: SecKey, commonName: String) throws -> Data {
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw CSRError.noPublicKey
        }

        var error: Unmanaged<CFError>?
        guard let publicKeyData = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            let msg = error?.takeRetainedValue().localizedDescription ?? "unknown"
            throw CSRError.cantExportPublicKey(msg)
        }
        // For EC P-256 keys, Security returns the uncompressed SEC1 point: 0x04 || X(32) || Y(32) = 65 bytes.
        guard publicKeyData.count == 65, publicKeyData[0] == 0x04 else {
            throw CSRError.unexpectedPublicKeyFormat(publicKeyData.count)
        }

        let requestInfo = buildCertificationRequestInfo(
            commonName: commonName,
            publicKeyPoint: publicKeyData
        )

        // The magic moment: sign with the SE key. We never see the private bytes.
        guard let signature = SecKeyCreateSignature(
            privateKey,
            .ecdsaSignatureMessageX962SHA256,
            requestInfo as CFData,
            &error
        ) as Data? else {
            let msg = error?.takeRetainedValue().localizedDescription ?? "unknown"
            throw CSRError.signingFailed(msg)
        }

        return buildCertificationRequest(info: requestInfo, signature: signature)
    }

    // MARK: - Subject Distinguished Name
    //
    // Name ::= SEQUENCE OF RelativeDistinguishedName
    // RelativeDistinguishedName ::= SET OF AttributeTypeAndValue
    // AttributeTypeAndValue ::= SEQUENCE { type OID, value ANY }
    //
    // We use a single RDN containing a single CN attribute.
    private static func buildSubjectDN(commonName: String) -> Data {
        let attribute = ASN1.sequence([
            ASN1.oid(OID.commonName),
            ASN1.utf8String(commonName)
        ])
        let rdn = ASN1.set([attribute])
        return ASN1.sequence([rdn])
    }

    // MARK: - SubjectPublicKeyInfo
    //
    // SubjectPublicKeyInfo ::= SEQUENCE {
    //     algorithm        AlgorithmIdentifier,
    //     subjectPublicKey BIT STRING  -- the uncompressed EC point
    // }
    //
    // AlgorithmIdentifier ::= SEQUENCE {
    //     algorithm  OID id-ecPublicKey,
    //     parameters OID prime256v1     -- the named curve
    // }
    private static func buildSubjectPublicKeyInfo(publicKeyPoint: Data) -> Data {
        let algorithm = ASN1.sequence([
            ASN1.oid(OID.ecPublicKey),
            ASN1.oid(OID.prime256v1)
        ])
        return ASN1.sequence([
            algorithm,
            ASN1.bitString(publicKeyPoint)
        ])
    }

    // MARK: - CertificationRequestInfo (the bytes that get signed)
    private static func buildCertificationRequestInfo(commonName: String, publicKeyPoint: Data) -> Data {
        ASN1.sequence([
            ASN1.integer(0),                                          // version v1
            buildSubjectDN(commonName: commonName),                    // subject
            buildSubjectPublicKeyInfo(publicKeyPoint: publicKeyPoint), // subjectPKInfo
            ASN1.contextSpecificConstructed(0, Data())                 // attributes [0] — empty
        ])
    }

    // MARK: - CertificationRequest (the full PKCS#10)
    //
    // The signature returned by SecKeyCreateSignature is already a DER-encoded
    // ECDSA-Sig-Value (SEQUENCE { r INTEGER, s INTEGER }) so we can drop it
    // straight into a BIT STRING.
    //
    // ecdsa-with-SHA256 has ABSENT parameters (RFC 5758) — the AlgorithmIdentifier
    // is a SEQUENCE containing only the OID, no NULL.
    private static func buildCertificationRequest(info: Data, signature: Data) -> Data {
        let sigAlgorithm = ASN1.sequence([
            ASN1.oid(OID.ecdsaSHA256)
        ])
        return ASN1.sequence([
            info,
            sigAlgorithm,
            ASN1.bitString(signature)
        ])
    }
}

import Foundation

/// Minimal DER (Distinguished Encoding Rules) encoder.
///
/// Just enough ASN.1 to assemble a PKCS#10 Certificate Signing Request by hand —
/// see `CSRBuilder.swift`. The functions return raw `Data` so they compose: every
/// builder wraps the bytes returned by another builder.
enum ASN1 {

    // MARK: - Tags

    enum Tag {
        static let integer: UInt8         = 0x02
        static let bitString: UInt8       = 0x03
        static let octetString: UInt8     = 0x04
        static let null: UInt8            = 0x05
        static let oid: UInt8             = 0x06
        static let utf8String: UInt8      = 0x0C
        static let printableString: UInt8 = 0x13
        static let sequence: UInt8        = 0x30  // SEQUENCE (constructed)
        static let set: UInt8             = 0x31  // SET (constructed)
    }

    // MARK: - TLV primitive

    /// Wraps `value` as `tag || length || value`.
    /// Length is encoded in DER short or long form.
    static func tlv(tag: UInt8, value: Data) -> Data {
        var out = Data([tag])
        out.append(encodeLength(value.count))
        out.append(value)
        return out
    }

    static func encodeLength(_ length: Int) -> Data {
        if length < 0x80 {
            return Data([UInt8(length)])
        }
        // Long form: high bit set on first byte, followed by big-endian length bytes.
        var bytes: [UInt8] = []
        var n = length
        while n > 0 {
            bytes.insert(UInt8(n & 0xFF), at: 0)
            n >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)] + bytes)
    }

    // MARK: - Constructed types

    static func sequence(_ children: [Data]) -> Data {
        tlv(tag: Tag.sequence, value: children.reduce(Data(), +))
    }

    static func set(_ children: [Data]) -> Data {
        tlv(tag: Tag.set, value: children.reduce(Data(), +))
    }

    /// Explicit context-specific tag `[n]`, constructed. Used for CSR attributes ([0]).
    static func contextSpecificConstructed(_ tagNumber: UInt8, _ value: Data) -> Data {
        tlv(tag: 0xA0 | (tagNumber & 0x1F), value: value)
    }

    // MARK: - Primitive types

    /// Encodes a non-negative INTEGER. Prepends `0x00` if the top bit is set, so the
    /// value is unambiguously positive (DER requires this).
    static func integer(_ value: Int) -> Data {
        var bytes: [UInt8] = []
        var n = value
        if n == 0 {
            bytes = [0x00]
        } else {
            while n > 0 {
                bytes.insert(UInt8(n & 0xFF), at: 0)
                n >>= 8
            }
            if bytes[0] & 0x80 != 0 {
                bytes.insert(0x00, at: 0)
            }
        }
        return tlv(tag: Tag.integer, value: Data(bytes))
    }

    /// Wraps raw bytes in a BIT STRING with a leading 0x00 "unused bits" byte
    /// (we never pad partial bytes in CSRs).
    static func bitString(_ data: Data) -> Data {
        var value = Data([0x00])
        value.append(data)
        return tlv(tag: Tag.bitString, value: value)
    }

    static func octetString(_ data: Data) -> Data {
        tlv(tag: Tag.octetString, value: data)
    }

    static func utf8String(_ string: String) -> Data {
        tlv(tag: Tag.utf8String, value: Data(string.utf8))
    }

    static func printableString(_ string: String) -> Data {
        tlv(tag: Tag.printableString, value: Data(string.utf8))
    }

    static func null() -> Data {
        Data([Tag.null, 0x00])
    }

    /// Encodes a dotted OID string (e.g. "1.2.840.10045.2.1") into DER.
    ///
    /// Rules:
    /// - First two arcs are combined: `40 * a + b`.
    /// - Each subsequent arc is base-128 with the high bit set on every byte
    ///   except the last (variable-length quantity).
    static func oid(_ dotted: String) -> Data {
        let arcs = dotted.split(separator: ".").compactMap { UInt64($0) }
        precondition(arcs.count >= 2, "OID must have at least two arcs")

        var bytes: [UInt8] = [UInt8(arcs[0] * 40 + arcs[1])]
        for arc in arcs.dropFirst(2) {
            bytes.append(contentsOf: base128(arc))
        }
        return tlv(tag: Tag.oid, value: Data(bytes))
    }

    private static func base128(_ value: UInt64) -> [UInt8] {
        if value == 0 { return [0x00] }
        var out: [UInt8] = []
        var n = value
        while n > 0 {
            out.insert(UInt8(n & 0x7F), at: 0)
            n >>= 7
        }
        for i in 0..<(out.count - 1) {
            out[i] |= 0x80
        }
        return out
    }
}

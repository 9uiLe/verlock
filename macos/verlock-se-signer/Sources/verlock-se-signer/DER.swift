import Foundation

/// Converts an ECDSA DER signature to the 64-byte raw R||S encoding
/// `verlock verify` accepts. Leading sign-padding zeros are stripped and
/// each integer is left-padded to 32 bytes. R and S must be non-zero.
enum DERSignature {
    static func rawP256(_ der: Data) throws -> Data {
        var index = 0
        func require(_ count: Int) throws {
            if index + count > der.count {
                throw SignerError.signatureFormat("DER signature is truncated")
            }
        }
        func readLength() throws -> Int {
            try require(1)
            let first = der[index]
            index += 1
            if first & 0x80 == 0 {
                return Int(first)
            }
            let bytes = Int(first & 0x7f)
            if bytes == 0 || bytes > 2 {
                throw SignerError.signatureFormat("DER length is invalid")
            }
            try require(bytes)
            var value = 0
            for _ in 0..<bytes {
                value = (value << 8) | Int(der[index])
                index += 1
            }
            return value
        }
        try require(1)
        if der[index] != 0x30 {
            throw SignerError.signatureFormat("signature is not a DER sequence")
        }
        index += 1
        let sequence = try readLength()
        if index + sequence != der.count {
            throw SignerError.signatureFormat("DER signature has trailing bytes")
        }
        func readInteger() throws -> Data {
            try require(1)
            if der[index] != 0x02 {
                throw SignerError.signatureFormat("DER signature is missing an integer")
            }
            index += 1
            let length = try readLength()
            if length < 1 || length > 33 {
                throw SignerError.signatureFormat("DER integer length is invalid")
            }
            try require(length)
            var body = Data(der[index..<(index + length)])
            index += length
            if let first = body.first, first == 0x00 {
                body.removeFirst()
            }
            if body.isEmpty || body.count > 32 || body.allSatisfy({ $0 == 0 }) {
                throw SignerError.signatureFormat("DER integer is not a P-256 scalar")
            }
            var encoded = Data(repeating: 0, count: 32 - body.count)
            encoded.append(body)
            return encoded
        }
        let r = try readInteger()
        let s = try readInteger()
        if index != der.count {
            throw SignerError.signatureFormat("DER signature has trailing bytes")
        }
        return r + s
    }
}

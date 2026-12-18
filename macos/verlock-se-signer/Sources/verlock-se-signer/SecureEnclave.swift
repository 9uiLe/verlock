import Foundation

#if os(macOS)
import CryptoKit
import Security
#endif

enum SESigner {
    static func keygen(label: String, accessGroup: String?) throws -> String {
        #if os(macOS)
        return try macKeygen(label: label, accessGroup: accessGroup)
        #else
        throw SignerError.unsupportedPlatform
        #endif
    }

    static func sign(label: String, accessGroup: String?, message: Data) throws -> String {
        #if os(macOS)
        return try macSign(label: label, accessGroup: accessGroup, message: message)
        #else
        throw SignerError.unsupportedPlatform
        #endif
    }

    static func pubkey(label: String, accessGroup: String?) throws -> String {
        #if os(macOS)
        return try macPubkey(label: label, accessGroup: accessGroup)
        #else
        throw SignerError.unsupportedPlatform
        #endif
    }
}

#if os(macOS)
private let algorithmName = "ecdsa-p256"

private func applicationTag(_ label: String) -> Data {
    Data("verlock-se:".utf8) + Data(label.utf8)
}

private func macKeygen(label: String, accessGroup: String?) throws -> String {
    if try keyExists(label: label, accessGroup: accessGroup) {
        throw SignerError.alreadyExists(label)
    }
    var error: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        [.privateKeyUsage],
        &error
    ) else {
        throw SignerError.secureEnclave(cfMessage(error))
    }
    var privateAttrs: [String: Any] = [
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: applicationTag(label),
        kSecAttrLabel as String: label,
        kSecAttrAccessControl as String: access as Any,
    ]
    if let accessGroup, !accessGroup.isEmpty {
        privateAttrs[kSecAttrAccessGroup as String] = accessGroup
    }
    let attributes: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: 256,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
        kSecPrivateKeyAttrs as String: privateAttrs,
    ]
    guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
        throw SignerError.secureEnclave(cfMessage(error))
    }
    return try trustJSON(publicKey: try copyPublic(privateKey))
}

private func macSign(label: String, accessGroup: String?, message: Data) throws -> String {
    if message.isEmpty || message.count > 4 << 20 {
        throw SignerError.invalidInput("stdin is empty or larger than 4MiB")
    }
    let privateKey = try loadPrivate(label: label, accessGroup: accessGroup)
    var error: Unmanaged<CFError>?
    // Message API: Security hashes the PAE once with SHA-256. Do not prehash.
    guard let der = SecKeyCreateSignature(
        privateKey,
        .ecdsaSignatureMessageX962SHA256,
        message as CFData,
        &error
    ) as Data? else {
        throw SignerError.secureEnclave(cfMessage(error))
    }
    let raw = try DERSignature.rawP256(der)
    return raw.base64EncodedString()
}

private func macPubkey(label: String, accessGroup: String?) throws -> String {
    let privateKey = try loadPrivate(label: label, accessGroup: accessGroup)
    return try trustJSON(publicKey: try copyPublic(privateKey))
}

private func keyExists(label: String, accessGroup: String?) throws -> Bool {
    var query = baseQuery(label: label, accessGroup: accessGroup)
    query[kSecReturnRef as String] = false
    let status = SecItemCopyMatching(query as CFDictionary, nil)
    switch status {
    case errSecSuccess:
        return true
    case errSecItemNotFound:
        return false
    default:
        throw SignerError.secureEnclave(securityMessage(status))
    }
}

private func loadPrivate(label: String, accessGroup: String?) throws -> SecKey {
    var query = baseQuery(label: label, accessGroup: accessGroup)
    query[kSecReturnRef as String] = true
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let item else {
        if status == errSecItemNotFound {
            throw SignerError.keyNotFound(label)
        }
        throw SignerError.secureEnclave(securityMessage(status))
    }
    guard CFGetTypeID(item) == SecKeyGetTypeID() else {
        throw SignerError.secureEnclave("keychain item is not a key")
    }
    return (item as! SecKey)
}

private func baseQuery(label: String, accessGroup: String?) -> [String: Any] {
    var query: [String: Any] = [
        kSecClass as String: kSecClassKey,
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrApplicationTag as String: applicationTag(label),
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
        kSecAttrKeySizeInBits as String: 256,
    ]
    if let accessGroup, !accessGroup.isEmpty {
        query[kSecAttrAccessGroup as String] = accessGroup
    }
    return query
}

private func copyPublic(_ privateKey: SecKey) throws -> Data {
    guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
        throw SignerError.secureEnclave("Secure Enclave key has no public half")
    }
    var error: Unmanaged<CFError>?
    guard let external = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
        throw SignerError.secureEnclave(cfMessage(error))
    }
    if external.count != 65 || external.first != 0x04 {
        throw SignerError.secureEnclave("public key is not an uncompressed P-256 point")
    }
    return external
}

private func trustJSON(publicKey raw: Data) throws -> String {
    let keyID = keyIdentifier(raw)
    let document: [String: Any] = [
        "version": 1,
        "keys": [[
            "keyid": keyID,
            "algorithm": algorithmName,
            "publicKey": raw.base64EncodedString(),
            "comment": "macOS Secure Enclave",
        ]],
    ]
    let data = try JSONSerialization.data(withJSONObject: document, options: [.prettyPrinted, .sortedKeys])
    return String(decoding: data, as: UTF8.self) + "\n"
}

private func keyIdentifier(_ raw: Data) -> String {
    var hasher = SHA256()
    hasher.update(data: Data(algorithmName.utf8))
    hasher.update(data: Data([0x0a]))
    hasher.update(data: raw)
    return hasher.finalize().map { String(format: "%02x", $0) }.joined()
}

private func cfMessage(_ error: Unmanaged<CFError>?) -> String {
    if let error {
        return error.takeRetainedValue().localizedDescription
    }
    return "Secure Enclave operation failed"
}

private func securityMessage(_ status: OSStatus) -> String {
    if let text = SecCopyErrorMessageString(status, nil) as String? {
        return text
    }
    return "Secure Enclave status \(status)"
}
#endif

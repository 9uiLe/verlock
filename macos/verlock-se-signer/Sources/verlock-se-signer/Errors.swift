import Foundation

/// Closed set of signer failures. Call sites switch without a default.
enum SignerError: Error, Equatable {
    case unsupportedPlatform
    case invalidArguments(String)
    case invalidLabel(String)
    case invalidInput(String)
    case keyNotFound(String)
    case alreadyExists(String)
    case secureEnclave(String)
    case signatureFormat(String)
}

func signerMessage(_ error: SignerError) -> String {
    switch error {
    case .unsupportedPlatform:
        return "verlock-se-signer requires macOS"
    case .invalidArguments(let message):
        return message
    case .invalidLabel(let label):
        return "invalid key label \(label)"
    case .invalidInput(let message):
        return message
    case .keyNotFound(let label):
        return "Secure Enclave key \(label) was not found"
    case .alreadyExists(let label):
        return "Secure Enclave key \(label) already exists"
    case .secureEnclave(let message):
        return message
    case .signatureFormat(let message):
        return message
    }
}

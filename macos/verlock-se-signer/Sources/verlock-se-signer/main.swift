import Foundation

enum Command {
    case keygen(label: String, accessGroup: String?)
    case sign(label: String, accessGroup: String?)
    case pubkey(label: String, accessGroup: String?)
}

private let usage = """
verlock-se-signer — macOS Secure Enclave signer for verlock

Usage:
  verlock-se-signer keygen --label <id> [--access-group <group>]
  verlock-se-signer sign --label <id> [--access-group <group>]
  verlock-se-signer pubkey --label <id> [--access-group <group>]

keygen creates a non-exportable P-256 key in the Secure Enclave and prints
a one-key trusted-keys.json document. sign reads the DSSE PAE from stdin
and prints a standard-base64 64-byte raw R||S signature. The key allows
private-key use without Touch ID on each signature.

"""

func main() {
    do {
        switch try parse(CommandLine.arguments.dropFirst()) {
        case .keygen(let label, let accessGroup):
            let document = try SESigner.keygen(label: label, accessGroup: accessGroup)
            emit(document, to: .standardOutput)
        case .sign(let label, let accessGroup):
            let message = try readStdin()
            let signature = try SESigner.sign(label: label, accessGroup: accessGroup, message: message)
            emit(signature + "\n", to: .standardOutput)
        case .pubkey(let label, let accessGroup):
            let document = try SESigner.pubkey(label: label, accessGroup: accessGroup)
            emit(document, to: .standardOutput)
        }
    } catch let error as SignerError {
        emit("verlock-se-signer: " + signerMessage(error) + "\n", to: .standardError)
        exit(1)
    } catch {
        emit("verlock-se-signer: \(error.localizedDescription)\n", to: .standardError)
        exit(1)
    }
}

func emit(_ text: String, to handle: FileHandle) {
    try? handle.write(contentsOf: Data(text.utf8))
}

func parse<S: Sequence>(_ args: S) throws -> Command where S.Element == String {
    let list = Array(args)
    if list.isEmpty || list.contains("-h") || list.contains("--help") {
        emit(usage, to: .standardOutput)
        exit(list.isEmpty ? 2 : 0)
    }
    var label = ""
    var accessGroup: String?
    var index = 1
    while index < list.count {
        let arg = list[index]
        switch arg {
        case "--label":
            label = try value(list, &index, name: "--label")
        case "--access-group":
            accessGroup = try value(list, &index, name: "--access-group")
        default:
            throw SignerError.invalidArguments("unknown argument \(arg)")
        }
        index += 1
    }
    try validateLabel(label)
    switch list[0] {
    case "keygen":
        return .keygen(label: label, accessGroup: accessGroup)
    case "sign":
        return .sign(label: label, accessGroup: accessGroup)
    case "pubkey":
        return .pubkey(label: label, accessGroup: accessGroup)
    default:
        throw SignerError.invalidArguments("unknown command \(list[0])")
    }
}

func value(_ args: [String], _ index: inout Int, name: String) throws -> String {
    let next = index + 1
    if next >= args.count {
        throw SignerError.invalidArguments("\(name) needs a value")
    }
    index = next
    return args[next]
}

func validateLabel(_ label: String) throws {
    if label.isEmpty || label.count > 64 {
        throw SignerError.invalidLabel(label)
    }
    let scalars = label.unicodeScalars
    guard let first = scalars.first, isLabelStart(first) else {
        throw SignerError.invalidLabel(label)
    }
    for scalar in scalars.dropFirst() where !isLabelContinue(scalar) {
        throw SignerError.invalidLabel(label)
    }
}

func isLabelStart(_ scalar: Unicode.Scalar) -> Bool {
    switch scalar.value {
    case 48...57, 65...90, 97...122:
        return true
    default:
        return false
    }
}

func isLabelContinue(_ scalar: Unicode.Scalar) -> Bool {
    switch scalar.value {
    case 45, 46, 48...57, 65...90, 95, 97...122:
        return true
    default:
        return false
    }
}

func readStdin() throws -> Data {
    let data = FileHandle.standardInput.readDataToEndOfFile()
    if data.count > 4 << 20 {
        throw SignerError.invalidInput("stdin is larger than 4MiB")
    }
    return data
}

main()

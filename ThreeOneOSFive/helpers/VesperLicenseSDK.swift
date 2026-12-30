import Foundation
import CryptoKit
import Security

public struct VesperLicenseState: Decodable {
    public let valid: Bool
    public let status: String?
    public let package: String?
    public let license: String?
    public let expiresAt: String?
    public let durationDays: Int?
    public let deviceHash: String?
    public let checksLeft: Int?
    public let devicesLeft: Int?
    public let allowInject: Bool
    public let signature: String?
    public let sigV2: String?
    public let responseSignatureVersion: Int?
    public let responseKeyId: String?
    public let responseSignature: String?
    public let ts: Int?
    public let message: String?

    public var isActive: Bool { valid && status != "expired" && status != "banned" }
    public var expiresDate: Date? {
        guard let s = expiresAt else { return nil }
        return ISO8601DateFormatter().date(from: s)
    }
}

public enum VesperSDKError: LocalizedError {
    case verificationUnavailable
    case noCredentials
    case unsignedResponse
    case missingSignature
    case badSignature
    case keyNotFound
    case banned(String?)
    case expired
    case deviceLimit(Int)
    case invalidPackage
    case rateLimited
    case ipBanned
    case network(String)
    case serverMessage(String)

    public var errorDescription: String? {
        switch self {
        case .verificationUnavailable: return "Online license verification is disabled in this build; activation is unavailable."
        case .noCredentials: return "License verification is unavailable in this build."
        case .unsignedResponse: return "VESPER response signature could not be verified."
        case .missingSignature: return "Missing HMAC signature."
        case .badSignature: return "Invalid HMAC signature."
        case .keyNotFound: return "License key not found."
        case .banned(let reason): return "License banned." + (reason.map { " " + $0 } ?? "")
        case .expired: return "License expired."
        case .deviceLimit(let count): return "Device limit reached (\(count) devices)."
        case .invalidPackage: return "Unknown or inactive package."
        case .rateLimited: return "Too many attempts. Try later."
        case .ipBanned: return "Your network is blocked."
        case .network(let message): return "Connection failed: \(message)"
        case .serverMessage(let message): return message
        }
    }
}

enum VesperDeviceID {
    static let service = "com.vesper.deviceid"
    static let account = "main"

    static var current: String {
        if let existing = load() { return existing }
        let id = UUID().uuidString
        save(id)
        return id
    }

    static func load() -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data,
              let value = String(data: data, encoding: .utf8) else { return nil }
        return value
    }

    static func save(_ id: String) {
        SecItemDelete([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ] as CFDictionary)
        SecItemAdd([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: Data(id.utf8)
        ] as CFDictionary, nil)
    }

    static var hash: String { VesperSDKCrypto.sha256(current) }
}

enum VesperSDKCrypto {
    static func sha256(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    static func base64URLData(_ value: String) -> Data? {
        var raw = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        raw += String(repeating: "=", count: (4 - raw.count % 4) % 4)
        return Data(base64Encoded: raw)
    }
}

// MARK: - TLS certificate pinning (SPKI SHA-256)

/// Pins the SubjectPublicKeyInfo of api.vesperdash.com so a rogue or
/// compromised CA certificate cannot MITM the VesperDash content server.
/// Only that host is enforced; every other host keeps the system trust.
/// Rotation safety: leaf pin + current intermediate pin + backup root pin.
/// When the server certificate rotates, update the leaf pin in the next
/// app build BEFORE the old leaf expires (see cert expiry Feb 2027).
enum VesperPinnedSession {
    static let pinnedHost = "api.vesperdash.com"
    static let spkiPinsBase64: Set<String> = [
        "nDnJUy+JYUxFk4ltkSQioWZyfUbvseBz84Z0AFfhYl0=",   // leaf vesperdash.com (P-256)
        "s/tdAOmUzd8syaTuqfgGvFcn6DzA5Cmb+Vby1ST+U3Y=",   // intermediate YE2 (P-384)
        "diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=",   // ISRG Root X1 (backup)
    ]

    private static func derLength(_ length: Int) -> Data {
        if length < 128 { return Data([UInt8(length)]) }
        var value = length
        var bytes: [UInt8] = []
        while value > 0 { bytes.insert(UInt8(value & 0xFF), at: 0); value >>= 8 }
        return Data([UInt8(0x80 | bytes.count)] + bytes)
    }

    private static func rsaSPKI(fromPKCS1 pkcs1: Data) -> Data {
        let algorithm = Data([0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00])
        var bitString = Data([0x03])
        bitString.append(derLength(pkcs1.count + 1))
        bitString.append(0x00)
        bitString.append(pkcs1)
        var body = algorithm
        body.append(bitString)
        var spki = Data([0x30])
        spki.append(derLength(body.count))
        spki.append(body)
        return spki
    }

    private static func spkiPrefix(forKey key: SecKey) -> Data? {
        let attributes = SecKeyCopyAttributes(key) as? [CFString: Any]
        let keyTypeDescription = attributes?[kSecAttrKeyType].map { String(describing: $0) } ?? ""
        let keySize = (attributes?[kSecAttrKeySizeInBits] as? NSNumber)?.intValue ?? 0
        let ecPrefixByBits: [Int: [UInt8]] = [
            256: [0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00],
            384: [0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00],
            521: [0x30, 0x81, 0x9B, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23, 0x03, 0x81, 0x86, 0x00],
        ]
        if keyTypeDescription == String(describing: kSecAttrKeyTypeEC), let prefix = ecPrefixByBits[keySize] {
            return Data(prefix)
        }
        if keyTypeDescription == String(describing: kSecAttrKeyTypeEC) {
            return nil // unknown EC curve: fail closed for the pinned host
        }
        if keyTypeDescription == String(describing: kSecAttrKeyTypeRSA) {
            return Data() // marker: build RSA SPKI from the PKCS#1 blob
        }
        // Ed25519 keys report their type differently across OS versions;
        // detect them by the fixed 32-byte external representation instead.
        if keySize == 0 {
            return Data([0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00])
        }
        return nil
    }

    static func spkiSHA256Base64(forCertificate certificate: SecCertificate) -> String? {
        guard let key = SecCertificateCopyKey(certificate) else { return nil }
        guard let prefix = spkiPrefix(forKey: key) else { return nil }
        var error: Unmanaged<CFError>?
        guard let raw = SecKeyCopyExternalRepresentation(key, &error) as Data? else { return nil }
        let spki = prefix.isEmpty ? rsaSPKI(fromPKCS1: raw) : prefix + raw
        return Data(SHA256.hash(data: spki)).base64EncodedString()
    }

    static func isPinnedTrustValid(_ trust: SecTrust, host: String) -> Bool {
        var evaluationError: CFError?
        guard SecTrustEvaluateWithError(trust, &evaluationError) else { return false }
        guard host.lowercased() == pinnedHost else { return true }
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate] else { return false }
        for certificate in chain {
            if let pin = spkiSHA256Base64(forCertificate: certificate), spkiPinsBase64.contains(pin) {
                return true
            }
        }
        return false
    }

    private final class PinningDelegate: NSObject, URLSessionDelegate {
        func urlSession(_ session: URLSession,
                        didReceive challenge: URLAuthenticationChallenge,
                        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
            guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
                  let trust = challenge.protectionSpace.serverTrust,
                  !challenge.protectionSpace.host.isEmpty else {
                completionHandler(.performDefaultHandling, nil)
                return
            }
            if VesperPinnedSession.isPinnedTrustValid(trust, host: challenge.protectionSpace.host) {
                completionHandler(.useCredential, URLCredential(trust: trust))
            } else {
                completionHandler(.cancelAuthenticationChallenge, nil)
            }
        }
    }

    private static let delegate = PinningDelegate()

    /// Shared session with pinning enforced for api.vesperdash.com.
    static let shared: URLSession = {
        let configuration = URLSessionConfiguration.default
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
    }()

    /// Ephemeral session with pinning, for package downloads.
    static func ephemeral() -> URLSession {
        URLSession(configuration: .ephemeral, delegate: delegate, delegateQueue: nil)
    }

    /// Attaches pinning to an existing ephemeral configuration.
    static func pinned(_ configuration: URLSessionConfiguration) -> URLSession {
        URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
    }
}

public enum VesperLicenseSDK {
    /// The remote license verifier has been removed from the app. Fail closed:
    /// no license key is accepted and no request or device data is sent.
    @discardableResult
    public static func verify(
        licenseKey key: String,
        completion: @escaping (Result<VesperLicenseState, VesperSDKError>) -> Void
    ) -> URLSessionTask? {
        DispatchQueue.main.async {
            completion(.failure(.verificationUnavailable))
        }
        return nil
    }

    @discardableResult
    public static func check(licenseKey key: String, completion: @escaping (Bool) -> Void) -> URLSessionTask? {
        DispatchQueue.main.async {
            completion(false)
        }
        return nil
    }
}

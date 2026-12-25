import Foundation
import Darwin
import MachO
import UIKit
import CryptoKit
import CFNetwork

// Darwin does not expose ptrace through the Swift overlay on iOS; bind the C symbol directly.
@_silgen_name("ptrace")
private func vesperRawPtrace(_ request: Int32, _ pid: Int32, _ addr: UnsafeMutableRawPointer?, _ data: Int32) -> Int32

/// Runtime hardening for VESPER (anti-crack).
/// - Anti-debug: PT_DENY_ATTACH, P_TRACED, parent-process name (debugserver/lldb/IDA/Frida), dyld env.
/// - Anti-proxy / anti-MITM: system HTTP/HTTPS/SOCKS proxy settings and proxy environment variables.
/// - Anti-IDA / anti-Frida / anti-Cycript / anti-SSL-Kill-Switch: loaded images and tool paths.
/// - Anti-clone: binds the stored license to the running app identity.
/// - Dead man switch is triggered by LicenseManager when `integrityViolation()` is non-nil.
enum VesperSecurity {
    private static let stateLock = NSLock()
    private static var installed = false
    private static var installedParentNameSubstrings: [String] = []
    private static let keychainService = "com.vesper.external-ios.activation"
    static let bindingAccount = "vesper-install-binding"
    static let securityLockAccount = "vesper-dead-man-lock"

    static func install() {
        stateLock.lock()
        if installed {
            stateLock.unlock()
            return
        }
        installed = true
        stateLock.unlock()

        // Touch decoy material so the linker keeps it in the release binary.
        _ = VesperCredentialCache.checksum()

        #if !DEBUG && !targetEnvironment(simulator)
        denyDebuggerAttachment()
        #endif
    }

    /// Install the server-provided parent-process name substrings used by the
    /// anti-debug parent check. When the server is unreachable this check is
    /// skipped; PT_DENY_ATTACH and P_TRACED remain in effect regardless.
    static func installInstrumentationConfiguration(signatures: [String], toolPaths: [String], parentNameSubstrings: [String] = []) {
        stateLock.lock()
        installedSignatures = signatures
        installedToolPaths = toolPaths
        installedParentNameSubstrings = parentNameSubstrings
        stateLock.unlock()
    }

    // MARK: - Unified integrity state

    /// Returns a short reason when the runtime looks tampered with, otherwise nil.
    static func integrityViolation() -> String? {
        if debuggerViolation() != nil { return "debugger" }
        if proxyConfigured() { return "proxy" }
        if instrumentationViolation() != nil { return "instrumentation" }
        return nil
    }

    static var isCompromised: Bool { integrityViolation() != nil }

    // MARK: - Anti debug

    #if !targetEnvironment(simulator)
    private static func denyDebuggerAttachment() {
        // PT_DENY_ATTACH == 31 on Darwin.
        _ = vesperRawPtrace(31, 0, nil, 0)
    }
    #endif

    private static func debuggerViolation() -> String? {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        let result = mib.withUnsafeMutableBufferPointer { pointer in
            sysctl(pointer.baseAddress, UInt32(pointer.count), &info, &size, nil, 0)
        }
        if result == 0 && (info.kp_proc.p_flag & P_TRACED) != 0 {
            return "debugger"
        }

        // Parent process name: checked against the server-provided list.
        // When the list is empty this check is skipped; PT_DENY_ATTACH and
        // P_TRACED remain the primary anti-debug controls.
        let ppid = getppid()
        if ppid > 1 {
            stateLock.lock()
            let parentSubstrings = installedParentNameSubstrings
            stateLock.unlock()
            if !parentSubstrings.isEmpty {
                var parentInfo = kinfo_proc()
                var parentSize = MemoryLayout<kinfo_proc>.stride
                var parentMib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, ppid]
                let parentResult = parentMib.withUnsafeMutableBufferPointer { pointer in
                    sysctl(pointer.baseAddress, UInt32(pointer.count), &parentInfo, &parentSize, nil, 0)
                }
                if parentResult == 0 {
                    var parentComm = parentInfo.kp_proc.p_comm
                    let parentCommSize = MemoryLayout.size(ofValue: parentComm)
                    let name = withUnsafePointer(to: &parentComm) { pointer in
                        pointer.withMemoryRebound(to: CChar.self, capacity: parentCommSize) {
                            String(cString: $0)
                        }
                    }.lowercased()
                    for needle in parentSubstrings where name.contains(needle) {
                        return "debugger-parent"
                    }
                }
            }
        }

        // DYLD environment tampering check (no tool-name strings).
        for (name, value) in ProcessInfo.processInfo.environment {
            let lowerName = name.lowercased()
            if lowerName.hasPrefix("dyld_") || lowerName == "ld_preload" || lowerName == "ld_library_path" {
                if !value.isEmpty { return "dyld-environment" }
            }
        }
        return nil
    }

    // MARK: - Anti proxy / anti MITM

    private static func proxyConfigured() -> Bool {
        for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
            if let value = ProcessInfo.processInfo.environment[key], !value.isEmpty { return true }
        }
        guard let rawSettings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else {
            return false
        }
        for key in ["HTTPEnable", "HTTPSEnable", "SOCKSEnable", "FTPEnable", "RTSPEnable", "GopherEnable"] {
            if (rawSettings[key] as? NSNumber)?.intValue ?? 0 != 0 { return true }
        }
        for key in ["HTTPProxy", "HTTPSProxy", "SOCKSProxy"] {
            if let host = rawSettings[key] as? String, !host.isEmpty { return true }
        }
        if let scoped = rawSettings["__SCOPED__"] as? [String: Any] {
            for (_, value) in scoped {
                guard let perInterface = value as? [String: Any] else { continue }
                for key in ["HTTPEnable", "HTTPSEnable", "SOCKSEnable"] {
                    if (perInterface[key] as? NSNumber)?.intValue ?? 0 != 0 { return true }
                }
                for key in ["HTTPProxy", "HTTPSProxy", "SOCKSProxy"] {
                    if let host = perInterface[key] as? String, !host.isEmpty { return true }
                }
            }
        }
        return false
    }

    // MARK: - Anti instrumentation / anti IDA / anti Frida (server-driven)

    private static var installedSignatures: [String] = []
    private static var installedToolPaths: [String] = []

    private static func instrumentationViolation() -> String? {
        stateLock.lock()
        let signatures = installedSignatures
        let toolPaths = installedToolPaths
        stateLock.unlock()
        guard !signatures.isEmpty || !toolPaths.isEmpty else { return nil }
        let loaded = _dyld_image_count()
        for index in 0..<loaded {
            guard let rawName = _dyld_get_image_name(index) else { continue }
            let path = String(cString: rawName).lowercased()
            for needle in signatures where path.contains(needle) {
                return "instrumentation"
            }
        }
        for path in toolPaths where FileManager.default.fileExists(atPath: path) {
            return "instrumentation-tool"
        }
        return nil
    }

    // MARK: - Anti clone

    static var bindingSalt: String {
        _decode([44, 63, 41, 42, 63, 40, 116, 57, 53, 40, 63, 116, 56, 51, 52, 62, 51, 52, 61, 116, 44, 107, 116, 109, 60, 105, 59, 99, 57, 104, 62, 111, 63, 98, 107, 56, 108, 110, 106])
    }

    static func installBindingToken() -> String {
        let bundleID = Bundle.main.bundleIdentifier ?? ""
        let executable = Bundle.main.object(forInfoDictionaryKey: "CFBundleExecutable") as? String ?? ""
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
        let raw = [bundleID, executable, version, build, bindingSalt].joined(separator: "|")
        let digest = SHA256.hash(data: Data(raw.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - String decoding

    private static func _decode(_ bytes: [UInt8]) -> String {
        String(decoding: bytes.map { $0 ^ 0x5A }, as: UTF8.self)
    }
}

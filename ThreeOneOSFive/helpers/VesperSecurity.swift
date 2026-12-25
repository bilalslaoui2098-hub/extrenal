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

        // Parent process name: debugserver, lldb, IDA, Frida, gdb, cycript.
        let ppid = getppid()
        if ppid > 1 {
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
                for needle in ["debugserver", "lldb", "ida", "frida", "gdb", "cycript"] where name.contains(needle) {
                    return "debugger-parent"
                }
            }
        }

        let insertName = _decode([62, 35, 54, 62, 5, 51, 52, 41, 63, 40, 46, 5, 54, 51, 56, 40, 59, 40, 51, 63, 41])
        let libraryName = _decode([62, 35, 54, 62, 5, 54, 51, 56, 40, 59, 40, 35, 5, 42, 59, 46, 50])
        let frameworkName = _decode([62, 35, 54, 62, 5, 60, 40, 59, 55, 63, 45, 53, 40, 49, 5, 42, 59, 46, 50])
        let printLibraries = _decode([62, 35, 54, 62, 5, 42, 40, 51, 52, 46, 5, 54, 51, 56, 40, 59, 40, 51, 63, 41])
        let fridaName = _decode([60, 40, 51, 62, 59])
        for (name, value) in ProcessInfo.processInfo.environment {
            let lowerName = name.lowercased()
            if lowerName == insertName || lowerName == libraryName || lowerName == frameworkName || lowerName == printLibraries {
                if !value.isEmpty { return "dyld-environment" }
            }
            if lowerName.contains(fridaName) { return "frida-environment" }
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

    // MARK: - Anti instrumentation / anti IDA / anti Frida

    private static func instrumentationViolation() -> String? {
        let images = suspiciousImageNeedles.map { _decode($0) }
        let loaded = _dyld_image_count()
        for index in 0..<loaded {
            guard let rawName = _dyld_get_image_name(index) else { continue }
            let path = String(cString: rawName).lowercased()
            for needle in images where path.contains(needle) {
                return "instrumentation"
            }
        }
        for path in suspiciousToolPaths where FileManager.default.fileExists(atPath: path) {
            return "instrumentation-tool"
        }
        return nil
    }

    private static let suspiciousImageNeedles: [[UInt8]] = [
        [60, 40, 51, 62, 59],
        [61, 59, 62, 61, 63, 46],
        [41, 47, 56, 41, 46, 40, 59, 46, 63],
        [41, 47, 56, 41, 46, 51, 46, 47, 46, 63],
        [54, 51, 56, 50, 53, 53, 49, 63, 40],
        [63, 54, 54, 63, 49, 51, 46],
        [57, 35, 57, 40, 51, 42, 46],
        [46, 45, 63, 59, 49, 51, 52, 48, 63, 57, 46],
        [40, 53, 57, 49, 63, 46, 56, 53, 53, 46, 41, 46, 40, 59, 42],
        [62, 63, 56, 47, 61, 41, 63, 40, 44, 63, 40],
        [41, 41, 54, 49, 51, 54, 54, 41, 45, 51, 46, 57, 50],
        [59, 55, 60, 51, 62],
        [53, 56, 48, 63, 57, 46, 51, 53, 52],
        [41, 41, 54, 49, 51, 54, 54],
        [54, 51, 56, 60, 40, 51, 62, 59],
        [60, 40, 51, 62, 59, 119, 59, 61, 63, 52, 46]
    ]

    private static let suspiciousToolPaths: [String] = [
        _decode([117, 47, 41, 40, 117, 41, 56, 51, 52, 117, 60, 40, 51, 62, 59, 119, 41, 63, 40, 44, 63, 40]),
        _decode([117, 44, 59, 40, 117, 48, 56, 117, 47, 41, 40, 117, 41, 56, 51, 52, 117, 60, 40, 51, 62, 59, 119, 41, 63, 40, 44, 63, 40]),
        _decode([117, 47, 41, 40, 117, 56, 51, 52, 117, 60, 40, 51, 62, 59]),
        _decode([117, 44, 59, 40, 117, 48, 56, 117, 47, 41, 40, 117, 56, 51, 52, 117, 60, 40, 51, 62, 59]),
        _decode([117, 47, 41, 40, 117, 56, 51, 52, 117, 57, 35, 57, 40, 51, 42, 46]),
        _decode([117, 44, 59, 40, 117, 48, 56, 117, 47, 41, 40, 117, 56, 51, 52, 117, 57, 35, 57, 40, 51, 42, 46]),
        _decode([117, 47, 41, 40, 117, 54, 51, 56, 117, 54, 51, 56, 60, 40, 51, 62, 59, 119, 61, 59, 62, 61, 63, 46, 116, 62, 35, 54, 51, 56]),
        _decode([117, 44, 59, 40, 117, 48, 56, 117, 47, 41, 40, 117, 54, 51, 56, 117, 54, 51, 56, 60, 40, 51, 62, 59, 119, 61, 59, 62, 61, 63, 46, 116, 62, 35, 54, 51, 56]),
        _decode([117, 47, 41, 40, 117, 54, 51, 56, 117, 54, 51, 56, 57, 35, 57, 40, 51, 42, 46, 116, 62, 35, 54, 51, 56]),
        _decode([117, 44, 59, 40, 117, 48, 56, 117, 47, 41, 40, 117, 54, 51, 56, 117, 54, 51, 56, 57, 35, 57, 40, 51, 42, 46, 116, 62, 35, 54, 51, 56]),
        _decode([117, 47, 41, 40, 117, 56, 51, 52, 117, 62, 63, 56, 47, 61, 41, 63, 40, 44, 63, 40]),
        _decode([117, 30, 63, 44, 63, 54, 53, 42, 63, 40, 117, 47, 41, 40, 117, 56, 51, 52, 117, 62, 63, 56, 47, 61, 41, 63, 40, 44, 63, 40])
    ]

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

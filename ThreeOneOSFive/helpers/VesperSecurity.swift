import Foundation
import Darwin
import MachO
import UIKit
import CryptoKit

// Darwin does not expose ptrace through the Swift overlay on iOS; bind the C symbol directly.
@_silgen_name("ptrace")
private func vesperRawPtrace(_ request: Int32, _ pid: Int32, _ addr: UnsafeMutableRawPointer?, _ data: Int32) -> Int32

/// Runtime hardening for VESPER.
/// - Blocks debugger attachment (ptrace + P_TRACED + dyld environment checks).
/// - Detects common instrumentation libraries and tools.
/// - Binds the stored license to the running app identity (anti-clone).
/// - Keeps decoy credential material referenced so it survives dead-code stripping.
enum VesperSecurity {
    private static let stateLock = NSLock()
    private static var installed = false
    private static let keychainService = "com.m3sb.external-ios.activation"
    static let bindingAccount = "vesper-install-binding"

    static func install() {
        stateLock.lock()
        if installed {
            stateLock.unlock()
            return
        }
        installed = true
        stateLock.unlock()

        #if !targetEnvironment(simulator)
        denyDebuggerAttachment()
        #endif

        // Touch decoy material so the linker keeps it in the release binary.
        _ = VesperCredentialCache.checksum()

        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 0.8) {
            #if !targetEnvironment(simulator)
            if debuggerAttached() || instrumentationDetected() {
                log("integrity: protected session closed")
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.10) {
                    exit(0)
                }
            }
            #endif
        }
    }

    // MARK: - Anti debug

    #if !targetEnvironment(simulator)
    private static func denyDebuggerAttachment() {
        // PT_DENY_ATTACH == 31 on Darwin.
        _ = vesperRawPtrace(31, 0, nil, 0)
    }
    #endif

    private static func debuggerAttached() -> Bool {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        let result = mib.withUnsafeMutableBufferPointer { pointer in
            sysctl(pointer.baseAddress, UInt32(pointer.count), &info, &size, nil, 0)
        }
        if result == 0 && (info.kp_proc.p_flag & P_TRACED) != 0 {
            return true
        }
        let insertName = _decode([62, 35, 54, 62, 5, 51, 52, 41, 63, 40, 46, 5, 54, 51, 56, 40, 59, 40, 51, 63, 41])
        let libraryName = _decode([62, 35, 54, 62, 5, 54, 51, 56, 40, 59, 40, 35, 5, 42, 59, 46, 50])
        let frameworkName = _decode([62, 35, 54, 62, 5, 60, 40, 59, 55, 63, 45, 53, 40, 49, 5, 42, 59, 46, 50])
        let fridaName = _decode([60, 40, 51, 62, 59])
        for (name, value) in ProcessInfo.processInfo.environment {
            let lowerName = name.lowercased()
            if lowerName == insertName || lowerName == libraryName || lowerName == frameworkName {
                if !value.isEmpty { return true }
            }
            if lowerName.contains(fridaName) { return true }
        }
        return false
    }

    // MARK: - Anti instrumentation / anti analysis

    private static func instrumentationDetected() -> Bool {
        let images = suspiciousImageNeedles.map { _decode($0) }
        let loaded = _dyld_image_count()
        for index in 0..<loaded {
            guard let rawName = _dyld_get_image_name(index) else { continue }
            let path = String(cString: rawName).lowercased()
            for needle in images where path.contains(needle) {
                return true
            }
        }
        for path in suspiciousToolPaths where FileManager.default.fileExists(atPath: path) {
            return true
        }
        return false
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
        [59, 55, 60, 51, 62]
    ]

    private static let suspiciousToolPaths: [String] = [
        _decode([117, 47, 41, 40, 117, 41, 56, 51, 52, 117, 60, 40, 51, 62, 59, 119, 41, 63, 40, 44, 63, 40]),
        _decode([117, 44, 59, 40, 117, 48, 56, 117, 47, 41, 40, 117, 41, 56, 51, 52, 117, 60, 40, 51, 62, 59, 119, 41, 63, 40, 44, 63, 40]),
        _decode([117, 47, 41, 40, 117, 56, 51, 52, 117, 57, 35, 57, 40, 51, 42, 46]),
        _decode([117, 44, 59, 40, 117, 48, 56, 117, 47, 41, 40, 117, 56, 51, 52, 117, 57, 35, 57, 40, 51, 42, 46])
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

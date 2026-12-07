import Foundation
import MachO.dyld.utils
import NetworkExtension
import Security

/// Code-signing information needed to create macOS native per-app VPN rules.
enum AppCodeSignature {
    /// Returns the exact designated requirement macOS uses to identify the
    /// executable at `url`. This works for both Developer ID/development
    /// signatures and the ad-hoc test apps used by this project.
    static func designatedRequirement(for url: URL) -> String? {
        guard let staticCode = staticCode(at: url) else { return nil }
        return designatedRequirement(for: staticCode)
    }

    static func executableSignature(at url: URL) -> (identifier: String, requirement: String)? {
        guard let staticCode = staticCode(at: url),
              SecStaticCodeCheckValidity(staticCode, [], nil) == errSecSuccess else { return nil }

        var information: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, [], &information) == errSecSuccess,
              let fields = information as? [String: Any],
              let identifier = fields[kSecCodeInfoIdentifier as String] as? String, !identifier.isEmpty,
              let requirement = designatedRequirement(for: staticCode) else { return nil }
        return (identifier, requirement)
    }

    private static func staticCode(at url: URL) -> SecStaticCode? {
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode) == errSecSuccess else { return nil }
        return staticCode
    }

    private static func designatedRequirement(for staticCode: SecStaticCode) -> String? {
        var requirement: SecRequirement?
        guard SecCodeCopyDesignatedRequirement(staticCode, [], &requirement) == errSecSuccess,
              let requirement else {
            return nil
        }

        var requirementString: CFString?
        guard SecRequirementCopyString(requirement, [], &requirementString) == errSecSuccess,
              let requirementString else {
            return nil
        }
        return requirementString as String
    }
}

extension AppEntry {
    static func routingEntry(at url: URL) -> AppEntry? {
        guard url.isFileURL else { return nil }
        let file = url.resolvingSymlinksInPath().standardizedFileURL
        if file.pathExtension.lowercased() == "app",
           let bundle = Bundle(url: file), let identifier = bundle.bundleIdentifier,
           let executable = bundle.executableURL, isApplicationBinary(executable) {
            let name = (bundle.infoDictionary?["CFBundleDisplayName"] as? String)
                ?? (bundle.infoDictionary?["CFBundleName"] as? String)
                ?? file.deletingPathExtension().lastPathComponent
            return AppEntry(name: name, bundleIdentifier: identifier, signingIdentifier: identifier,
                            path: file.path, designatedRequirement: AppCodeSignature.designatedRequirement(for: file))
        }

        guard isApplicationBinary(file),
              let signature = AppCodeSignature.executableSignature(at: file) else { return nil }
        return AppEntry(name: file.lastPathComponent, bundleIdentifier: nil,
                        signingIdentifier: signature.identifier, path: file.path,
                        designatedRequirement: signature.requirement)
    }

    private static func isApplicationBinary(_ url: URL) -> Bool {
        guard (try? url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true,
              FileManager.default.isExecutableFile(atPath: url.path) else { return false }

        var isExecutable = false
        let result = macho_for_each_slice(url.path) { header, _, size, stop in
            // A universal archive can contain non-Mach-O slices, such as static libraries.
            if size >= MemoryLayout<mach_header>.size, macho_arch_name_for_mach_header(header) != nil,
               header.pointee.filetype == MH_EXECUTE {
                isExecutable = true
                stop.pointee = true
            }
        }
        return result == 0 && isExecutable
    }

    func makeVPNRule() throws -> NEAppRule {
        // Reload the requirement after an update, including for ad-hoc test apps.
        let currentRequirement = path.isEmpty
            ? nil : AppCodeSignature.designatedRequirement(for: URL(fileURLWithPath: path))
        guard let requirement = currentRequirement ?? designatedRequirement, !requirement.isEmpty else {
            throw NSError(domain: "com.semivpn.app", code: 5,
                          userInfo: [NSLocalizedDescriptionKey: "Could not read the code signature for \(name). Remove and add it again."])
        }

        let rule = NEAppRule(signingIdentifier: signingIdentifier.isEmpty ? id : signingIdentifier,
                             designatedRequirement: requirement)
        if bundleIdentifier == nil {
            rule.matchPath = path
        }
        return rule
    }
}

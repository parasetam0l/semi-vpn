import Foundation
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
        if let bundle = Bundle(url: url), let identifier = bundle.bundleIdentifier {
            let name = (bundle.infoDictionary?["CFBundleDisplayName"] as? String)
                ?? (bundle.infoDictionary?["CFBundleName"] as? String)
                ?? url.deletingPathExtension().lastPathComponent
            return AppEntry(name: name, bundleIdentifier: identifier, signingIdentifier: identifier,
                            path: url.path, designatedRequirement: AppCodeSignature.designatedRequirement(for: url))
        }

        let executable = url.resolvingSymlinksInPath().standardizedFileURL
        guard (try? executable.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true,
              FileManager.default.isExecutableFile(atPath: executable.path),
              let signature = AppCodeSignature.executableSignature(at: executable) else { return nil }
        return AppEntry(name: executable.lastPathComponent, bundleIdentifier: nil,
                        signingIdentifier: signature.identifier, path: executable.path,
                        designatedRequirement: signature.requirement)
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

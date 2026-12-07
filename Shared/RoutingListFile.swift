import Foundation

/// The text files the website and app lists are exported to and imported
/// from: one entry per line; `#` starts a comment.
///
///     *.example.com            the site and its subdomains
///     example.org              the site and its www variant
///     example.net paused       in the list, but switched off
///
///     com.example.App          an app, by bundle identifier
///     com.example.Other off    in the list, but switched off
///     /Applications/Some.app   an app or executable by absolute path
public enum RoutingListFile {
    public struct Result<Entry> {
        public var entries: [Entry]
        /// Lines that could not be read: line number and text.
        public var rejected: [(line: Int, text: String)]
    }

    public struct AppLine: Equatable {
        /// A bundle identifier or the absolute path of an app or executable.
        public var identifier: String
        public var enabled: Bool

        public init(identifier: String, enabled: Bool = true) {
            self.identifier = identifier
            self.enabled = enabled
        }
    }

    // MARK: - Websites

    public static func websites(from text: String) -> Result<SharedConfig.DomainRule> {
        var result = Result<SharedConfig.DomainRule>(entries: [], rejected: [])
        for (number, line) in contentLines(text) {
            var words = line.split(whereSeparator: \.isWhitespace).map(String.init)
            let pattern = words.removeFirst()
            let includeSubdomains = pattern.hasPrefix("*.")
            let host = includeSubdomains ? String(pattern.dropFirst(2)) : pattern
            guard let domain = SharedConfig.routingDomain(host) else {
                result.rejected.append((number, line))
                continue
            }
            result.entries.append(SharedConfig.DomainRule(
                domain: domain,
                includeSubdomains: includeSubdomains,
                enabled: !isSwitchedOff(words)
            ))
        }
        return result
    }

    public static func text(forWebsites rules: [SharedConfig.DomainRule]) -> String {
        var lines = [
            "# SemiVPN websites",
            "# *.example.com includes subdomains; \"paused\" keeps a site switched off.",
        ]
        for rule in rules {
            lines.append((rule.includeSubdomains ? "*." : "") + rule.domain + (rule.enabled ? "" : " paused"))
        }
        return lines.joined(separator: "\n") + "\n"
    }

    // MARK: - Apps

    public static func apps(from text: String) -> Result<AppLine> {
        var result = Result<AppLine>(entries: [], rejected: [])
        for (number, line) in contentLines(text) {
            if line.hasPrefix("/") {
                let lastWord = line.split(whereSeparator: \.isWhitespace).last.map(String.init) ?? ""
                let enabled = !isSwitchedOff([lastWord])
                let path = enabled ? line : String(line.dropLast(lastWord.count)).trimmingCharacters(in: .whitespaces)
                result.entries.append(AppLine(identifier: path, enabled: enabled))
                continue
            }
            var words = line.split(whereSeparator: \.isWhitespace).map(String.init)
            let identifier = words.removeFirst()
            if identifier.hasPrefix("file://"), let url = URL(string: identifier),
               url.host?.isEmpty != false, url.path.hasPrefix("/") {
                result.entries.append(AppLine(identifier: url.path, enabled: !isSwitchedOff(words)))
                continue
            }
            guard identifier.contains("."),
                  identifier.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "." || $0 == "-" || $0 == "_" }) else {
                result.rejected.append((number, line))
                continue
            }
            result.entries.append(AppLine(identifier: identifier, enabled: !isSwitchedOff(words)))
        }
        return result
    }

    public static func text(forApps apps: [AppLine]) -> String {
        var lines = [
            "# SemiVPN apps",
            "# One bundle identifier or file URL per line. Add \"off\" to switch an entry off.",
        ]
        for app in apps {
            // File URLs keep spaces, comment characters and trailing status words in paths unambiguous.
            let identifier = app.identifier.hasPrefix("/")
                ? URL(fileURLWithPath: app.identifier).absoluteString : app.identifier
            lines.append(identifier + (app.enabled ? "" : " off"))
        }
        return lines.joined(separator: "\n") + "\n"
    }

    // MARK: - Lines

    /// Non-empty lines without comments, with their 1-based numbers. A `#`
    /// starts a comment at the beginning of a line or after a space, so a
    /// URL's `#fragment` is kept.
    static func contentLines(_ text: String) -> [(Int, String)] {
        var lines: [(Int, String)] = []
        for (index, rawLine) in text.components(separatedBy: .newlines).enumerated() {
            var line = rawLine
            if let comment = line.range(of: "#"),
               comment.lowerBound == line.startIndex || line[line.index(before: comment.lowerBound)].isWhitespace {
                line = String(line[..<comment.lowerBound])
            }
            line = line.trimmingCharacters(in: .whitespaces)
            if !line.isEmpty {
                lines.append((index + 1, line))
            }
        }
        return lines
    }

    private static func isSwitchedOff(_ words: [String]) -> Bool {
        words.contains { ["paused", "off", "disabled"].contains($0.lowercased()) }
    }
}

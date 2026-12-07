import Foundation

/// Shared configuration between the app and the tunnel extension.
///
/// The app stores profiles and the selection in its own Application Support
/// directory (the app group container triggers the system's "access data
/// from other apps" prompt). The extensions receive their configuration at
/// start time through the provider configuration, which the system passes
/// to `startTunnel` — no shared filesystem access is involved.
public enum SharedConfig {
    public static let profilesDirectory = "profiles"
    public static let selectionFile = "selection.json"
    public static let domainsFile = "domains.json"
    /// Loopback ports of SemiProxy. `SEMIVPN_PROXY_PORT` /
    /// `SEMIVPN_CONTROL_PORT` override them for tests.
    public static let localProxyPort: UInt16 = environmentPort("SEMIVPN_PROXY_PORT") ?? 49280
    public static let localControlPort: UInt16 = environmentPort("SEMIVPN_CONTROL_PORT") ?? 49281

    private static func environmentPort(_ name: String) -> UInt16? {
        ProcessInfo.processInfo.environment[name].flatMap(UInt16.init)
    }
    public static let domainConfigurationDidChangeNotification = Notification.Name(
        "com.semivpn.app.domainConfigurationDidChange"
    )
    public static let selectionDidChangeNotification = Notification.Name(
        "com.semivpn.app.selectionDidChange"
    )

    /// Keys of the provider configuration dictionary.
    public static let profileKey = "profileText"
    public static let selectionKey = "selection"
    public static let fullTunnelKey = "fullTunnel"
    public static let domainRoutingKey = "domainRouting"
    public static let routingModeKey = "routingMode"
    /// Tells the packet provider that macOS is applying native source-app
    /// routing. In that mode the provider may install a default route because
    /// the system scopes it to the configured app rules.
    public static let nativePerAppKey = "nativePerApp"

    /// The app resolves this to `~/Library/Application Support/semi-vpn`;
    /// the (sandboxed) extensions resolve it inside their own containers.
    /// Never the app group.
    public static var containerURL: URL? {
        // Tests run a separate SemiProxy against a scratch directory.
        if let override = ProcessInfo.processInfo.environment["SEMIVPN_CONTAINER"], !override.isEmpty {
            return URL(fileURLWithPath: override, isDirectory: true)
        }
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("semi-vpn", isDirectory: true)
    }

    public static var profilesURL: URL? {
        containerURL?.appendingPathComponent(profilesDirectory, isDirectory: true)
    }

    public static var selectionURL: URL? {
        containerURL?.appendingPathComponent(selectionFile)
    }

    public static var domainsURL: URL? {
        containerURL?.appendingPathComponent(domainsFile)
    }

    public static let runtimeStateFile = "runtime_state.json"
    public static var runtimeStateURL: URL? {
        containerURL?.appendingPathComponent(runtimeStateFile)
    }

    public struct RuntimeState: Codable {
        public var vpnStatus: String
        public var forwardingAllowed: Bool
        public var hasVPNIPv6: Bool

        public init(vpnStatus: String = "disconnected", forwardingAllowed: Bool = false, hasVPNIPv6: Bool = false) {
            self.vpnStatus = vpnStatus
            self.forwardingAllowed = forwardingAllowed
            self.hasVPNIPv6 = hasVPNIPv6
        }

        public init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            vpnStatus = try container.decodeIfPresent(String.self, forKey: .vpnStatus) ?? "disconnected"
            forwardingAllowed = try container.decodeIfPresent(Bool.self, forKey: .forwardingAllowed) ?? false
            hasVPNIPv6 = try container.decodeIfPresent(Bool.self, forKey: .hasVPNIPv6) ?? false
        }
    }

    public static func saveRuntimeState(_ state: RuntimeState) {
        ensureDirectories()
        guard let url = runtimeStateURL else { return }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(state) else { return }
        try? data.write(to: url, options: .atomic)
    }

    public static func loadRuntimeState() -> RuntimeState {
        guard let url = runtimeStateURL, let data = try? Data(contentsOf: url),
              let state = try? JSONDecoder().decode(RuntimeState.self, from: data) else {
            return RuntimeState()
        }
        return state
    }

    /// Whether macOS actually routes SemiProxy through the VPN, as SemiProxy
    /// last observed it. A per-app VPN rule can stop matching SemiProxy
    /// (nesessionmanager caches app identities until it restarts); listed
    /// sites then leave through the regular network.
    public struct ProxyHealth: Codable, Equatable {
        public var tunnelBypassed: Bool
        public var checkedAt: Date

        public init(tunnelBypassed: Bool, checkedAt: Date = Date()) {
            self.tunnelBypassed = tunnelBypassed
            self.checkedAt = checkedAt
        }
    }

    public static let proxyHealthFile = "proxy_health.json"
    /// Posted (distributed) by SemiProxy when ProxyHealth changes.
    public static let proxyHealthDidChangeNotification = Notification.Name("com.semivpn.app.proxyHealthDidChange")

    public static var proxyHealthURL: URL? {
        containerURL?.appendingPathComponent(proxyHealthFile)
    }

    public static func saveProxyHealth(_ health: ProxyHealth) {
        ensureDirectories()
        guard let url = proxyHealthURL else { return }
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(health) else { return }
        try? data.write(to: url, options: .atomic)
    }

    /// No current observation (the VPN is not connected).
    public static func clearProxyHealth() {
        guard let url = proxyHealthURL else { return }
        try? FileManager.default.removeItem(at: url)
    }

    public static func loadProxyHealth() -> ProxyHealth? {
        guard let url = proxyHealthURL, let data = try? Data(contentsOf: url) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(ProxyHealth.self, from: data)
    }

    public static func ensureDirectories() {
        guard let profilesURL else { return }
        try? FileManager.default.createDirectory(at: profilesURL, withIntermediateDirectories: true)
    }

    public enum RoutingMode: String, Codable, CaseIterable, Identifiable {
        case allApps = "all-apps"
        case selectedAppsOnly = "selected-apps-only"
        case selectedAppsAndBrowser = "selected-apps-and-browser"
        case browserOnly = "browser-only"

        public var id: String { rawValue }

        public var title: String {
            switch self {
            case .allApps: return "All apps"
            case .selectedAppsOnly: return "Selected apps only"
            case .selectedAppsAndBrowser: return "Selected apps + browser"
            case .browserOnly: return "Browser only"
            }
        }

        public var detail: String {
            switch self {
            case .allApps:
                return "Every application uses the VPN while connected."
            case .selectedAppsOnly:
                return "Only the applications you select use the VPN."
            case .selectedAppsAndBrowser:
                return "Selected applications and listed Chrome domains use the VPN."
            case .browserOnly:
                return "Only listed Chrome domains use the VPN; other apps stay direct."
            }
        }

        public var icon: String {
            switch self {
            case .allApps: return "globe.americas.fill"
            case .selectedAppsOnly: return "app.badge.checkmark.fill"
            case .selectedAppsAndBrowser: return "app.badge.checkmark"
            case .browserOnly: return "globe.badge.chevron.backward"
            }
        }

        public var usesFullTunnel: Bool { self == .allApps }
        public var includesBrowser: Bool {
            self == .selectedAppsAndBrowser || self == .browserOnly
        }
        public var requiresSelectedApps: Bool {
            self == .selectedAppsOnly || self == .selectedAppsAndBrowser
        }
    }

    /// The tunnel configuration selected by the app.
    public struct Selection: Codable, Equatable {
        public var profileFileName: String
        /// Bundle/signing identifiers of the apps routed through the tunnel.
        /// Empty means all apps in All apps mode, or only the SemiVPN browser
        /// proxy helper in Browser only mode.
        public var appIdentifiers: [String]
        /// The single user-facing routing choice. The legacy booleans remain
        /// encoded so older provider configurations and saved selections can
        /// still be read during migration.
        public var routingMode: RoutingMode
        public var fullTunnel: Bool
        /// Enables the local Chrome domain proxy independently of the app
        /// routing policy. In selected-app mode, VPNManager adds the
        /// SemiVPN host app as a helper rule so Chrome itself does not need
        /// to be selected.
        public var domainRouting: Bool
        /// Display entries for the apps added via the picker, so the list
        /// survives app relaunches.
        public var appEntries: [AppEntry]
        /// Tracks whether the enabled-app list has been migrated from the
        /// pre-four-mode selection format.
        public var appSelectionVersion: Int

        public init(profileFileName: String, appIdentifiers: [String], fullTunnel: Bool,
                    appEntries: [AppEntry] = [], domainRouting: Bool = false) {
            self.profileFileName = profileFileName
            self.appIdentifiers = appIdentifiers
            self.routingMode = Self.inferRoutingMode(
                fullTunnel: fullTunnel,
                domainRouting: domainRouting,
                appIdentifiers: appIdentifiers
            )
            self.fullTunnel = routingMode.usesFullTunnel
            self.appEntries = appEntries
            self.domainRouting = routingMode.includesBrowser
            self.appSelectionVersion = 1
        }

        public init(profileFileName: String, appIdentifiers: [String], routingMode: RoutingMode,
                    appEntries: [AppEntry] = []) {
            self.profileFileName = profileFileName
            self.appIdentifiers = appIdentifiers
            self.routingMode = routingMode
            self.fullTunnel = routingMode.usesFullTunnel
            self.appEntries = appEntries
            self.domainRouting = routingMode.includesBrowser
            self.appSelectionVersion = 1
        }

        public init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            profileFileName = try container.decode(String.self, forKey: .profileFileName)
            appIdentifiers = try container.decodeIfPresent([String].self, forKey: .appIdentifiers) ?? []
            appEntries = try container.decodeIfPresent([AppEntry].self, forKey: .appEntries) ?? []
            appSelectionVersion = try container.decodeIfPresent(Int.self, forKey: .appSelectionVersion) ?? 0
            let legacyFullTunnel = try container.decodeIfPresent(Bool.self, forKey: .fullTunnel) ?? true
            let legacyDomainRouting = try container.decodeIfPresent(Bool.self, forKey: .domainRouting) ?? false
            let savedMode = try container.decodeIfPresent(RoutingMode.self, forKey: .routingMode)
            routingMode = savedMode ?? Self.inferRoutingMode(
                fullTunnel: legacyFullTunnel,
                domainRouting: legacyDomainRouting,
                appIdentifiers: appIdentifiers
            )
            fullTunnel = routingMode.usesFullTunnel
            domainRouting = routingMode.includesBrowser
        }

        public var profileName: String {
            get { profileFileName }
            set { profileFileName = newValue }
        }
        public var apps: [String] {
            get { appIdentifiers }
            set { appIdentifiers = newValue }
        }

        public static func fromProviderConfiguration(_ config: [String: Any]) -> Selection? {
            guard let identifiers = config[SharedConfig.selectionKey] as? [String] else {
                return nil
            }
            if let rawMode = config[SharedConfig.routingModeKey] as? String,
               let mode = RoutingMode(rawValue: rawMode) {
                return Selection(profileFileName: "", appIdentifiers: identifiers, routingMode: mode)
            }
            return Selection(profileFileName: "", appIdentifiers: identifiers,
                             fullTunnel: config[SharedConfig.fullTunnelKey] as? Bool ?? true,
                             domainRouting: config[SharedConfig.domainRoutingKey] as? Bool ?? false)
        }

        private static func inferRoutingMode(fullTunnel: Bool, domainRouting: Bool,
                                             appIdentifiers: [String]) -> RoutingMode {
            if fullTunnel { return .allApps }
            if domainRouting {
                return appIdentifiers.isEmpty ? .browserOnly : .selectedAppsAndBrowser
            }
            return .selectedAppsOnly
        }
    }

    public static func saveSelection(_ selection: Selection) {
        ensureDirectories()
        guard let url = selectionURL else { return }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? encoder.encode(selection) {
            try? data.write(to: url, options: .atomic)
        }
    }

    public static func loadSelection() -> Selection? {
        guard let url = selectionURL, let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(Selection.self, from: data)
    }

    // MARK: - Applied routing

    /// What the VPN configuration was last started with (or, where macOS
    /// applies app rules at once, updated to). The user can change the
    /// selection while connected; a new profile or route applies only when
    /// the tunnel starts again, so until the reconnect the browser proxy
    /// keeps following the running tunnel, and the app shows what is
    /// pending.
    public struct AppliedRouting: Codable, Equatable {
        public var profileName: String
        public var routingMode: RoutingMode
        /// The switched-on apps, sorted; empty when the mode uses no apps.
        public var appIdentifiers: [String]

        public init(profileName: String, routingMode: RoutingMode, appIdentifiers: [String]) {
            self.profileName = profileName
            self.routingMode = routingMode
            self.appIdentifiers = routingMode.requiresSelectedApps ? Array(Set(appIdentifiers)).sorted() : []
        }

        public init(selection: Selection) {
            self.init(profileName: selection.profileName, routingMode: selection.routingMode,
                      appIdentifiers: selection.appIdentifiers)
        }
    }

    public static let appliedRoutingFile = "applied_routing.json"

    public static var appliedRoutingURL: URL? {
        containerURL?.appendingPathComponent(appliedRoutingFile)
    }

    /// Records what the tunnel was started with.
    public static func saveAppliedRouting(_ routing: AppliedRouting?) {
        ensureDirectories()
        guard let url = appliedRoutingURL else { return }
        guard let routing else {
            try? FileManager.default.removeItem(at: url)
            return
        }
        if let data = try? JSONEncoder().encode(routing) {
            try? data.write(to: url, options: .atomic)
        }
    }

    public static func loadAppliedRouting() -> AppliedRouting? {
        guard let url = appliedRoutingURL, let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(AppliedRouting.self, from: data)
    }

    /// The routing mode in effect: the running tunnel's while it runs,
    /// otherwise the selected one (used at the next connect).
    public static func effectiveRoutingMode(tunnelRunning: Bool) -> RoutingMode? {
        if tunnelRunning, let applied = loadAppliedRouting() {
            return applied.routingMode
        }
        return loadSelection()?.routingMode
    }

    // MARK: - Domain routing

    public struct DomainConfiguration: Codable, Equatable {
        public var domains: [String]
        /// Domains whose rule also covers every subdomain. Rules not in this
        /// list cover only the exact hostname and its www variant.
        /// A missing field is treated as all domains for compatibility with
        /// configurations written before exact-host rules were supported.
        public var subdomainDomains: [String]
        /// Domains that remain in the user's list but are temporarily bypassed.
        /// A missing field is treated as an empty set for compatibility with
        /// configurations written by earlier builds.
        public var inactiveDomains: [String]
        /// Fail closed: while the VPN is disconnected, listed (active)
        /// domains are blocked instead of connecting directly. Off by
        /// default, which keeps sites usable when the VPN drops.
        public var blockWhenDisconnected: Bool
        public var revision: Int
        public var updatedAt: Date

        public init(domains: [String] = [], inactiveDomains: [String] = [], subdomainDomains: [String]? = nil,
                    blockWhenDisconnected: Bool = false, revision: Int = 0, updatedAt: Date = .distantPast) {
            self.domains = domains
            self.subdomainDomains = (subdomainDomains ?? domains).filter { domains.contains($0) }
            self.inactiveDomains = inactiveDomains.filter { domains.contains($0) }
            self.blockWhenDisconnected = blockWhenDisconnected
            self.revision = revision
            self.updatedAt = updatedAt
        }

        private enum CodingKeys: String, CodingKey {
            case domains
            case subdomainDomains
            case inactiveDomains
            case blockWhenDisconnected
            case revision
            case updatedAt
        }

        public init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            let domains = try container.decodeIfPresent([String].self, forKey: .domains) ?? []
            self.domains = domains
            let subdomainDomains = try container.decodeIfPresent([String].self, forKey: .subdomainDomains) ?? domains
            self.subdomainDomains = subdomainDomains.filter { domains.contains($0) }
            let inactiveDomains = try container.decodeIfPresent([String].self, forKey: .inactiveDomains) ?? []
            self.inactiveDomains = inactiveDomains.filter { domains.contains($0) }
            self.blockWhenDisconnected = try container.decodeIfPresent(Bool.self, forKey: .blockWhenDisconnected) ?? false
            self.revision = try container.decodeIfPresent(Int.self, forKey: .revision) ?? 0
            self.updatedAt = try container.decodeIfPresent(Date.self, forKey: .updatedAt) ?? .distantPast
        }

        public var activeDomains: [String] {
            domains.filter { !inactiveDomains.contains($0) }
        }

        public var activeSubdomainDomains: [String] {
            subdomainDomains.filter { !inactiveDomains.contains($0) }
        }
    }

    public enum DomainError: LocalizedError {
        case invalidDomain
        case domainNotFound

        public var errorDescription: String? {
            switch self {
            case .invalidDomain:
                return "Enter a hostname such as example.com. A pasted URL is reduced to its hostname; ports and wildcards are not accepted."
            case .domainNotFound:
                return "That domain is not in the domain list."
            }
        }
    }

    private static let domainsLock = NSLock()
    private static var domainsLockFD: Int32 = -1

    /// Serializes domain-list read-modify-write cycles within this process
    /// and across processes (the app and SemiProxy both edit the list).
    private static func lockDomains() {
        domainsLock.lock()
        ensureDirectories()
        if let url = containerURL?.appendingPathComponent("domains.lock") {
            domainsLockFD = open(url.path, O_CREAT | O_RDWR, 0o600)
            if domainsLockFD >= 0 {
                flock(domainsLockFD, LOCK_EX)
            }
        }
    }

    private static func unlockDomains() {
        if domainsLockFD >= 0 {
            flock(domainsLockFD, LOCK_UN)
            close(domainsLockFD)
            domainsLockFD = -1
        }
        domainsLock.unlock()
    }

    public static func loadDomainConfiguration() -> DomainConfiguration {
        lockDomains()
        defer { unlockDomains() }
        return readDomainConfiguration()
    }

    public static func loadDomains() -> [String] {
        loadDomainConfiguration().domains
    }

    public static func loadActiveDomains() -> [String] {
        loadDomainConfiguration().activeDomains
    }

    public static func loadSubdomainDomains() -> [String] {
        loadDomainConfiguration().subdomainDomains
    }

    public static func loadActiveSubdomainDomains() -> [String] {
        loadDomainConfiguration().activeSubdomainDomains
    }

    @discardableResult
    public static func addDomain(_ rawValue: String, includeSubdomains: Bool = true) throws -> DomainConfiguration {
        guard let domain = routingDomain(rawValue) else { throw DomainError.invalidDomain }
        lockDomains()
        defer { unlockDomains() }

        var configuration = readDomainConfiguration()
        let hasDomain = configuration.domains.contains(domain)
        let needsSubdomainUpdate = hasDomain && includeSubdomains && !configuration.subdomainDomains.contains(domain)
        if !hasDomain || needsSubdomainUpdate {
            if !hasDomain {
                configuration.domains.append(domain)
                configuration.domains.sort()
                configuration.inactiveDomains.removeAll { $0 == domain }
            }
            if includeSubdomains && !configuration.subdomainDomains.contains(domain) {
                configuration.subdomainDomains.append(domain)
                configuration.subdomainDomains.sort()
            }
            configuration.revision += 1
            configuration.updatedAt = Date()
            writeDomainConfiguration(configuration)
        }
        return configuration
    }

    @discardableResult
    public static func removeDomain(_ rawValue: String) throws -> DomainConfiguration {
        guard let normalized = normalizeDomain(rawValue) else { throw DomainError.invalidDomain }
        lockDomains()
        defer { unlockDomains() }

        var configuration = readDomainConfiguration()
        let domain = configuration.domains.contains(normalized)
            ? normalized
            : (routingDomain(normalized) ?? normalized)
        let hadDomain = configuration.domains.contains(domain)
        configuration.domains.removeAll(where: { $0 == domain })
        configuration.subdomainDomains.removeAll(where: { $0 == domain })
        configuration.inactiveDomains.removeAll(where: { $0 == domain })
        if hadDomain {
            configuration.revision += 1
            configuration.updatedAt = Date()
            writeDomainConfiguration(configuration)
        }
        return configuration
    }

    @discardableResult
    public static func setDomainEnabled(_ rawValue: String, enabled: Bool) throws -> DomainConfiguration {
        guard let normalized = normalizeDomain(rawValue) else { throw DomainError.invalidDomain }
        lockDomains()
        defer { unlockDomains() }

        var configuration = readDomainConfiguration()
        let domain = configuration.domains.contains(normalized)
            ? normalized
            : (routingDomain(normalized) ?? normalized)
        guard configuration.domains.contains(domain) else { throw DomainError.domainNotFound }

        let wasEnabled = !configuration.inactiveDomains.contains(domain)
        guard wasEnabled != enabled else { return configuration }

        if enabled {
            configuration.inactiveDomains.removeAll { $0 == domain }
        } else if !configuration.inactiveDomains.contains(domain) {
            configuration.inactiveDomains.append(domain)
            configuration.inactiveDomains.sort()
        }
        configuration.revision += 1
        configuration.updatedAt = Date()
        writeDomainConfiguration(configuration)
        return configuration
    }

    /// A website rule, for changing several at once (an import).
    public struct DomainRule: Equatable {
        public var domain: String
        public var includeSubdomains: Bool
        public var enabled: Bool

        public init(domain: String, includeSubdomains: Bool, enabled: Bool = true) {
            self.domain = domain
            self.includeSubdomains = includeSubdomains
            self.enabled = enabled
        }
    }

    /// Adds several rules in one write. Domains already in the list keep
    /// their settings. Returns the configuration and the domains added.
    @discardableResult
    public static func addDomains(_ rules: [DomainRule]) -> (configuration: DomainConfiguration, added: [String]) {
        lockDomains()
        defer { unlockDomains() }
        var configuration = readDomainConfiguration()
        var known = Set(configuration.domains)
        var added: [String] = []
        for rule in rules {
            guard let domain = routingDomain(rule.domain), !known.contains(domain) else { continue }
            known.insert(domain)
            added.append(domain)
            configuration.domains.append(domain)
            if rule.includeSubdomains { configuration.subdomainDomains.append(domain) }
            if !rule.enabled { configuration.inactiveDomains.append(domain) }
        }
        guard !added.isEmpty else { return (configuration, []) }
        configuration.domains.sort()
        configuration.subdomainDomains.sort()
        configuration.inactiveDomains.sort()
        configuration.revision += 1
        configuration.updatedAt = Date()
        writeDomainConfiguration(configuration)
        return (configuration, added)
    }

    /// Removes several domains in one write.
    @discardableResult
    public static func removeDomains(_ domains: [String]) -> DomainConfiguration {
        lockDomains()
        defer { unlockDomains() }
        var configuration = readDomainConfiguration()
        let removed = Set(domains)
        guard configuration.domains.contains(where: removed.contains) else { return configuration }
        configuration.domains.removeAll(where: removed.contains)
        configuration.subdomainDomains.removeAll(where: removed.contains)
        configuration.inactiveDomains.removeAll(where: removed.contains)
        configuration.revision += 1
        configuration.updatedAt = Date()
        writeDomainConfiguration(configuration)
        return configuration
    }

    /// Switches several domains on or off in one write.
    @discardableResult
    public static func setDomainsEnabled(_ domains: [String], enabled: Bool) -> DomainConfiguration {
        lockDomains()
        defer { unlockDomains() }
        var configuration = readDomainConfiguration()
        let targets = Set(domains).intersection(configuration.domains)
        var inactive = Set(configuration.inactiveDomains)
        if enabled {
            inactive.subtract(targets)
        } else {
            inactive.formUnion(targets)
        }
        guard inactive != Set(configuration.inactiveDomains) else { return configuration }
        configuration.inactiveDomains = inactive.sorted()
        configuration.revision += 1
        configuration.updatedAt = Date()
        writeDomainConfiguration(configuration)
        return configuration
    }

    @discardableResult
    public static func setBlockWhenDisconnected(_ enabled: Bool) -> DomainConfiguration {
        lockDomains()
        defer { unlockDomains() }
        var configuration = readDomainConfiguration()
        guard configuration.blockWhenDisconnected != enabled else { return configuration }
        configuration.blockWhenDisconnected = enabled
        configuration.revision += 1
        configuration.updatedAt = Date()
        writeDomainConfiguration(configuration)
        return configuration
    }

    /// Canonicalizes a user-entered hostname for storage and matching.
    /// `https://example.com/path` and `example.com` intentionally do not
    /// become different routing entries; only hostnames are stored.
    public static func normalizeDomain(_ rawValue: String) -> String? {
        var value = rawValue.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !value.isEmpty else { return nil }
        if value.contains("://") {
            guard let host = URL(string: value)?.host else { return nil }
            value = host
        } else if let host = URL(string: "http://" + value)?.host {
            value = host
        } else {
            value = value.split(separator: "/", maxSplits: 1).first.map(String.init) ?? value
        }
        value = value.trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !value.isEmpty, !value.contains(":"), !value.hasPrefix("*.") else { return nil }
        let labels = value.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, labels.allSatisfy({ label in
            !label.isEmpty && label.count <= 63 &&
            label.first != "-" && label.last != "-" &&
            label.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" }
        }) else { return nil }
        return value
    }

    /// Uses the registrable-looking hostname without a leading `www.` as the
    /// rule key. Exact-host rules still match both this key and its www form.
    /// This deliberately does not attempt public-suffix parsing; users may
    /// add a deeper hostname when that is the scope they intend.
    public static func routingDomain(_ rawValue: String) -> String? {
        guard let domain = normalizeDomain(rawValue) else { return nil }
        if domain.hasPrefix("www.") {
            return String(domain.dropFirst(4))
        }
        return domain
    }

    /// Returns true for exact domains, their www variants, and optionally all
    /// subdomains, while keeping lookalikes such as `notexample.com` out.
    public static func domainMatches(host rawHost: String, domains: [String] = loadDomains(), subdomainDomains: [String]? = nil) -> Bool {
        let host = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        guard !host.isEmpty else { return false }
        let wildcardDomains = Set(subdomainDomains ?? domains)
        return domains.contains { domain in
            host == domain || host == "www." + domain ||
                (wildcardDomains.contains(domain) && host.hasSuffix("." + domain))
        }
    }

    private static func readDomainConfiguration() -> DomainConfiguration {
        guard let url = domainsURL, let data = try? Data(contentsOf: url) else {
            return DomainConfiguration()
        }
        if let configuration = try? JSONDecoder().decode(DomainConfiguration.self, from: data) {
            return configuration
        }
        // Be tolerant of an early development build that wrote a plain array.
        if let domains = try? JSONDecoder().decode([String].self, from: data) {
            return DomainConfiguration(domains: domains.compactMap(normalizeDomain), revision: 1, updatedAt: Date())
        }
        return DomainConfiguration()
    }

    private static func writeDomainConfiguration(_ configuration: DomainConfiguration) {
        ensureDirectories()
        guard let url = domainsURL else { return }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(configuration) else { return }
        try? data.write(to: url, options: .atomic)
        DispatchQueue.main.async {
            NotificationCenter.default.post(
                name: domainConfigurationDidChangeNotification,
                object: nil
            )
            DistributedNotificationCenter.default().postNotificationName(
                NSNotification.Name("com.semivpn.app.domainConfigurationDidChange"),
                object: nil,
                userInfo: nil,
                deliverImmediately: true
            )
        }
    }

    public static func saveProfile(_ text: String, name: String) -> Bool {
        // Profiles contain private keys and credentials: the keychain is
        // the primary store. Files are only a fallback for unsigned
        // development builds where the keychain is unavailable, and legacy
        // file profiles migrate into the keychain on first read.
        if ProfileKeychain.save(text, account: name) {
            ProfileKeychain.removeLegacyFile(name: name)
            return true
        }
        return saveProfileFile(text, name: name)
    }

    public static func loadProfile(name: String) -> String? {
        if let text = ProfileKeychain.load(account: name) {
            return text
        }
        // Legacy file profile: migrate into the keychain.
        guard let url = profilesURL?.appendingPathComponent(name),
              let text = try? String(contentsOf: url, encoding: .utf8) else {
            return nil
        }
        if ProfileKeychain.save(text, account: name) {
            ProfileKeychain.removeLegacyFile(name: name)
        }
        return text
    }

    public static func profileNames() -> [String] {
        var names = Set(ProfileKeychain.accounts())
        if let url = profilesURL,
           let files = try? FileManager.default.contentsOfDirectory(atPath: url.path) {
            names.formUnion(files.filter { $0.hasSuffix(".ovpn") })
        }
        return names.sorted()
    }

    public static func deleteProfile(name: String) {
        ProfileKeychain.delete(account: name)
        ProfileKeychain.removeLegacyFile(name: name)
        CredentialStore.delete(profile: name)
    }

    private static func saveProfileFile(_ text: String, name: String) -> Bool {
        ensureDirectories()
        guard let url = profilesURL?.appendingPathComponent(name) else { return false }
        do {
            try text.write(to: url, atomically: true, encoding: .utf8)
            return true
        } catch {
            return false
        }
    }
}

/// Generic-password keychain storage for profile blobs. Only the app
/// reads/writes profiles; the extensions receive the selected profile text
/// through the provider configuration at tunnel start.
enum ProfileKeychain {
    static let service = "com.semivpn.profiles"

    private static func baseQuery(account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    static func save(_ text: String, account: String) -> Bool {
        let data = Data(text.utf8)
        var query = baseQuery(account: account)
        SecItemDelete(query as CFDictionary)
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        return SecItemAdd(query as CFDictionary, nil) == errSecSuccess
    }

    static func load(account: String) -> String? {
        var query = baseQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func accounts() -> [String] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecUseDataProtectionKeychain as String: true,
        ]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let items = result as? [[String: Any]] else {
            return []
        }
        return items.compactMap { $0[kSecAttrAccount as String] as? String }
    }

    static func delete(account: String) {
        SecItemDelete(baseQuery(account: account) as CFDictionary)
    }

    static func removeLegacyFile(name: String) {
        guard let url = SharedConfig.profilesURL?.appendingPathComponent(name) else { return }
        try? FileManager.default.removeItem(at: url)
    }
}

/// An application or signed executable added to the per-app routing list.
public struct AppEntry: Identifiable, Codable, Hashable {
    public var id: String { bundleIdentifier ?? path }
    public var name: String
    public var bundleIdentifier: String?
    public var signingIdentifier: String
    public var path: String
    /// The macOS code-signing designated requirement used by NEAppRule.
    /// Optional for backwards compatibility with older selection files.
    public var designatedRequirement: String?

    public init(name: String, bundleIdentifier: String?, signingIdentifier: String, path: String,
                designatedRequirement: String? = nil) {
        self.name = name
        self.bundleIdentifier = bundleIdentifier
        self.signingIdentifier = signingIdentifier
        self.path = path
        self.designatedRequirement = designatedRequirement
    }

    /// Older selections can also refer to app bundles by signing identifier.
    /// Executables use their path so two copies can be selected independently.
    public var selectionIdentifiers: Set<String> {
        guard let bundleIdentifier else { return [path] }
        return [bundleIdentifier, signingIdentifier]
    }
}

import Foundation
import SwiftSignalKit
import TelegramCore
import GGCore
import GGHooks
import GGNickBadgeSlot

enum GGNickBadgeSettings {
    static let isEnabled = GGSetting<Bool>("nickBadge.isEnabled", default: true)
    /// URL of your Kawasakigram badge bot server (e.g. https://your-bot.onrender.com/).
    static let serverURL = GGSetting<String>("nickBadge.serverURL", default: "")

    static func declare() {
        let _ = GGNickBadgeSettings.isEnabled
        let _ = GGNickBadgeSettings.serverURL
    }
}

final class GGNickBadgeService {
    static let shared = GGNickBadgeService()

    /// Default Kawasakigram badges table hosted on GitHub (works out of the box).
    static let defaultBaseURL = "https://raw.githubusercontent.com/blackcago/ghostgram/main/"

    static var baseURL: String {
        let custom = GGNickBadgeSettings.serverURL.value.trimmingCharacters(in: .whitespacesAndNewlines)
        var url = custom.isEmpty ? GGNickBadgeService.defaultBaseURL : custom
        if !url.lowercased().hasPrefix("http://") && !url.lowercased().hasPrefix("https://") {
            url = "https://" + url
        }
        if !url.hasSuffix("/") {
            url += "/"
        }
        return url
    }

    static let syncInterval: Double = 2.0 * 60.0
    static let purchaseWindow: Double = 30.0 * 60.0
    static let purchaseRecheckDelay: Double = 45.0
    static let defaultBot = ""
    private static let maxTableBytes = 8 * 1024 * 1024

    private struct CacheFile: Codable {
        let version: Int
        let etag: String?
        let body: Data
    }

    private let queue = Queue(name: "org.ghostgram.nickBadge", qos: .utility)
    private let lock = GGProfileExportLock()
    private var table = GGNickBadgeTable.empty

    private var etag: String?
    private var didLoadCache = false
    private let syncDisposable = MetaDisposable()

    private var enabledDisposable: Disposable?
    private var serverURLDisposable: Disposable?
    private var purchaseUntil: Double = 0.0
    private var recheckGeneration = 0
    private var cachedServerConfig: (config: GGNickBadgeServerConfig, time: Double)?
    private let changesPipe = ValuePipe<Void>()

    private init() {
    }

    private var cacheURL: URL? {
        return GGProfileExportPaths.cachesDirectory("nickBadge")?.appendingPathComponent("kawasakigram_table.json")
    }

    // MARK: - Reading

    func badge(forUserId userId: Int64) -> GGNickBadge? {
        return self.lock.withLock {
            return self.table.badges["u:\(userId)"] ?? self.table.badges["\(userId)"]
        }
    }

    /// Supports accounts (CloudUser), channels/supergroups (CloudChannel), and groups (CloudGroup).
    func badge(for peerId: EnginePeer.Id) -> GGNickBadge? {
        let rawId = peerId.id._internalGetInt64Value()
        let prefix: String
        switch peerId.namespace {
        case Namespaces.Peer.CloudUser:
            prefix = "u:"
        case Namespaces.Peer.CloudChannel:
            prefix = "c:"
        case Namespaces.Peer.CloudGroup:
            prefix = "g:"
        default:
            return nil
        }
        return self.lock.withLock {
            return self.table.badges["\(prefix)\(rawId)"] ?? self.table.badges["\(rawId)"]
        }
    }

    // MARK: - Lifecycle

    func start() {
        assert(Thread.isMainThread)
        GGNickBadgeImages.shared.onPictureLoaded = {
            GGNickBadgeService.shared.badgesDidChange()
        }
        GGForegroundTaskScheduler.shared.register(id: "nickBadge.sync", minimumInterval: GGNickBadgeService.syncInterval, delay: 2.0, task: { done in
            return GGNickBadgeService.shared.sync(completion: done)
        })
        var previous: Bool?
        self.enabledDisposable = (GGNickBadgeSettings.isEnabled.signal
        |> deliverOnMainQueue).start(next: { [weak self] enabled in
            guard let self = self else {
                return
            }
            let wasEnabled = previous
            previous = enabled
            GGNickBadgeSlot.isActive = enabled
            if enabled {
                self.loadCache()
                if wasEnabled == false {
                    let _ = self.sync(completion: {})
                }
            } else if wasEnabled == true {
                self.dropTable()
            }
        })
        var previousURL: String?
        self.serverURLDisposable = (GGNickBadgeSettings.serverURL.signal
        |> deliverOnMainQueue).start(next: { [weak self] url in
            guard let self = self else {
                return
            }
            if previousURL != nil && previousURL != url {
                self.forceRefresh()
            }
            previousURL = url
        })
    }

    func forceRefresh() {
        self.queue.async {
            self.etag = nil
        }
        let _ = self.sync(completion: {})
    }

    func noteWentToBot() {
        assert(Thread.isMainThread)
        self.purchaseUntil = CFAbsoluteTimeGetCurrent() + GGNickBadgeService.purchaseWindow
    }

    func applicationDidBecomeActive() {
        guard GGNickBadgeSettings.isEnabled.value else {
            return
        }
        if CFAbsoluteTimeGetCurrent() < self.purchaseUntil {
            self.recheckGeneration += 1
            let generation = self.recheckGeneration
            let _ = self.sync(completion: {})
            Queue.mainQueue().after(GGNickBadgeService.purchaseRecheckDelay, { [weak self] in
                guard let self = self, self.recheckGeneration == generation else {
                    return
                }
                let _ = self.sync(completion: {})
            })
        }
    }

    func applicationWillResignActive() {
        self.recheckGeneration += 1
    }

    // MARK: - Cache

    private func loadCache() {
        self.queue.async {
            if self.didLoadCache {
                return
            }
            self.didLoadCache = true
            guard let url = self.cacheURL, let data = try? Data(contentsOf: url), let file = try? JSONDecoder().decode(CacheFile.self, from: data), file.version == 1 else {
                return
            }
            guard let table = GGNickBadgeParser.parse(file.body) else {
                return
            }
            self.etag = file.etag
            self.install(table)
        }
    }

    private func saveCache(body: Data, etag: String?) {
        guard let url = self.cacheURL else {
            return
        }
        GGProfileExportPaths.ensureDirectory(url.deletingLastPathComponent(), excludeFromBackup: true)
        if let data = try? JSONEncoder().encode(CacheFile(version: 1, etag: etag, body: body)) {
            try? data.write(to: url, options: .atomic)
        }
    }

    private func dropTable() {
        self.syncDisposable.set(nil)
        GGNickBadgeImages.shared.cancelAll()
        self.lock.withLock {
            self.table = .empty
        }
        self.queue.async {
            self.didLoadCache = false
        }
        self.badgesDidChange()
    }

    // MARK: - Sync

    func sync(completion: @escaping () -> Void) -> Disposable {
        let base = GGNickBadgeService.baseURL
        guard GGNickBadgeSettings.isEnabled.value, !base.isEmpty, let url = URL(string: base + "v1/tg/badges") else {
            completion()
            return EmptyDisposable
        }
        let disposable = MetaDisposable()
        self.queue.async { [self] in
            let request = GGNetworkRequest(url: url, etag: self.etag, signingKeys: [], maxBytes: GGNickBadgeService.maxTableBytes)
            let fetch = (GGNetwork.shared.fetch(request)
            |> deliverOn(self.queue)).start(next: { [weak self] response in
                if let self = self, !response.notModified, let body = response.data {
                    self.receive(body: body, etag: response.etag)
                }
            }, error: { error in
                GGLog.info("nickBadge", "table sync failed: \(error)")
                completion()
            }, completed: {
                completion()
            })
            disposable.set(fetch)
            self.syncDisposable.set(disposable)
        }
        return disposable
    }

    private func receive(body: Data, etag: String?) {
        guard let table = GGNickBadgeParser.parse(body) else {
            GGLog.warning("nickBadge", "badge table JSON invalid")
            return
        }
        let current = self.lock.withLock { self.table }
        if table.timestamp > 0 && table.timestamp < current.timestamp {
            return
        }
        self.etag = etag
        self.saveCache(body: body, etag: etag)
        self.install(table)
    }

    private func install(_ table: GGNickBadgeTable) {
        guard GGNickBadgeSettings.isEnabled.value else {
            return
        }
        self.lock.withLock {
            self.table = table
        }
        var imageIds = Set<String>()
        for (_, badge) in table.badges {
            if let imageId = badge.imageId {
                imageIds.insert(imageId)
            }
        }
        GGNickBadgeImages.shared.retain(only: imageIds)
        Queue.mainQueue().async {
            self.badgesDidChange()
        }
    }

    func badgesDidChange() {
        assert(Thread.isMainThread)
        GGNickBadgeSlot.refreshVisibleSlots()
        GGMessageDecorationHooks.redrawAll()
        self.changesPipe.putNext(Void())
    }

    var changes: Signal<Void, NoError> {
        return self.changesPipe.signal()
    }

    func serverConfig() -> Signal<GGNickBadgeServerConfig?, NoError> {
        return .single(nil)
    }

    var botUsername: String {
        return self.cachedServerConfig?.config.bot ?? GGNickBadgeService.defaultBot
    }
}

import Foundation
import Network
import Security
import CommonCrypto
import SwiftSignalKit
import Postbox
import TelegramCore
import AccountContext
import GGCore
import GGHooks
import GGSettingsUI

// Built-in local MTProto -> Telegram WebSocket proxy (inspired by Flowseal/tg-ws-proxy).
// Listens on 127.0.0.1:<ephemeral port> as a local MTProto proxy and forwards each DC
// connection directly over wss://kws{dc}.web.telegram.org/apiws (subprotocol "binary")
// without requiring any external VPS or system VPN.

public enum GGWsProxySettings {
    public static let enabled = GGSetting<Bool>("wsProxy.enabled", default: false)

    static func declare() {
        let _ = GGWsProxySettings.enabled
    }
}

private final class GGWsProxyStats {
    static let shared = GGWsProxyStats()
    private let lock = NSLock()
    private var port: UInt16 = 0
    private var tcpAccepted: Int = 0
    private var hsOk: Int = 0
    private var hsBad: Int = 0
    private var wsOk: Int = 0
    private var wsFail: Int = 0
    private var bytesUp: Int64 = 0
    private var bytesDown: Int64 = 0
    private var lastEvent: String = "выкл"

    func setPort(_ p: UInt16) {
        self.lock.lock(); self.port = p; self.lastEvent = p > 0 ? "слушает 127.0.0.1:\(p)" : "остановлен"; self.lock.unlock()
    }
    func noteTcp() { self.lock.lock(); self.tcpAccepted += 1; self.lock.unlock() }
    func noteHsOk(_ dc: Int) { self.lock.lock(); self.hsOk += 1; self.lastEvent = "HS OK DC\(dc)"; self.lock.unlock() }
    func noteHsBad(_ reason: String) { self.lock.lock(); self.hsBad += 1; self.lastEvent = "HS ERR: \(reason)"; self.lock.unlock() }
    func noteWsOk(_ host: String) { self.lock.lock(); self.wsOk += 1; self.lastEvent = "WS OK \(host)"; self.lock.unlock() }
    func noteWsFail(_ msg: String) { self.lock.lock(); self.wsFail += 1; self.lastEvent = "WS ERR: \(msg)"; self.lock.unlock() }
    func addUp(_ n: Int) { self.lock.lock(); self.bytesUp += Int64(n); self.lock.unlock() }
    func addDown(_ n: Int) { self.lock.lock(); self.bytesDown += Int64(n); self.lock.unlock() }

    func summary() -> String {
        self.lock.lock()
        let s = "p:\(self.port) tcp:\(self.tcpAccepted) hs:\(self.hsOk)/\(self.hsBad) ws:\(self.wsOk)/\(self.wsFail) ↑\(self.bytesUp/1024)K ↓\(self.bytesDown/1024)K | \(self.lastEvent)"
        self.lock.unlock()
        return s
    }
}

// MARK: - AES-256-CTR (Big-Endian 128-bit counter, matches MTProto obfuscated2)

private final class GGAesCtr {
    private var cryptor: CCCryptorRef?

    init?(key: Data, iv: Data) {
        guard key.count == kCCKeySizeAES256, iv.count == kCCBlockSizeAES128 else {
            return nil
        }
        var ref: CCCryptorRef?
        let status = key.withUnsafeBytes { keyBuf in
            iv.withUnsafeBytes { ivBuf in
                CCCryptorCreateWithMode(
                    CCOperation(kCCEncrypt),
                    CCMode(kCCModeCTR),
                    CCAlgorithm(kCCAlgorithmAES),
                    CCPadding(ccNoPadding),
                    ivBuf.baseAddress,
                    keyBuf.baseAddress,
                    kCCKeySizeAES256,
                    nil,
                    0,
                    0,
                    CCModeOptions(kCCModeOptionCTR_BE),
                    &ref
                )
            }
        }
        guard status == kCCSuccess, let created = ref else {
            return nil
        }
        self.cryptor = created
    }

    deinit {
        if let ref = self.cryptor {
            CCCryptorRelease(ref)
        }
    }

    func update(_ input: Data) -> Data {
        guard let ref = self.cryptor, !input.isEmpty else {
            return Data()
        }
        let outCapacity = input.count
        var output = Data(count: outCapacity)
        var outMoved: Int = 0
        let status = input.withUnsafeBytes { inBuf in
            output.withUnsafeMutableBytes { outBuf in
                CCCryptorUpdate(
                    ref,
                    inBuf.baseAddress,
                    outCapacity,
                    outBuf.baseAddress,
                    outCapacity,
                    &outMoved
                )
            }
        }
        if status != kCCSuccess {
            return Data()
        }
        if outMoved != output.count {
            output.count = outMoved
        }
        return output
    }
}

private func ggWsSha256(_ data: Data) -> Data {
    var digest = Data(count: Int(CC_SHA256_DIGEST_LENGTH))
    let _ = data.withUnsafeBytes { inBuf in
        digest.withUnsafeMutableBytes { outBuf in
            CC_SHA256(inBuf.baseAddress, CC_LONG(data.count), outBuf.bindMemory(to: UInt8.self).baseAddress)
        }
    }
    return digest
}

private func ggWsRandomBytes(_ count: Int) -> Data {
    var bytes = Data(count: count)
    let _ = bytes.withUnsafeMutableBytes { buf in
        if let base = buf.baseAddress {
            _ = SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
    }
    return bytes
}

// MARK: - MTProto Packet Splitter (1:1 port of Flowseal/tg-ws-proxy MsgSplitter)

private final class GGMtProtoMsgSplitter {
    enum Proto {
        case abridged
        case intermediate
    }

    private let proto: Proto
    private var cipherBuf = Data()
    private var plainBuf = Data()
    private var disabled = false

    init(protoTag: Data) {
        if protoTag == Data([0xef, 0xef, 0xef, 0xef]) {
            self.proto = .abridged
        } else {
            self.proto = .intermediate
        }
    }

    func split(cipher: Data, plain: Data) -> [Data] {
        guard !cipher.isEmpty else {
            return []
        }
        if self.disabled {
            return [cipher]
        }
        self.cipherBuf.append(cipher)
        self.plainBuf.append(plain)

        var parts: [Data] = []
        var offset = 0
        let bufLen = self.cipherBuf.count
        while offset < bufLen {
            guard let pktLen = self.nextPacketLen(offset: offset, avail: bufLen - offset) else {
                break
            }
            if pktLen <= 0 {
                parts.append(offset == 0 ? self.cipherBuf : self.cipherBuf.subdata(in: offset ..< bufLen))
                offset = bufLen
                self.disabled = true
                break
            }
            parts.append(self.cipherBuf.subdata(in: offset ..< (offset + pktLen)))
            offset += pktLen
        }
        if offset > 0 {
            self.cipherBuf.removeSubrange(0 ..< offset)
            self.plainBuf.removeSubrange(0 ..< offset)
        }
        return parts
    }

    private func nextPacketLen(offset: Int, avail: Int) -> Int? {
        guard avail > 0 else {
            return nil
        }
        switch self.proto {
        case .abridged:
            let first = self.plainBuf[offset]
            let headerLen: Int
            let payloadLen: Int
            if first == 0x7f || first == 0xff {
                if avail < 4 {
                    return nil
                }
                let b1 = Int(self.plainBuf[offset + 1])
                let b2 = Int(self.plainBuf[offset + 2])
                let b3 = Int(self.plainBuf[offset + 3])
                payloadLen = (b1 | (b2 << 8) | (b3 << 16)) * 4
                headerLen = 4
            } else {
                payloadLen = Int(first & 0x7f) * 4
                headerLen = 1
            }
            if payloadLen <= 0 || payloadLen > 16 * 1024 * 1024 {
                return 0
            }
            let total = headerLen + payloadLen
            return avail >= total ? total : nil
        case .intermediate:
            if avail < 4 {
                return nil
            }
            let b0 = UInt32(self.plainBuf[offset])
            let b1 = UInt32(self.plainBuf[offset + 1])
            let b2 = UInt32(self.plainBuf[offset + 2])
            let b3 = UInt32(self.plainBuf[offset + 3])
            let rawLen = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
            let payloadLen = Int(rawLen & 0x7fffffff)
            if payloadLen <= 0 || payloadLen > 16 * 1024 * 1024 {
                return 0
            }
            let total = 4 + payloadLen
            return avail >= total ? total : nil
        }
    }
}

// MARK: - Per-Connection TCP <-> WebSocket Bridge

private final class GGWsProxyConnection {
    private static let protoAbridged = Data([0xef, 0xef, 0xef, 0xef])
    private static let protoIntermediate = Data([0xee, 0xee, 0xee, 0xee])
    private static let protoSecure = Data([0xdd, 0xdd, 0xdd, 0xdd])
    private static let reservedStarts: Set<Data> = [
        Data([0x48, 0x45, 0x41, 0x44]),
        Data([0x50, 0x4f, 0x53, 0x54]),
        Data([0x47, 0x45, 0x54, 0x20]),
        Data([0xee, 0xee, 0xee, 0xee]),
        Data([0xdd, 0xdd, 0xdd, 0xdd]),
        Data([0x16, 0x03, 0x01, 0x02]),
        Data([0x4f, 0x50, 0x54, 0x49]),
    ]

    private let tcp: NWConnection
    private let secret: Data
    private let session: URLSession
    private let queue: DispatchQueue
    private var onClose: ((ObjectIdentifier) -> Void)?

    private var wsTask: URLSessionWebSocketTask?
    private var cltDec: GGAesCtr?
    private var cltEnc: GGAesCtr?
    private var tgEnc: GGAesCtr?
    private var tgDec: GGAesCtr?
    private var splitter: GGMtProtoMsgSplitter?
    private var closed = false
    private var handshakeBuffer = Data()

    init(tcp: NWConnection, secret: Data, session: URLSession, queue: DispatchQueue, onClose: @escaping (ObjectIdentifier) -> Void) {
        self.tcp = tcp
        self.secret = secret
        self.session = session
        self.queue = queue
        self.onClose = onClose
    }

    func start() {
        self.tcp.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                self?.readHandshake()
            case .failed, .cancelled:
                self?.close()
            default:
                break
            }
        }
        self.tcp.start(queue: self.queue)
    }

    func close() {
        if self.closed {
            return
        }
        self.closed = true
        self.wsTask?.cancel(with: .normalClosure, reason: nil)
        self.wsTask = nil
        self.tcp.stateUpdateHandler = nil
        self.tcp.cancel()
        let cb = self.onClose
        self.onClose = nil
        cb?(ObjectIdentifier(self))
    }

    private func readHandshake() {
        let needed = 64 - self.handshakeBuffer.count
        if needed <= 0 {
            self.handleHandshake(self.handshakeBuffer)
            return
        }
        self.tcp.receive(minimumIncompleteLength: 1, maximumLength: needed) { [weak self] content, _, isComplete, error in
            guard let self, !self.closed else {
                return
            }
            if let data = content, !data.isEmpty {
                self.handshakeBuffer.append(data)
                if self.handshakeBuffer.count >= 64 {
                    let hs = self.handshakeBuffer.prefix(64)
                    self.handleHandshake(Data(hs))
                    return
                }
            }
            if isComplete || error != nil {
                self.close()
                return
            }
            self.readHandshake()
        }
    }

    private func handleHandshake(_ handshake: Data) {
        guard handshake.count == 64 else {
            self.close()
            return
        }
        let decPrekey = handshake.subdata(in: 8 ..< 40)
        let decIv = handshake.subdata(in: 40 ..< 56)
        let decKey = ggWsSha256(decPrekey + self.secret)
        guard let cltDec = GGAesCtr(key: decKey, iv: decIv) else {
            self.close()
            return
        }
        let decrypted = cltDec.update(handshake)
        let protoTag = decrypted.subdata(in: 56 ..< 60)
        guard protoTag == GGWsProxyConnection.protoAbridged
            || protoTag == GGWsProxyConnection.protoIntermediate
            || protoTag == GGWsProxyConnection.protoSecure else {
            GGWsProxyStats.shared.noteHsBad("bad proto")
            self.close()
            return
        }

        let lo = UInt16(decrypted[60])
        let hi = UInt16(decrypted[61])
        let dcIdx = Int16(bitPattern: lo | (hi << 8))
        var dcId = abs(Int(dcIdx))
        let isMedia = dcIdx < 0
        if dcId == 203 {
            dcId = 2
        }
        guard (1 ... 5).contains(dcId) else {
            GGWsProxyStats.shared.noteHsBad("dc=\(dcIdx)")
            self.close()
            return
        }
        GGWsProxyStats.shared.noteHsOk(dcId)

        let rev = Data(handshake.subdata(in: 8 ..< 56).reversed())
        let encPrekey = rev.subdata(in: 0 ..< 32)
        let encIv = rev.subdata(in: 32 ..< 48)
        let encKey = ggWsSha256(encPrekey + self.secret)
        guard let cltEnc = GGAesCtr(key: encKey, iv: encIv) else {
            self.close()
            return
        }

        guard let (relayInit, tgEnc, tgDec) = GGWsProxyConnection.makeRelayInit(protoTag: protoTag, dcIdx: dcIdx) else {
            self.close()
            return
        }

        self.cltDec = cltDec
        self.cltEnc = cltEnc
        self.tgEnc = tgEnc
        self.tgDec = tgDec
        self.splitter = GGMtProtoMsgSplitter(protoTag: protoTag)

        let domains: [String] = isMedia
            ? ["kws\(dcId)-1.web.telegram.org", "kws\(dcId).web.telegram.org"]
            : ["kws\(dcId).web.telegram.org"]
        self.openWebSocket(domains: domains, index: 0, relayInit: relayInit)
    }

    private static func makeRelayInit(protoTag: Data, dcIdx: Int16) -> (Data, GGAesCtr, GGAesCtr)? {
        var rnd = Data()
        while true {
            rnd = ggWsRandomBytes(64)
            if rnd[0] == 0xef {
                continue
            }
            if GGWsProxyConnection.reservedStarts.contains(rnd.subdata(in: 0 ..< 4)) {
                continue
            }
            if rnd.subdata(in: 4 ..< 8) == Data([0, 0, 0, 0]) {
                continue
            }
            break
        }
        let encKey = rnd.subdata(in: 8 ..< 40)
        let encIv = rnd.subdata(in: 40 ..< 56)
        guard let tgEnc = GGAesCtr(key: encKey, iv: encIv) else {
            return nil
        }
        let rev = Data(rnd.subdata(in: 8 ..< 56).reversed())
        let decKey = rev.subdata(in: 0 ..< 32)
        let decIv = rev.subdata(in: 32 ..< 48)
        guard let tgDec = GGAesCtr(key: decKey, iv: decIv) else {
            return nil
        }

        let encryptedFull = tgEnc.update(rnd)
        var tailPlain = Data()
        tailPlain.append(protoTag)
        var dcLE = dcIdx.littleEndian
        withUnsafeBytes(of: &dcLE) { tailPlain.append(contentsOf: $0) }
        tailPlain.append(ggWsRandomBytes(2))

        var result = rnd
        for i in 0 ..< 8 {
            let keystreamByte = encryptedFull[56 + i] ^ rnd[56 + i]
            result[56 + i] = tailPlain[i] ^ keystreamByte
        }
        return (result, tgEnc, tgDec)
    }

    private func openWebSocket(domains: [String], index: Int, relayInit: Data) {
        guard !self.closed, index < domains.count, let url = URL(string: "wss://\(domains[index])/apiws") else {
            self.close()
            return
        }
        // Must use protocols: ["binary"] so NSURLSession sends Sec-WebSocket-Protocol: binary.
        let task = self.session.webSocketTask(with: url, protocols: ["binary"])
        task.maximumMessageSize = 16 * 1024 * 1024
        self.wsTask = task
        task.resume()

        task.send(.data(relayInit)) { [weak self] error in
            guard let self else {
                return
            }
            self.queue.async { [weak self] in
                guard let self, !self.closed else {
                    return
                }
                if let error {
                    GGWsProxyStats.shared.noteWsFail("\(domains[index]): \(error.localizedDescription)")
                    task.cancel(with: .abnormalClosure, reason: nil)
                    if index + 1 < domains.count {
                        self.openWebSocket(domains: domains, index: index + 1, relayInit: relayInit)
                    } else {
                        self.close()
                    }
                    return
                }
                GGWsProxyStats.shared.noteWsOk(domains[index])
                self.pumpTcpToWs()
                self.pumpWsToTcp()
            }
        }
    }

    private func pumpTcpToWs() {
        guard !self.closed else {
            return
        }
        self.tcp.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] content, _, isComplete, error in
            guard let self, !self.closed else {
                return
            }
            if let data = content, !data.isEmpty, let cltDec = self.cltDec, let tgEnc = self.tgEnc, let ws = self.wsTask {
                let plain = cltDec.update(data)
                let cipher = tgEnc.update(plain)
                let frames = self.splitter?.split(cipher: cipher, plain: plain) ?? [cipher]
                if frames.isEmpty {
                    if isComplete || error != nil {
                        self.close()
                    } else {
                        self.pumpTcpToWs()
                    }
                    return
                }
                self.sendWsFrames(ws: ws, frames: frames, index: 0, shouldCloseAfter: isComplete || error != nil)
                return
            }
            if isComplete || error != nil {
                self.close()
                return
            }
            self.pumpTcpToWs()
        }
    }

    private func sendWsFrames(ws: URLSessionWebSocketTask, frames: [Data], index: Int, shouldCloseAfter: Bool) {
        guard !self.closed else {
            return
        }
        if index >= frames.count {
            if shouldCloseAfter {
                self.close()
            } else {
                self.pumpTcpToWs()
            }
            return
        }
        ws.send(.data(frames[index])) { [weak self] sendErr in
            guard let self else {
                return
            }
            self.queue.async { [weak self] in
                guard let self else {
                    return
                }
                if let sendErr {
                    GGWsProxyStats.shared.noteWsFail("send: \(sendErr.localizedDescription)")
                    self.close()
                } else {
                    GGWsProxyStats.shared.addUp(frames[index].count)
                    self.sendWsFrames(ws: ws, frames: frames, index: index + 1, shouldCloseAfter: shouldCloseAfter)
                }
            }
        }
    }

    private func pumpWsToTcp() {
        guard !self.closed, let ws = self.wsTask else {
            return
        }
        ws.receive { [weak self] result in
            guard let self else {
                return
            }
            self.queue.async { [weak self] in
                guard let self, !self.closed else {
                    return
                }
                switch result {
                case let .success(message):
                    switch message {
                    case let .data(frame):
                        if !frame.isEmpty, let tgDec = self.tgDec, let cltEnc = self.cltEnc {
                            GGWsProxyStats.shared.addDown(frame.count)
                            let plain = tgDec.update(frame)
                            let out = cltEnc.update(plain)
                            self.tcp.send(content: out, completion: .contentProcessed { [weak self] sendErr in
                                guard let self else {
                                    return
                                }
                                self.queue.async { [weak self] in
                                    guard let self else {
                                        return
                                    }
                                    if sendErr != nil {
                                        self.close()
                                    } else {
                                        self.pumpWsToTcp()
                                    }
                                }
                            })
                            return
                        }
                        self.pumpWsToTcp()
                    case .string:
                        self.pumpWsToTcp()
                    @unknown default:
                        self.pumpWsToTcp()
                    }
                case let .failure(err):
                    GGWsProxyStats.shared.noteWsFail("recv: \(err.localizedDescription)")
                    self.close()
                }
            }
        }
    }
}

// MARK: - Local Loopback Listener

private final class GGWsProxyServer {
    private let queue = DispatchQueue(label: "org.kawasakigram.wsProxy", qos: .userInitiated)
    private let secret: Data
    private let session: URLSession
    private var listener: NWListener?
    private var connections: [ObjectIdentifier: GGWsProxyConnection] = [:]
    private(set) var boundPort: UInt16 = 0

    init(secret: Data) {
        self.secret = secret
        let config = URLSessionConfiguration.ephemeral
        config.connectionProxyDictionary = [:]
        config.waitsForConnectivity = false
        config.timeoutIntervalForRequest = 30.0
        config.timeoutIntervalForResource = 3600.0
        self.session = URLSession(configuration: config)
    }

    func start(onReady: @escaping (UInt16?) -> Void) {
        self.queue.async { [weak self] in
            guard let self else {
                onReady(nil)
                return
            }
            if let existing = self.listener, existing.state == .ready, self.boundPort > 0 {
                onReady(self.boundPort)
                return
            }
            self.stopInternal()
            let params = NWParameters.tcp
            params.allowLocalEndpointReuse = true
            params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)
            do {
                let listener = try NWListener(using: params)
                var didNotify = false
                listener.stateUpdateHandler = { [weak self] state in
                    guard let self else {
                        return
                    }
                    switch state {
                    case .ready:
                        let port = listener.port?.rawValue ?? 0
                        self.boundPort = port
                        GGWsProxyStats.shared.setPort(port)
                        if !didNotify {
                            didNotify = true
                            onReady(port > 0 ? port : nil)
                        }
                    case .failed, .cancelled:
                        self.boundPort = 0
                        GGWsProxyStats.shared.setPort(0)
                        if !didNotify {
                            didNotify = true
                            onReady(nil)
                        }
                    default:
                        break
                    }
                }
                listener.newConnectionHandler = { [weak self] conn in
                    guard let self else {
                        conn.cancel()
                        return
                    }
                    GGWsProxyStats.shared.noteTcp()
                    let bridge = GGWsProxyConnection(tcp: conn, secret: self.secret, session: self.session, queue: self.queue) { [weak self] id in
                        self?.connections.removeValue(forKey: id)
                    }
                    self.connections[ObjectIdentifier(bridge)] = bridge
                    bridge.start()
                }
                self.listener = listener
                listener.start(queue: self.queue)
            } catch {
                onReady(nil)
            }
        }
    }

    func stop() {
        self.queue.async { [weak self] in
            self?.stopInternal()
        }
    }

    private func stopInternal() {
        self.listener?.stateUpdateHandler = nil
        self.listener?.newConnectionHandler = nil
        self.listener?.cancel()
        self.listener = nil
        self.boundPort = 0
        let active = Array(self.connections.values)
        self.connections.removeAll()
        for conn in active {
            conn.close()
        }
    }
}

// MARK: - Controller & Settings Menu

public final class GGWsProxyController {
    public static let shared = GGWsProxyController()

    /// Fixed 16-byte local secret ("kawasakigram2026") for loopback MTProto proxy.
    static let localSecret = Data([
        0x6b, 0x61, 0x77, 0x61, 0x73, 0x61, 0x6b, 0x69,
        0x67, 0x72, 0x61, 0x6d, 0x32, 0x30, 0x32, 0x36
    ])

    private let server = GGWsProxyServer(secret: GGWsProxyController.localSecret)
    private var accountManager: AccountManager<TelegramAccountManagerTypes>?
    private var settingsDisposable: Disposable?

    private init() {
    }

    public static func register() {
        GGWsProxySettings.declare()

        GGMenuRegistry.register(GGMenuRow(
            id: "wsProxy.enabled",
            section: .ghostgramSettingsData,
            order: 850,
            title: { "WS-прокси без VPN" },
            subtitle: { GGWsProxyStats.shared.summary() },
            kind: .toggle(.global(GGWsProxySettings.enabled)),
            searchKeywords: { ["ws", "proxy", "прокси", "vpn", "впн", "ускорение", "websocket"] }
        ))

        GGLifecycleHooks.rootControllersDidLoad.register({ context, _ in
            GGWsProxyController.shared.attach(accountManager: context.sharedContext.accountManager)
        }, order: 0)

        GGLifecycleHooks.applicationDidBecomeActive.register({
            GGWsProxyController.shared.ensureRunningIfEnabled()
        })
    }

    private func attach(accountManager: AccountManager<TelegramAccountManagerTypes>) {
        self.accountManager = accountManager
        if self.settingsDisposable == nil {
            self.settingsDisposable = (GGWsProxySettings.enabled.signal
            |> distinctUntilChanged
            |> deliverOnMainQueue).start(next: { [weak self] enabled in
                self?.reconcile(enabled: enabled)
            })
        } else {
            self.reconcile(enabled: GGWsProxySettings.enabled.value)
        }
    }

    private func ensureRunningIfEnabled() {
        if GGWsProxySettings.enabled.value {
            self.reconcile(enabled: true)
        }
    }

    private func reconcile(enabled: Bool) {
        if enabled {
            self.server.start { [weak self] port in
                guard let self, let port else {
                    return
                }
                Queue.mainQueue().async {
                    if GGWsProxySettings.enabled.value {
                        self.applyProxy(port: port)
                    }
                }
            }
        } else {
            self.server.stop()
            self.disableProxyIfOurs()
        }
    }

    private func applyProxy(port: UInt16) {
        guard let accountManager = self.accountManager else {
            return
        }
        let loopback = ProxyServerSettings(
            host: "127.0.0.1",
            port: Int32(port),
            connection: .mtp(secret: GGWsProxyController.localSecret)
        )
        let _ = updateProxySettingsInteractively(accountManager: accountManager, { settings in
            var settings = settings
            settings.activeServer = loopback
            settings.enabled = true
            return settings
        }).start()
    }

    private func disableProxyIfOurs() {
        guard let accountManager = self.accountManager else {
            return
        }
        let _ = updateProxySettingsInteractively(accountManager: accountManager, { settings in
            var settings = settings
            if let active = settings.activeServer,
               active.host == "127.0.0.1",
               case let .mtp(secret) = active.connection,
               secret == GGWsProxyController.localSecret {
                settings.enabled = false
                settings.activeServer = nil
            }
            return settings
        }).start()
    }
}

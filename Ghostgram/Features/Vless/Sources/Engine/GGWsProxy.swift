import Foundation
import CFNetwork
import Network
import Security
import CommonCrypto
import CryptoKit
import SwiftSignalKit
import Postbox
import TelegramCore
import AccountContext
import GGCore
import GGHooks
import GGSettingsUI

// Built-in automatic VMess AEAD (WebSocket) local SOCKS5 proxy with iOS VPN detection.
// - When system VPN (e.g. Happ) is OFF: runs local SOCKS5 on 127.0.0.1:<port> -> VMess AEAD over WS
//   and activates it in Telegram automatically.
// - When system VPN is ON: pauses the local proxy and disables our 127.0.0.1 entry so Telegram
//   connects directly through the system VPN without double-proxying.

public enum GGAutoProxySettings {
    public static let enabled = GGSetting<Bool>("autoProxy.enabled", default: true)

    static func declare() {
        let _ = GGAutoProxySettings.enabled
    }
}

// MARK: - Live Status

private final class GGAutoProxyStats {
    static let shared = GGAutoProxyStats()
    private let lock = NSLock()
    private var vpnActive: Bool = false
    private var enabled: Bool = true
    private var port: UInt16 = 0
    private var activeConns: Int = 0
    private var okConns: Int = 0
    private var failConns: Int = 0
    private var bytesUp: Int64 = 0
    private var bytesDown: Int64 = 0
    private var lastError: String = ""

    func setState(enabled: Bool, vpnActive: Bool, port: UInt16) {
        self.lock.lock()
        self.enabled = enabled
        self.vpnActive = vpnActive
        self.port = port
        self.lock.unlock()
    }

    func noteConnOpen() {
        self.lock.lock(); self.activeConns += 1; self.lock.unlock()
    }

    func noteConnClose() {
        self.lock.lock(); self.activeConns = max(0, self.activeConns - 1); self.lock.unlock()
    }

    func noteOk() {
        self.lock.lock(); self.okConns += 1; self.lastError = ""; self.lock.unlock()
    }

    func noteFail(_ msg: String) {
        self.lock.lock(); self.failConns += 1; self.lastError = msg; self.lock.unlock()
    }

    func addUp(_ n: Int) {
        self.lock.lock(); self.bytesUp += Int64(n); self.lock.unlock()
    }

    func addDown(_ n: Int) {
        self.lock.lock(); self.bytesDown += Int64(n); self.lock.unlock()
    }

    func summary() -> String {
        self.lock.lock()
        defer { self.lock.unlock() }
        if !self.enabled {
            return "Выключено"
        }
        if self.vpnActive {
            return "VPN включён — авто-прокси на паузе"
        }
        let errPart = self.lastError.isEmpty ? "" : " | \(self.lastError)"
        return "Активен (без VPN) · p:\(self.port) ok:\(self.okConns)/\(self.failConns) ↑\(self.bytesUp / 1024)K ↓\(self.bytesDown / 1024)K\(errPart)"
    }
}

// MARK: - VMess AEAD Crypto Primitives

private enum GGVmessCrypto {
    static let uuidBytes = Data([
        0x55, 0x6f, 0x3b, 0xab, 0xa7, 0x65, 0x45, 0x3f,
        0x99, 0xb7, 0xcf, 0x20, 0x27, 0xfa, 0x01, 0xb5
    ])
    static let cmdKey: Data = {
        var input = uuidBytes
        input.append(contentsOf: "c48619fe-8f02-49e0-b9e9-edf763e17e21".utf8)
        return Data(Insecure.MD5.hash(data: input))
    }()

    static let crc32Table: [UInt32] = {
        var table = [UInt32](repeating: 0, count: 256)
        for i in 0 ..< 256 {
            var c = UInt32(i)
            for _ in 0 ..< 8 {
                c = (c & 1) != 0 ? (0xedb88320 ^ (c >> 1)) : (c >> 1)
            }
            table[i] = c
        }
        return table
    }()

    static func crc32(_ data: Data) -> UInt32 {
        var c: UInt32 = 0xffffffff
        for b in data {
            let idx = Int((c ^ UInt32(b)) & 0xff)
            c = crc32Table[idx] ^ (c >> 8)
        }
        return c ^ 0xffffffff
    }

    static func fnv1a32(_ data: Data) -> UInt32 {
        var h: UInt32 = 0x811c9dc5
        for b in data {
            h ^= UInt32(b)
            h = h &* 0x01000193
        }
        return h
    }

    static func randomBytes(_ count: Int) -> Data {
        var out = Data(count: count)
        let _ = out.withUnsafeMutableBytes { buf in
            if let base = buf.baseAddress {
                _ = SecRandomCopyBytes(kSecRandomDefault, count, base)
            }
        }
        return out
    }

    static func sha256(_ data: Data) -> Data {
        return Data(SHA256.hash(data: data))
    }

    /// VMess AEAD nested HMAC-SHA256 KDF.
    static func kdf(key: Data, path: [Data]) -> Data {
        var fn: (Data) -> Data = { d in
            return Data(SHA256.hash(data: d))
        }
        func wrap(k: Data, outer: @escaping (Data) -> Data) -> (Data) -> Data {
            var kb = k.count > 64 ? outer(k) : k
            if kb.count < 64 {
                kb.append(Data(count: 64 - kb.count))
            }
            var ipad = Data(count: 64)
            var opad = Data(count: 64)
            for i in 0 ..< 64 {
                ipad[i] = kb[i] ^ 0x36
                opad[i] = kb[i] ^ 0x5c
            }
            return { data in
                var inner = ipad
                inner.append(data)
                let h1 = outer(inner)
                var out = opad
                out.append(h1)
                return outer(out)
            }
        }
        fn = wrap(k: Data("VMess AEAD KDF".utf8), outer: fn)
        for p in path {
            fn = wrap(k: p, outer: fn)
        }
        return fn(key)
    }

    static func aesEcbEncrypt(key: Data, block: Data) -> Data? {
        guard key.count == 16, block.count == 16 else {
            return nil
        }
        let cap = 16
        var out = Data(count: cap)
        var moved = 0
        let status = key.withUnsafeBytes { kb in
            block.withUnsafeBytes { bb in
                out.withUnsafeMutableBytes { ob in
                    CCCrypt(
                        CCOperation(kCCEncrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionECBMode),
                        kb.baseAddress,
                        16,
                        nil,
                        bb.baseAddress,
                        16,
                        ob.baseAddress,
                        cap,
                        &moved
                    )
                }
            }
        }
        return (status == kCCSuccess && moved == 16) ? out : nil
    }

    static func gcmSeal(key: Data, nonce: Data, plaintext: Data, aad: Data) -> Data? {
        guard let gcmNonce = try? AES.GCM.Nonce(data: nonce) else {
            return nil
        }
        let symKey = SymmetricKey(data: key)
        guard let sealed = try? AES.GCM.seal(plaintext, using: symKey, nonce: gcmNonce, authenticating: aad) else {
            return nil
        }
        var out = Data(capacity: sealed.ciphertext.count + 16)
        out.append(sealed.ciphertext)
        out.append(sealed.tag)
        return out
    }

    static func gcmOpen(key: Data, nonce: Data, combined: Data, aad: Data) -> Data? {
        guard combined.count >= 16, let gcmNonce = try? AES.GCM.Nonce(data: nonce) else {
            return nil
        }
        let ctLen = combined.count - 16
        let ct = combined.subdata(in: 0 ..< ctLen)
        let tag = combined.subdata(in: ctLen ..< combined.count)
        guard let box = try? AES.GCM.SealedBox(nonce: gcmNonce, ciphertext: ct, tag: tag) else {
            return nil
        }
        return try? AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad)
    }
}

// MARK: - SOCKS5 Target Address

private enum GGVmessTarget {
    case ipv4(Data, UInt16)
    case domain(String, UInt16)
    case ipv6(Data, UInt16)

    var port: UInt16 {
        switch self {
        case let .ipv4(_, p), let .domain(_, p), let .ipv6(_, p):
            return p
        }
    }
}

// MARK: - Per-Connection SOCKS5 <-> VMess AEAD over Raw TCP WebSocket

private final class GGVmessBridgeConnection {
    private static let remoteHost = "217.60.240.206"
    private static let remotePort: UInt16 = 25890
    private static let remotePath = "/ws-direct"
    private static let maxChunkPlain = 16000

    private let client: NWConnection
    private let queue: DispatchQueue
    private var onClose: ((ObjectIdentifier) -> Void)?

    private var remote: NWConnection?
    private var closed = false
    private var socksBuf = Data()
    private var remoteBuf = Data()

    // VMess AEAD session state
    private var bodyKey = Data()
    private var bodyIV = Data()
    private var respKey = Data()
    private var respIV = Data()
    private var expectedV: UInt8 = 0
    private var txCount: UInt16 = 0
    private var rxCount: UInt16 = 0
    private var respHeaderParsed = false
    private var vmessRxBuf = Data()

    init(client: NWConnection, queue: DispatchQueue, onClose: @escaping (ObjectIdentifier) -> Void) {
        self.client = client
        self.queue = queue
        self.onClose = onClose
    }

    func start() {
        GGAutoProxyStats.shared.noteConnOpen()
        self.client.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                self?.readSocksGreeting()
            case .failed, .cancelled:
                self?.close()
            default:
                break
            }
        }
        self.client.start(queue: self.queue)
    }

    func close() {
        if self.closed {
            return
        }
        self.closed = true
        self.client.stateUpdateHandler = nil
        self.client.cancel()
        self.remote?.stateUpdateHandler = nil
        self.remote?.cancel()
        self.remote = nil
        GGAutoProxyStats.shared.noteConnClose()
        let cb = self.onClose
        self.onClose = nil
        cb?(ObjectIdentifier(self))
    }

    // MARK: SOCKS5 Handshake

    private func readSocksGreeting() {
        self.client.receive(minimumIncompleteLength: 2, maximumLength: 260) { [weak self] content, _, isComplete, error in
            guard let self, !self.closed else {
                return
            }
            if let data = content, !data.isEmpty {
                self.socksBuf.append(data)
                if self.socksBuf.count >= 2 {
                    let ver = self.socksBuf[0]
                    let nMethods = Int(self.socksBuf[1])
                    if ver != 0x05 {
                        self.close()
                        return
                    }
                    if self.socksBuf.count >= 2 + nMethods {
                        self.socksBuf.removeSubrange(0 ..< (2 + nMethods))
                        self.client.send(content: Data([0x05, 0x00]), completion: .contentProcessed { [weak self] err in
                            guard let self, !self.closed else {
                                return
                            }
                            if err != nil {
                                self.close()
                            } else {
                                self.readSocksRequest()
                            }
                        })
                        return
                    }
                }
            }
            if isComplete || error != nil {
                self.close()
                return
            }
            self.readSocksGreeting()
        }
    }

    private func readSocksRequest() {
        if let target = self.parseSocksRequest() {
            self.connectRemote(target: target)
            return
        }
        self.client.receive(minimumIncompleteLength: 1, maximumLength: 512) { [weak self] content, _, isComplete, error in
            guard let self, !self.closed else {
                return
            }
            if let data = content, !data.isEmpty {
                self.socksBuf.append(data)
                if let target = self.parseSocksRequest() {
                    self.connectRemote(target: target)
                    return
                }
            }
            if isComplete || error != nil {
                self.close()
                return
            }
            self.readSocksRequest()
        }
    }

    private func parseSocksRequest() -> GGVmessTarget? {
        guard self.socksBuf.count >= 7 else {
            return nil
        }
        if self.socksBuf[0] != 0x05 || self.socksBuf[1] != 0x01 {
            self.close()
            return nil
        }
        let atyp = self.socksBuf[3]
        switch atyp {
        case 0x01: // IPv4
            guard self.socksBuf.count >= 10 else {
                return nil
            }
            let addr = self.socksBuf.subdata(in: 4 ..< 8)
            let port = (UInt16(self.socksBuf[8]) << 8) | UInt16(self.socksBuf[9])
            self.socksBuf.removeSubrange(0 ..< 10)
            return .ipv4(addr, port)
        case 0x03: // Domain
            let dlen = Int(self.socksBuf[4])
            guard self.socksBuf.count >= 5 + dlen + 2 else {
                return nil
            }
            let domain = String(data: self.socksBuf.subdata(in: 5 ..< (5 + dlen)), encoding: .utf8) ?? ""
            let port = (UInt16(self.socksBuf[5 + dlen]) << 8) | UInt16(self.socksBuf[6 + dlen])
            self.socksBuf.removeSubrange(0 ..< (5 + dlen + 2))
            return .domain(domain, port)
        case 0x04: // IPv6
            guard self.socksBuf.count >= 22 else {
                return nil
            }
            let addr = self.socksBuf.subdata(in: 4 ..< 20)
            let port = (UInt16(self.socksBuf[20]) << 8) | UInt16(self.socksBuf[21])
            self.socksBuf.removeSubrange(0 ..< 22)
            return .ipv6(addr, port)
        default:
            self.close()
            return nil
        }
    }

    // MARK: Connect Remote VMess WebSocket (Raw TCP - bypasses iOS ATS)

    private func connectRemote(target: GGVmessTarget) {
        guard let port = NWEndpoint.Port(rawValue: GGVmessBridgeConnection.remotePort) else {
            self.close()
            return
        }
        let params = NWParameters.tcp
        let remoteConn = NWConnection(host: NWEndpoint.Host(GGVmessBridgeConnection.remoteHost), port: port, using: params)
        self.remote = remoteConn
        remoteConn.stateUpdateHandler = { [weak self] state in
            guard let self, !self.closed else {
                return
            }
            switch state {
            case .ready:
                self.sendWsUpgrade(target: target)
            case let .failed(err):
                GGAutoProxyStats.shared.noteFail("tcp: \(err.localizedDescription)")
                self.close()
            case .cancelled:
                self.close()
            default:
                break
            }
        }
        remoteConn.start(queue: self.queue)
    }

    private func sendWsUpgrade(target: GGVmessTarget) {
        guard let remote = self.remote else {
            self.close()
            return
        }
        let wsKey = GGVmessCrypto.randomBytes(16).base64EncodedString()
        let req = "GET \(GGVmessBridgeConnection.remotePath) HTTP/1.1\r\n"
            + "Host: \(GGVmessBridgeConnection.remoteHost)\r\n"
            + "Upgrade: websocket\r\n"
            + "Connection: Upgrade\r\n"
            + "Sec-WebSocket-Key: \(wsKey)\r\n"
            + "Sec-WebSocket-Version: 13\r\n\r\n"
        remote.send(content: Data(req.utf8), completion: .contentProcessed { [weak self] err in
            guard let self, !self.closed else {
                return
            }
            if let err {
                GGAutoProxyStats.shared.noteFail("wsReq: \(err.localizedDescription)")
                self.close()
                return
            }
            self.readWsUpgradeResponse(target: target)
        })
    }

    private func readWsUpgradeResponse(target: GGVmessTarget) {
        guard let remote = self.remote else {
            self.close()
            return
        }
        remote.receive(minimumIncompleteLength: 1, maximumLength: 4096) { [weak self] content, _, isComplete, error in
            guard let self, !self.closed else {
                return
            }
            if let data = content, !data.isEmpty {
                self.remoteBuf.append(data)
                let sep = Data([0x0d, 0x0a, 0x0d, 0x0a])
                if let range = self.remoteBuf.range(of: sep) {
                    let hdrData = self.remoteBuf.subdata(in: 0 ..< range.lowerBound)
                    self.remoteBuf.removeSubrange(0 ..< range.upperBound)
                    let statusLine = String(data: hdrData, encoding: .utf8)?.components(separatedBy: "\r\n").first ?? ""
                    guard statusLine.contains(" 101 ") else {
                        GGAutoProxyStats.shared.noteFail("ws: \(statusLine)")
                        self.close()
                        return
                    }
                    self.sendVmessHeader(target: target)
                    return
                }
            }
            if isComplete || error != nil {
                GGAutoProxyStats.shared.noteFail("wsEOF")
                self.close()
                return
            }
            self.readWsUpgradeResponse(target: target)
        }
    }

    // MARK: VMess AEAD Request Header

    private func sendVmessHeader(target: GGVmessTarget) {
        self.bodyIV = GGVmessCrypto.randomBytes(16)
        self.bodyKey = GGVmessCrypto.randomBytes(16)
        self.respKey = GGVmessCrypto.sha256(self.bodyKey).subdata(in: 0 ..< 16)
        self.respIV = GGVmessCrypto.sha256(self.bodyIV).subdata(in: 0 ..< 16)
        self.expectedV = GGVmessCrypto.randomBytes(1)[0]

        var ts = UInt64(Date().timeIntervalSince1970).bigEndian
        var authPlain = Data(capacity: 16)
        withUnsafeBytes(of: &ts) { authPlain.append(contentsOf: $0) }
        authPlain.append(GGVmessCrypto.randomBytes(4))
        var crc = GGVmessCrypto.crc32(authPlain).bigEndian
        withUnsafeBytes(of: &crc) { authPlain.append(contentsOf: $0) }

        let authKey = GGVmessCrypto.kdf(key: GGVmessCrypto.cmdKey, path: [Data("AES Auth ID Encryption".utf8)]).subdata(in: 0 ..< 16)
        guard let authID = GGVmessCrypto.aesEcbEncrypt(key: authKey, block: authPlain) else {
            self.close()
            return
        }

        let connNonce = GGVmessCrypto.randomBytes(8)
        var hdr = Data()
        hdr.append(1)            // ver
        hdr.append(self.bodyIV)  // 16B
        hdr.append(self.bodyKey) // 16B
        hdr.append(self.expectedV)
        hdr.append(0x01)         // opt: StandardFormat (chunk stream)
        hdr.append(0x03)         // p=0, sec=3 (AES-128-GCM)
        hdr.append(0x00)         // reserved
        hdr.append(0x01)         // cmd: TCP
        var portBE = target.port.bigEndian
        withUnsafeBytes(of: &portBE) { hdr.append(contentsOf: $0) }
        switch target {
        case let .ipv4(addr, _):
            hdr.append(0x01)
            hdr.append(addr)
        case let .domain(host, _):
            let d = Data(host.utf8)
            hdr.append(0x02)
            hdr.append(UInt8(min(255, d.count)))
            hdr.append(d.prefix(255))
        case let .ipv6(addr, _):
            hdr.append(0x03)
            hdr.append(addr)
        }
        var fnv = GGVmessCrypto.fnv1a32(hdr).bigEndian
        withUnsafeBytes(of: &fnv) { hdr.append(contentsOf: $0) }

        var hdrLenBE = UInt16(hdr.count).bigEndian
        let hdrLenData = withUnsafeBytes(of: &hdrLenBE) { Data($0) }

        let lenKey = GGVmessCrypto.kdf(key: GGVmessCrypto.cmdKey, path: [Data("VMess Header AEAD Key_Length".utf8), authID, connNonce]).subdata(in: 0 ..< 16)
        let lenNonce = GGVmessCrypto.kdf(key: GGVmessCrypto.cmdKey, path: [Data("VMess Header AEAD Nonce_Length".utf8), authID, connNonce]).subdata(in: 0 ..< 12)
        guard let encLen = GGVmessCrypto.gcmSeal(key: lenKey, nonce: lenNonce, plaintext: hdrLenData, aad: authID) else {
            self.close()
            return
        }

        let hdrKey = GGVmessCrypto.kdf(key: GGVmessCrypto.cmdKey, path: [Data("VMess Header AEAD Key".utf8), authID, connNonce]).subdata(in: 0 ..< 16)
        let hdrNonce = GGVmessCrypto.kdf(key: GGVmessCrypto.cmdKey, path: [Data("VMess Header AEAD Nonce".utf8), authID, connNonce]).subdata(in: 0 ..< 12)
        guard let encHdr = GGVmessCrypto.gcmSeal(key: hdrKey, nonce: hdrNonce, plaintext: hdr, aad: authID) else {
            self.close()
            return
        }

        var wire = Data(capacity: 16 + encLen.count + 8 + encHdr.count)
        wire.append(authID)
        wire.append(encLen)
        wire.append(connNonce)
        wire.append(encHdr)

        self.sendWsBinary(wire) { [weak self] ok in
            guard let self, !self.closed else {
                return
            }
            if !ok {
                self.close()
                return
            }
            // Reply SOCKS5 success: VER=5 REP=0 RSV=0 ATYP=1 0.0.0.0:0
            let reply = Data([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            self.client.send(content: reply, completion: .contentProcessed { [weak self] err in
                guard let self, !self.closed else {
                    return
                }
                if err != nil {
                    self.close()
                    return
                }
                GGAutoProxyStats.shared.noteOk()
                if !self.socksBuf.isEmpty {
                    let initial = self.socksBuf
                    self.socksBuf.removeAll()
                    self.forwardClientData(initial) { [weak self] in
                        self?.pumpClientToRemote()
                    }
                } else {
                    self.pumpClientToRemote()
                }
                self.pumpRemoteToClient()
            })
        }
    }

    // MARK: WebSocket Framing (RFC 6455 Binary Frames over Raw TCP)

    private func sendWsBinary(_ payload: Data, completion: @escaping (Bool) -> Void) {
        guard let remote = self.remote, !self.closed else {
            completion(false)
            return
        }
        let mask = GGVmessCrypto.randomBytes(4)
        let n = payload.count
        var frame = Data(capacity: n + 14)
        frame.append(0x82) // FIN + binary
        if n < 126 {
            frame.append(0x80 | UInt8(n))
        } else if n < 65536 {
            frame.append(0x80 | 126)
            frame.append(UInt8((n >> 8) & 0xff))
            frame.append(UInt8(n & 0xff))
        } else {
            frame.append(0x80 | 127)
            var lenBE = UInt64(n).bigEndian
            withUnsafeBytes(of: &lenBE) { frame.append(contentsOf: $0) }
        }
        frame.append(mask)
        var masked = Data(count: n)
        for i in 0 ..< n {
            masked[i] = payload[i] ^ mask[i & 3]
        }
        frame.append(masked)

        remote.send(content: frame, completion: .contentProcessed { [weak self] err in
            guard let self else {
                return
            }
            if err != nil {
                completion(false)
            } else {
                completion(!self.closed)
            }
        })
    }

    // MARK: Client -> VMess Uplink

    private func pumpClientToRemote() {
        guard !self.closed else {
            return
        }
        self.client.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] content, _, isComplete, error in
            guard let self, !self.closed else {
                return
            }
            if let data = content, !data.isEmpty {
                self.forwardClientData(data) { [weak self] in
                    guard let self, !self.closed else {
                        return
                    }
                    if isComplete || error != nil {
                        self.close()
                    } else {
                        self.pumpClientToRemote()
                    }
                }
                return
            }
            if isComplete || error != nil {
                self.close()
                return
            }
            self.pumpClientToRemote()
        }
    }

    private func forwardClientData(_ data: Data, done: @escaping () -> Void) {
        var wire = Data()
        var offset = 0
        while offset < data.count {
            let end = min(offset + GGVmessBridgeConnection.maxChunkPlain, data.count)
            let slice = data.subdata(in: offset ..< end)
            var nonce = Data(capacity: 12)
            var cBE = self.txCount.bigEndian
            withUnsafeBytes(of: &cBE) { nonce.append(contentsOf: $0) }
            nonce.append(self.bodyIV.subdata(in: 2 ..< 12))
            self.txCount &+= 1
            guard let enc = GGVmessCrypto.gcmSeal(key: self.bodyKey, nonce: nonce, plaintext: slice, aad: Data()) else {
                self.close()
                return
            }
            var lenBE = UInt16(enc.count).bigEndian
            withUnsafeBytes(of: &lenBE) { wire.append(contentsOf: $0) }
            wire.append(enc)
            offset = end
        }
        GGAutoProxyStats.shared.addUp(data.count)
        self.sendWsBinary(wire) { [weak self] ok in
            guard let self else {
                return
            }
            if !ok {
                self.close()
            } else {
                done()
            }
        }
    }

    // MARK: VMess -> Client Downlink

    private func pumpRemoteToClient() {
        if self.drainWsFrames() {
            return
        }
        guard let remote = self.remote, !self.closed else {
            return
        }
        remote.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] content, _, isComplete, error in
            guard let self, !self.closed else {
                return
            }
            if let data = content, !data.isEmpty {
                self.remoteBuf.append(data)
                if self.drainWsFrames() {
                    return
                }
            }
            if isComplete || error != nil {
                self.close()
                return
            }
            self.pumpRemoteToClient()
        }
    }

    /// Returns true if an async write to `self.client` was started (which will resume `pumpRemoteToClient`).
    private func drainWsFrames() -> Bool {
        while !self.closed {
            guard self.remoteBuf.count >= 2 else {
                break
            }
            let b0 = self.remoteBuf[0]
            let b1 = self.remoteBuf[1]
            let opcode = b0 & 0x0f
            let masked = (b1 & 0x80) != 0
            var payloadLen = Int(b1 & 0x7f)
            var headerLen = 2
            if payloadLen == 126 {
                guard self.remoteBuf.count >= 4 else {
                    break
                }
                payloadLen = (Int(self.remoteBuf[2]) << 8) | Int(self.remoteBuf[3])
                headerLen = 4
            } else if payloadLen == 127 {
                guard self.remoteBuf.count >= 10 else {
                    break
                }
                var v: UInt64 = 0
                for i in 2 ..< 10 {
                    v = (v << 8) | UInt64(self.remoteBuf[i])
                }
                payloadLen = Int(min(v, UInt64(Int.max)))
                headerLen = 10
            }
            let maskLen = masked ? 4 : 0
            let totalLen = headerLen + maskLen + payloadLen
            guard self.remoteBuf.count >= totalLen else {
                break
            }
            var payload = self.remoteBuf.subdata(in: (headerLen + maskLen) ..< totalLen)
            if masked {
                let mask = self.remoteBuf.subdata(in: headerLen ..< (headerLen + 4))
                for i in 0 ..< payload.count {
                    payload[i] ^= mask[i & 3]
                }
            }
            self.remoteBuf.removeSubrange(0 ..< totalLen)

            if opcode == 0x08 { // Close
                self.close()
                return true
            } else if opcode == 0x09 { // Ping -> Pong
                self.sendWsPong(payload)
                continue
            } else if opcode == 0x0a { // Pong
                continue
            } else if opcode == 0x02 || opcode == 0x00 { // Binary or continuation
                self.vmessRxBuf.append(payload)
            }
        }

        guard let outPlain = self.decodeVmessRx() else {
            return self.closed
        }
        if outPlain.isEmpty {
            return false
        }
        GGAutoProxyStats.shared.addDown(outPlain.count)
        self.client.send(content: outPlain, completion: .contentProcessed { [weak self] err in
            guard let self, !self.closed else {
                return
            }
            if err != nil {
                self.close()
            } else {
                self.pumpRemoteToClient()
            }
        })
        return true
    }

    private func sendWsPong(_ payload: Data) {
        guard let remote = self.remote, !self.closed else {
            return
        }
        let mask = GGVmessCrypto.randomBytes(4)
        let n = min(payload.count, 125)
        var frame = Data(capacity: n + 6)
        frame.append(0x8a)
        frame.append(0x80 | UInt8(n))
        frame.append(mask)
        for i in 0 ..< n {
            frame.append(payload[i] ^ mask[i & 3])
        }
        remote.send(content: frame, completion: .idempotent)
    }

    private func decodeVmessRx() -> Data? {
        if !self.respHeaderParsed {
            guard self.vmessRxBuf.count >= 18 else {
                return Data()
            }
            let rlenKey = GGVmessCrypto.kdf(key: self.respKey, path: [Data("AEAD Resp Header Len Key".utf8)]).subdata(in: 0 ..< 16)
            let rlenIV = GGVmessCrypto.kdf(key: self.respIV, path: [Data("AEAD Resp Header Len IV".utf8)]).subdata(in: 0 ..< 12)
            guard let lenPlain = GGVmessCrypto.gcmOpen(key: rlenKey, nonce: rlenIV, combined: self.vmessRxBuf.subdata(in: 0 ..< 18), aad: Data()),
                  lenPlain.count == 2 else {
                GGAutoProxyStats.shared.noteFail("respLenAuth")
                self.close()
                return nil
            }
            let rlen = (Int(lenPlain[0]) << 8) | Int(lenPlain[1])
            let totalHdr = 18 + rlen + 16
            guard self.vmessRxBuf.count >= totalHdr else {
                return Data()
            }
            let rhdrKey = GGVmessCrypto.kdf(key: self.respKey, path: [Data("AEAD Resp Header Key".utf8)]).subdata(in: 0 ..< 16)
            let rhdrIV = GGVmessCrypto.kdf(key: self.respIV, path: [Data("AEAD Resp Header IV".utf8)]).subdata(in: 0 ..< 12)
            guard let hdrPlain = GGVmessCrypto.gcmOpen(key: rhdrKey, nonce: rhdrIV, combined: self.vmessRxBuf.subdata(in: 18 ..< totalHdr), aad: Data()),
                  !hdrPlain.isEmpty, hdrPlain[0] == self.expectedV else {
                GGAutoProxyStats.shared.noteFail("respHdrAuth")
                self.close()
                return nil
            }
            self.vmessRxBuf.removeSubrange(0 ..< totalHdr)
            self.respHeaderParsed = true
        }

        var out = Data()
        while self.vmessRxBuf.count >= 2 {
            let clen = (Int(self.vmessRxBuf[0]) << 8) | Int(self.vmessRxBuf[1])
            if clen == 0 {
                self.vmessRxBuf.removeSubrange(0 ..< 2)
                self.close()
                return out.isEmpty ? nil : out
            }
            guard self.vmessRxBuf.count >= 2 + clen else {
                break
            }
            let chunk = self.vmessRxBuf.subdata(in: 2 ..< (2 + clen))
            self.vmessRxBuf.removeSubrange(0 ..< (2 + clen))
            var nonce = Data(capacity: 12)
            var cBE = self.rxCount.bigEndian
            withUnsafeBytes(of: &cBE) { nonce.append(contentsOf: $0) }
            nonce.append(self.respIV.subdata(in: 2 ..< 12))
            self.rxCount &+= 1
            guard let plain = GGVmessCrypto.gcmOpen(key: self.respKey, nonce: nonce, combined: chunk, aad: Data()) else {
                GGAutoProxyStats.shared.noteFail("chunkAuth")
                self.close()
                return nil
            }
            if plain.isEmpty {
                // Standard VMess 0-byte encrypted EOF marker
                self.close()
                return out.isEmpty ? nil : out
            }
            out.append(plain)
        }
        return out
    }
}

// MARK: - Local Loopback SOCKS5 Listener

private final class GGAutoProxyServer {
    private let queue = DispatchQueue(label: "org.kawasakigram.autoProxy", qos: .userInitiated)
    private var listener: NWListener?
    private var connections: [ObjectIdentifier: GGVmessBridgeConnection] = [:]
    private(set) var boundPort: UInt16 = 0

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
                        if !didNotify {
                            didNotify = true
                            onReady(port > 0 ? port : nil)
                        }
                    case .failed, .cancelled:
                        self.boundPort = 0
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
                    let bridge = GGVmessBridgeConnection(client: conn, queue: self.queue) { [weak self] id in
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

// MARK: - Controller with Automatic System VPN Detection

public final class GGWsProxyController {
    public static let shared = GGWsProxyController()

    private static let markerUser = "kawasakigram-auto"
    private let server = GGAutoProxyServer()
    private let pathMonitor = NWPathMonitor()
    private let monitorQueue = DispatchQueue(label: "org.kawasakigram.vpnMonitor", qos: .utility)

    private var accountManager: AccountManager<TelegramAccountManagerTypes>?
    private var settingsDisposable: Disposable?
    private var systemVpnActive: Bool = false
    private var monitorStarted: Bool = false

    private init() {
    }

    public static func register() {
        GGAutoProxySettings.declare()

        GGMenuRegistry.register(GGMenuRow(
            id: "autoProxy.enabled",
            section: .ghostgramSettingsData,
            order: 850,
            title: { "Авто-прокси без VPN" },
            subtitle: { GGAutoProxyStats.shared.summary() },
            kind: .toggle(.global(GGAutoProxySettings.enabled)),
            searchKeywords: { ["proxy", "прокси", "vpn", "впн", "vmess", "авто"] }
        ))

        GGLifecycleHooks.rootControllersDidLoad.register({ context, _ in
            GGWsProxyController.shared.attach(accountManager: context.sharedContext.accountManager)
        }, order: 0)

        GGLifecycleHooks.applicationDidBecomeActive.register({
            GGWsProxyController.shared.reconcile()
        })
    }

    private static func detectSystemVpn(path: NWPath?) -> Bool {
        if let path, path.usesInterfaceType(.other) {
            return true
        }
        if let dict = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any],
           let scoped = dict["__SCOPED__"] as? [String: Any] {
            for key in scoped.keys {
                let lower = key.lowercased()
                if lower.hasPrefix("tap") || lower.hasPrefix("tun") || lower.hasPrefix("ppp") || lower.hasPrefix("ipsec") || lower.hasPrefix("utun") {
                    if let sub = scoped[key] as? [String: Any], !sub.isEmpty {
                        return true
                    }
                }
            }
        }
        return false
    }

    private func attach(accountManager: AccountManager<TelegramAccountManagerTypes>) {
        self.accountManager = accountManager
        if !self.monitorStarted {
            self.monitorStarted = true
            self.systemVpnActive = GGWsProxyController.detectSystemVpn(path: nil)
            self.pathMonitor.pathUpdateHandler = { [weak self] path in
                let isVpn = GGWsProxyController.detectSystemVpn(path: path)
                Queue.mainQueue().async {
                    guard let self else {
                        return
                    }
                    if self.systemVpnActive != isVpn {
                        self.systemVpnActive = isVpn
                        self.reconcile()
                    }
                }
            }
            self.pathMonitor.start(queue: self.monitorQueue)
        }
        if self.settingsDisposable == nil {
            self.settingsDisposable = (GGAutoProxySettings.enabled.signal
            |> distinctUntilChanged
            |> deliverOnMainQueue).start(next: { [weak self] _ in
                self?.reconcile()
            })
        } else {
            self.reconcile()
        }
    }

    private func reconcile() {
        let enabled = GGAutoProxySettings.enabled.value
        let vpnActive = self.systemVpnActive
        if enabled && !vpnActive {
            self.server.start { [weak self] port in
                guard let self, let port else {
                    return
                }
                Queue.mainQueue().async {
                    if GGAutoProxySettings.enabled.value && !self.systemVpnActive {
                        GGAutoProxyStats.shared.setState(enabled: true, vpnActive: false, port: port)
                        self.applyProxy(port: port)
                    }
                }
            }
        } else {
            self.server.stop()
            GGAutoProxyStats.shared.setState(enabled: enabled, vpnActive: vpnActive, port: 0)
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
            connection: .socks5(username: nil, password: nil)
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
            if let active = settings.activeServer, active.host == "127.0.0.1" {
                settings.enabled = false
                settings.activeServer = nil
            }
            return settings
        }).start()
    }
}

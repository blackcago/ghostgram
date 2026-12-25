import Foundation

// Kawasakigram badge table (`GET v1/tg/badges`):
//
//     {"s":"tg","v":<version>,"ts":<unix seconds>,
//      "b":{"u:<user_id>":{"k":"cr|d|s|c","i":"<picture id>","t":0|1,"c":"RRGGBB","x":"<text>"},
//           "c:<channel_id>":{"k":"cr|d|s","c":"RRGGBB","x":"<text>"},
//           "g:<group_id>":{"k":"cr|d|s","c":"RRGGBB","x":"<text>"}},
//      "img":{"<picture id>":[width,height]}}
//
// k: cr (creator) — Создатель, d (team) — Команда, s (sponsor) — Спонсор, c — custom picture.

enum GGNickBadgeKind: UInt8 {
    case supporter = 0
    case team = 1
    case custom = 2
    case creator = 3
}

/// One row of the table: what is drawn next to a name (account, channel, or group).
struct GGNickBadge: Equatable {
    let kind: GGNickBadgeKind
    /// `custom` only.
    let imageId: String?
    /// `custom` only: recolour the picture with `colorRGB`.
    let tinted: Bool
    /// 0xRRGGBB picked in the bot.
    let colorRGB: UInt32
    /// Custom description for the tap popup (plain text, one line, ≤ 160).
    let text: String?

    static let defaultColorRGB: UInt32 = 0xF59E0B
    static let defaultCreatorColorRGB: UInt32 = 0x39E639
    static let defaultTeamColorRGB: UInt32 = 0x0EA5E9
    static let defaultSponsorColorRGB: UInt32 = 0xF59E0B
}

/// The installed table. Immutable; replaced as a whole.
final class GGNickBadgeTable {
    let version: Int64
    /// Unix seconds the server built it. An older table never replaces a newer one.
    let timestamp: Int64
    /// Keys are "u:<id>", "c:<id>", "g:<id>", or raw "<id>".
    let badges: [String: GGNickBadge]

    init(version: Int64, timestamp: Int64, badges: [String: GGNickBadge]) {
        self.version = version
        self.timestamp = timestamp
        self.badges = badges
    }

    static let empty = GGNickBadgeTable(version: 0, timestamp: 0, badges: [:])
}

enum GGNickBadgeParser {
    static let scope = "tg"
    static let textLimit = 160

    static func isImageId(_ value: String) -> Bool {
        let utf8 = value.utf8
        if utf8.count != 16 {
            return false
        }
        for byte in utf8 {
            let isDigit = byte >= 0x30 && byte <= 0x39
            let isHexLetter = byte >= 0x61 && byte <= 0x66
            if !isDigit && !isHexLetter {
                return false
            }
        }
        return true
    }

    private static func color(_ value: Any?) -> UInt32? {
        guard let raw = value as? String else {
            return nil
        }
        let cleaned = raw.hasPrefix("#") ? String(raw.dropFirst()) : raw
        guard cleaned.utf8.count == 6 else {
            return nil
        }
        return UInt32(cleaned, radix: 16)
    }

    private static func int64(_ value: Any?) -> Int64? {
        if let number = value as? NSNumber {
            return number.int64Value
        }
        if let string = value as? String {
            return Int64(string)
        }
        return nil
    }

    /// Normalizes a peer key from JSON:
    /// - "u:123" / "c:123" / "g:123" -> kept as-is
    /// - "-1001234567890" -> "c:1234567890" (Telegram Bot API channel/supergroup ID)
    /// - "-123456" -> "g:123456" (Telegram Bot API basic group ID)
    /// - "123456" -> "123456" (matches user/channel/group by raw ID)
    static func normalizeKey(_ rawKey: String) -> String? {
        let key = rawKey.trimmingCharacters(in: .whitespacesAndNewlines)
        if key.hasPrefix("u:") || key.hasPrefix("c:") || key.hasPrefix("g:") {
            let suffix = String(key.dropFirst(2))
            guard let id = Int64(suffix), id > 0 else {
                return nil
            }
            return "\(key.prefix(2))\(id)"
        }
        if key.hasPrefix("-100") {
            let suffix = String(key.dropFirst(4))
            guard let id = Int64(suffix), id > 0 else {
                return nil
            }
            return "c:\(id)"
        }
        if key.hasPrefix("-") {
            let suffix = String(key.dropFirst(1))
            guard let id = Int64(suffix), id > 0 else {
                return nil
            }
            return "g:\(id)"
        }
        guard let id = Int64(key), id > 0 else {
            return nil
        }
        return "\(id)"
    }

    static func cleanText(_ value: Any?) -> String? {
        guard let raw = value as? String else {
            return nil
        }
        var scalars = String.UnicodeScalarView()
        for scalar in raw.unicodeScalars {
            switch scalar.value {
            case 0x0A, 0x0D, 0x09:
                scalars.append(" ")
            case 0x00 ... 0x1F, 0x7F ... 0x9F:
                continue
            case 0x200E, 0x200F, 0x202A ... 0x202E, 0x2066 ... 0x2069:
                continue
            default:
                scalars.append(scalar)
            }
        }
        let text = String(scalars).trimmingCharacters(in: .whitespacesAndNewlines)
        if text.isEmpty {
            return nil
        }
        if text.count > GGNickBadgeParser.textLimit {
            return String(text.prefix(GGNickBadgeParser.textLimit))
        }
        return text
    }

    static func parse(_ body: Data) -> GGNickBadgeTable? {
        guard let root = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] else {
            return nil
        }
        guard (root["s"] as? String) == GGNickBadgeParser.scope, let rows = root["b"] as? [String: Any] else {
            return nil
        }
        let pictures = root["img"] as? [String: Any] ?? [:]
        var badges: [String: GGNickBadge] = [:]
        badges.reserveCapacity(rows.count)
        for (rawKey, value) in rows {
            guard let normalizedKey = GGNickBadgeParser.normalizeKey(rawKey), let row = value as? [String: Any] else {
                continue
            }
            var kind: GGNickBadgeKind
            let defaultColor: UInt32
            switch (row["k"] as? String)?.lowercased() {
            case "cr", "creator":
                kind = .creator
                defaultColor = GGNickBadge.defaultCreatorColorRGB
            case "d", "team":
                kind = .team
                defaultColor = GGNickBadge.defaultTeamColorRGB
            case "c", "custom":
                kind = .custom
                defaultColor = GGNickBadge.defaultSponsorColorRGB
            default:
                kind = .supporter
                defaultColor = GGNickBadge.defaultSponsorColorRGB
            }
            var imageId: String?
            var tinted = false
            if kind == .custom {
                if let id = row["i"] as? String, GGNickBadgeParser.isImageId(id), let size = pictures[id] as? [Any], size.count == 2 {
                    imageId = id
                    tinted = (row["t"] as? NSNumber)?.boolValue ?? false
                } else {
                    kind = .supporter
                }
            }
            badges[normalizedKey] = GGNickBadge(
                kind: kind,
                imageId: imageId,
                tinted: tinted,
                colorRGB: GGNickBadgeParser.color(row["c"]) ?? defaultColor,
                text: GGNickBadgeParser.cleanText(row["x"])
            )
        }
        return GGNickBadgeTable(
            version: GGNickBadgeParser.int64(root["v"]) ?? 0,
            timestamp: GGNickBadgeParser.int64(root["ts"]) ?? 0,
            badges: badges
        )
    }
}

struct GGNickBadgeServerConfig: Equatable {
    struct Price: Equatable {
        let stars: Int?
        let usd: String?
        let local: String?
    }

    let bot: String?
    let standard: Price?
    let custom: Price?

    static func parse(_ data: Data) -> GGNickBadgeServerConfig? {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return nil
        }
        let prices = root["prices"] as? [String: Any] ?? [:]
        let local = root["local"] as? [String: Any] ?? [:]
        let localIsUSD = (local["currency"] as? String ?? "USD") == "USD"

        func price(_ key: String) -> Price? {
            guard let entry = prices[key] as? [String: Any] else {
                return nil
            }
            var usd: String?
            if let string = entry["usd"] as? String {
                usd = string
            } else if let number = entry["usd"] as? NSNumber {
                usd = number.stringValue
            }
            let localText = localIsUSD ? nil : GGNickBadgeParser.cleanText(local[key])
            return Price(stars: (entry["stars"] as? NSNumber)?.intValue, usd: usd, local: localText)
        }

        var bot = (root["bot"] as? String)?.trimmingCharacters(in: CharacterSet(charactersIn: "@ "))
        if let value = bot, value.isEmpty || !GGNickBadgeServerConfig.isUsername(value) {
            bot = nil
        }
        return GGNickBadgeServerConfig(bot: bot, standard: price("standard"), custom: price("custom"))
    }

    static func isUsername(_ value: String) -> Bool {
        let utf8 = value.utf8
        if utf8.count < 4 || utf8.count > 32 {
            return false
        }
        for byte in utf8 {
            let isLetter = (byte >= 0x41 && byte <= 0x5A) || (byte >= 0x61 && byte <= 0x7A)
            let isDigit = byte >= 0x30 && byte <= 0x39
            if !isLetter && !isDigit && byte != 0x5F {
                return false
            }
        }
        return true
    }
}

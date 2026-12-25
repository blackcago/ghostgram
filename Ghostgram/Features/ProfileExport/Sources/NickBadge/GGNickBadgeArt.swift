import Foundation
import UIKit

// Kawasakigram badges drawn in crisp vector CoreGraphics (sharp at any Retina scale):
//   - .creator   : 12-point verified rosette seal with a crisp checkmark inside (default Kawasaki green #39E639)
//   - .team      : rounded shield with a sharp lightning bolt cutout (default cyan #0EA5E9)
//   - .supporter : 4-point diamond star / sponsor gem (default gold #F59E0B)
//   - .custom    : custom uploaded image from the badge server

private struct GGNickBadgeArtKey: Hashable {
    let kind: UInt8
    let halfPoints: Int
    let rgb: UInt32
    let imageId: String?
}

enum GGNickBadgeArt {
    private static let lock = GGProfileExportLock()
    private static var cache: [GGNickBadgeArtKey: UIImage] = [:]
    private static let cacheLimit = 256

    static func image(for badge: GGNickBadge, height: CGFloat) -> UIImage {
        let halfPoints = max(12, Int((height * 2.0).rounded()))
        let rgb = badge.colorRGB
        switch badge.kind {
        case .creator:
            return GGNickBadgeArt.cached(GGNickBadgeArtKey(kind: 3, halfPoints: halfPoints, rgb: rgb, imageId: nil)) {
                GGNickBadgeArt.drawCreator(height: CGFloat(halfPoints) / 2.0, rgb: rgb)
            }
        case .team:
            return GGNickBadgeArt.cached(GGNickBadgeArtKey(kind: 1, halfPoints: halfPoints, rgb: rgb, imageId: nil)) {
                GGNickBadgeArt.drawTeam(height: CGFloat(halfPoints) / 2.0, rgb: rgb)
            }
        case .custom:
            if let imageId = badge.imageId, let source = GGNickBadgeImages.shared.source(for: imageId) {
                let keyColor: UInt32 = badge.tinted ? rgb : 0xFFFFFFFF
                return GGNickBadgeArt.cached(GGNickBadgeArtKey(kind: 2, halfPoints: halfPoints, rgb: keyColor, imageId: imageId)) {
                    GGNickBadgeArt.drawCustom(source: source, tinted: badge.tinted, height: CGFloat(halfPoints) / 2.0, rgb: rgb)
                }
            }
            fallthrough
        case .supporter:
            return GGNickBadgeArt.cached(GGNickBadgeArtKey(kind: 0, halfPoints: halfPoints, rgb: rgb, imageId: nil)) {
                GGNickBadgeArt.drawSponsor(height: CGFloat(halfPoints) / 2.0, rgb: rgb)
            }
        }
    }

    static func sampleImage(height: CGFloat) -> UIImage {
        let badge = GGNickBadge(kind: .creator, imageId: nil, tinted: false, colorRGB: GGNickBadge.defaultCreatorColorRGB, text: nil)
        return GGNickBadgeArt.image(for: badge, height: height)
    }

    static func purgeCustom() {
        GGNickBadgeArt.lock.withLock {
            GGNickBadgeArt.cache = GGNickBadgeArt.cache.filter { $0.key.imageId == nil }
        }
    }

    private static func cached(_ key: GGNickBadgeArtKey, _ make: () -> UIImage) -> UIImage {
        if let image = GGNickBadgeArt.lock.withLock({ GGNickBadgeArt.cache[key] }) {
            return image
        }
        let image = make()
        GGNickBadgeArt.lock.withLock {
            if GGNickBadgeArt.cache.count >= GGNickBadgeArt.cacheLimit {
                GGNickBadgeArt.cache.removeAll(keepingCapacity: true)
            }
            GGNickBadgeArt.cache[key] = image
        }
        return image
    }

    static func color(_ rgb: UInt32) -> UIColor {
        return UIColor(red: CGFloat((rgb >> 16) & 0xFF) / 255.0, green: CGFloat((rgb >> 8) & 0xFF) / 255.0, blue: CGFloat(rgb & 0xFF) / 255.0, alpha: 1.0)
    }

    private static func rim(for rgb: UInt32, height: CGFloat) -> (color: UIColor, radius: CGFloat)? {
        let r = CGFloat((rgb >> 16) & 0xFF) / 255.0
        let g = CGFloat((rgb >> 8) & 0xFF) / 255.0
        let b = CGFloat(rgb & 0xFF) / 255.0
        let luma = 0.2126 * r + 0.7152 * g + 0.0722 * b
        let radius = max(1.0, height * 0.08)
        if luma >= 0.85 {
            return (UIColor(white: 0.0, alpha: 0.45), radius)
        }
        if luma <= 0.16 {
            return (UIColor(white: 1.0, alpha: 0.6), radius)
        }
        return nil
    }

    private static func render(size: CGSize, _ draw: (CGContext) -> Void) -> UIImage {
        let format = UIGraphicsImageRendererFormat.preferred()
        format.opaque = false
        return UIGraphicsImageRenderer(size: size, format: format).image { context in
            draw(context.cgContext)
        }
    }

    // MARK: - Shapes

    /// 10-petal verified rosette seal for Creator badge.
    private static func sealPath(in square: CGRect) -> UIBezierPath {
        let center = CGPoint(x: square.midX, y: square.midY)
        let outer = square.width / 2.0
        let inner = outer * 0.84
        let bumps = 10
        let steps = bumps * 8
        let path = UIBezierPath()
        for step in 0 ... steps {
            let angle = CGFloat(step) / CGFloat(steps) * 2.0 * .pi - .pi / 2.0
            let wave = (cos(angle * CGFloat(bumps)) + 1.0) / 2.0
            let radius = inner + (outer - inner) * wave
            let point = CGPoint(x: center.x + radius * cos(angle), y: center.y + radius * sin(angle))
            if step == 0 {
                path.move(to: point)
            } else {
                path.addLine(to: point)
            }
        }
        path.close()
        return path
    }

    /// Rounded crest shield for Team badge.
    private static func shieldPath(in box: CGRect) -> UIBezierPath {
        let path = UIBezierPath()
        let w = box.width
        let h = box.height
        let x = box.minX
        let y = box.minY
        path.move(to: CGPoint(x: x + w * 0.50, y: y + h * 0.04))
        path.addLine(to: CGPoint(x: x + w * 0.90, y: y + h * 0.19))
        path.addCurve(
            to: CGPoint(x: x + w * 0.50, y: y + h * 0.96),
            controlPoint1: CGPoint(x: x + w * 0.92, y: y + h * 0.58),
            controlPoint2: CGPoint(x: x + w * 0.72, y: y + h * 0.84)
        )
        path.addCurve(
            to: CGPoint(x: x + w * 0.10, y: y + h * 0.19),
            controlPoint1: CGPoint(x: x + w * 0.28, y: y + h * 0.84),
            controlPoint2: CGPoint(x: x + w * 0.08, y: y + h * 0.58)
        )
        path.close()
        return path
    }

    /// Sharp lightning bolt cutout inside Team shield.
    private static func boltPath(in box: CGRect) -> UIBezierPath {
        let path = UIBezierPath()
        let w = box.width
        let h = box.height
        let x = box.minX
        let y = box.minY
        path.move(to: CGPoint(x: x + w * 0.56, y: y + h * 0.22))
        path.addLine(to: CGPoint(x: x + w * 0.31, y: y + h * 0.54))
        path.addLine(to: CGPoint(x: x + w * 0.49, y: y + h * 0.54))
        path.addLine(to: CGPoint(x: x + w * 0.43, y: y + h * 0.80))
        path.addLine(to: CGPoint(x: x + w * 0.69, y: y + h * 0.46))
        path.addLine(to: CGPoint(x: x + w * 0.51, y: y + h * 0.46))
        path.close()
        return path
    }

    /// 4-point diamond sparkle star for Sponsor badge.
    private static func sparkleStarPath(in box: CGRect) -> UIBezierPath {
        let cx = box.midX
        let cy = box.midY
        let r = min(box.width, box.height) * 0.49
        let c = r * 0.22
        let path = UIBezierPath()
        path.move(to: CGPoint(x: cx, y: cy - r))
        path.addQuadCurve(to: CGPoint(x: cx + r, y: cy), controlPoint: CGPoint(x: cx + c, y: cy - c))
        path.addQuadCurve(to: CGPoint(x: cx, y: cy + r), controlPoint: CGPoint(x: cx + c, y: cy + c))
        path.addQuadCurve(to: CGPoint(x: cx - r, y: cy), controlPoint: CGPoint(x: cx - c, y: cy + c))
        path.addQuadCurve(to: CGPoint(x: cx, y: cy - r), controlPoint: CGPoint(x: cx - c, y: cy - c))
        path.close()
        return path
    }

    // MARK: - Badges

    /// Creator badge: verified rosette seal with a crisp checkmark cutout.
    private static func drawCreator(height: CGFloat, rgb: UInt32) -> UIImage {
        let rim = GGNickBadgeArt.rim(for: rgb, height: height)
        let inset = rim?.radius ?? 0.0
        let side = (height - inset * 2.0) * 0.96
        let square = CGRect(x: (height - side) / 2.0, y: (height - side) / 2.0, width: side, height: side)
        return GGNickBadgeArt.render(size: CGSize(width: height, height: height)) { context in
            context.saveGState()
            if let rim = rim {
                context.setShadow(offset: CGSize(), blur: rim.radius, color: rim.color.cgColor)
            }
            context.beginTransparencyLayer(auxiliaryInfo: nil)
            context.setFillColor(GGNickBadgeArt.color(rgb).cgColor)
            context.addPath(GGNickBadgeArt.sealPath(in: square).cgPath)
            context.fillPath()

            // Crisp checkmark cut out of the seal.
            let check = UIBezierPath()
            check.move(to: CGPoint(x: square.minX + side * 0.29, y: square.minY + side * 0.52))
            check.addLine(to: CGPoint(x: square.minX + side * 0.44, y: square.minY + side * 0.67))
            check.addLine(to: CGPoint(x: square.minX + side * 0.72, y: square.minY + side * 0.35))
            context.setBlendMode(.clear)
            context.setLineWidth(max(1.5, side * 0.13))
            context.setLineCap(.round)
            context.setLineJoin(.round)
            context.addPath(check.cgPath)
            context.strokePath()
            context.endTransparencyLayer()
            context.restoreGState()
        }
    }

    /// Team badge: shield with lightning bolt cutout.
    private static func drawTeam(height: CGFloat, rgb: UInt32) -> UIImage {
        let rim = GGNickBadgeArt.rim(for: rgb, height: height)
        let inset = rim?.radius ?? 0.0
        let side = (height - inset * 2.0) * 0.96
        let box = CGRect(x: (height - side) / 2.0, y: (height - side) / 2.0, width: side, height: side)
        return GGNickBadgeArt.render(size: CGSize(width: height, height: height)) { context in
            context.saveGState()
            if let rim = rim {
                context.setShadow(offset: CGSize(), blur: rim.radius, color: rim.color.cgColor)
            }
            context.beginTransparencyLayer(auxiliaryInfo: nil)
            context.setFillColor(GGNickBadgeArt.color(rgb).cgColor)
            context.addPath(GGNickBadgeArt.shieldPath(in: box).cgPath)
            context.fillPath()

            context.setBlendMode(.clear)
            context.addPath(GGNickBadgeArt.boltPath(in: box).cgPath)
            context.fillPath()
            context.endTransparencyLayer()
            context.restoreGState()
        }
    }

    /// Sponsor badge: glowing 4-point diamond star with inner sparkle cutout.
    private static func drawSponsor(height: CGFloat, rgb: UInt32) -> UIImage {
        let rim = GGNickBadgeArt.rim(for: rgb, height: height)
        let inset = rim?.radius ?? 0.0
        let side = (height - inset * 2.0) * 0.96
        let box = CGRect(x: (height - side) / 2.0, y: (height - side) / 2.0, width: side, height: side)
        let innerSize = side * 0.34
        let innerBox = CGRect(x: box.midX - innerSize / 2.0, y: box.midY - innerSize / 2.0, width: innerSize, height: innerSize)
        return GGNickBadgeArt.render(size: CGSize(width: height, height: height)) { context in
            context.saveGState()
            if let rim = rim {
                context.setShadow(offset: CGSize(), blur: rim.radius, color: rim.color.cgColor)
            }
            context.beginTransparencyLayer(auxiliaryInfo: nil)
            context.setFillColor(GGNickBadgeArt.color(rgb).cgColor)
            context.addPath(GGNickBadgeArt.sparkleStarPath(in: box).cgPath)
            context.fillPath()

            context.setBlendMode(.clear)
            context.addPath(GGNickBadgeArt.sparkleStarPath(in: innerBox).cgPath)
            context.fillPath()
            context.endTransparencyLayer()
            context.restoreGState()
        }
    }

    private static func drawCustom(source: UIImage, tinted: Bool, height: CGFloat, rgb: UInt32) -> UIImage {
        let aspect = min(4.0, max(0.25, source.size.width / max(1.0, source.size.height)))
        let rim = tinted ? GGNickBadgeArt.rim(for: rgb, height: height) : nil
        let inset = rim?.radius ?? 0.0
        let pictureHeight = height - inset * 2.0
        let pictureWidth = (pictureHeight * aspect * 2.0).rounded() / 2.0
        let size = CGSize(width: max(height, pictureWidth + inset * 2.0), height: height)
        let rect = CGRect(x: (size.width - pictureWidth) / 2.0, y: inset, width: pictureWidth, height: pictureHeight)
        if !tinted {
            return GGNickBadgeArt.render(size: size) { _ in
                source.draw(in: rect)
            }
        }
        let glyph = GGNickBadgeArt.render(size: size) { context in
            source.draw(in: rect)
            context.setBlendMode(.sourceIn)
            context.setFillColor(GGNickBadgeArt.color(rgb).cgColor)
            context.fill(CGRect(origin: CGPoint(), size: size))
        }
        guard let rim = rim else {
            return glyph
        }
        return GGNickBadgeArt.render(size: size) { context in
            context.setShadow(offset: CGSize(), blur: rim.radius, color: rim.color.cgColor)
            glyph.draw(at: CGPoint())
        }
    }
}

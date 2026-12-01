// Genera el icono de RamMonitor (squircle con barra de RAM y sparkline)
// Uso: make_icon <carpeta-salida-iconset>
import AppKit

func renderIcon(sizePx: Int) -> Data {
    let s = CGFloat(sizePx) / 1024.0 // factor de escala respecto al lienzo 1024

    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil, pixelsWide: sizePx, pixelsHigh: sizePx,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: NSColorSpaceName.deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    rep.size = NSSize(width: CGFloat(sizePx), height: CGFloat(sizePx))

    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let ctx = NSGraphicsContext.current!

    // --- Fondo: squircle con degradado ---
    let bgRect = NSRect(x: 30 * s, y: 30 * s, width: 964 * s, height: 964 * s)
    let bg = NSBezierPath(roundedRect: bgRect, xRadius: 216 * s, yRadius: 216 * s)
    ctx.saveGraphicsState()
    bg.addClip()
    let gradient = NSGradient(starting: NSColor(calibratedRed: 0.13, green: 0.16, blue: 0.22, alpha: 1),
                              ending: NSColor(calibratedRed: 0.07, green: 0.08, blue: 0.12, alpha: 1))
    gradient?.draw(in: bgRect, angle: -90)
    // brillo sutil superior
    let gloss = NSGradient(colors: [
        NSColor.white.withAlphaComponent(0.08),
        NSColor.white.withAlphaComponent(0.0),
    ])
    gloss?.draw(in: NSRect(x: bgRect.minX, y: bgRect.midY, width: bgRect.width, height: bgRect.height), angle: -90)
    ctx.restoreGraphicsState()

    // --- Sparkline decorativa (parte superior) ---
    let spark = NSBezierPath()
    let pts: [(CGFloat, CGFloat)] = [
        (150, 330), (290, 300), (430, 345), (570, 275), (710, 310), (860, 250),
    ]
    for (i, p) in pts.enumerated() {
        let pt = NSPoint(x: p.0 * s, y: p.1 * s)
        if i == 0 { spark.move(to: pt) } else { spark.line(to: pt) }
    }
    NSColor(calibratedRed: 0.30, green: 0.90, blue: 0.55, alpha: 0.9).setStroke()
    spark.lineWidth = 14 * s
    spark.lineCapStyle = .round
    spark.lineJoinStyle = .round
    spark.stroke()

    // --- Barra de RAM ---
    let barRect = NSRect(x: 150 * s, y: 470 * s, width: 724 * s, height: 96 * s)
    // pista
    NSColor(calibratedRed: 0.27, green: 0.31, blue: 0.38, alpha: 1).setFill()
    NSBezierPath(roundedRect: barRect, xRadius: 48 * s, yRadius: 48 * s).fill()

    // segmento ocupado (~62 %) con degradado verde
    var fillRect = barRect
    fillRect.size.width = barRect.width * 0.62
    let fillPath = NSBezierPath(roundedRect: fillRect, xRadius: 48 * s, yRadius: 48 * s)
    ctx.saveGraphicsState()
    fillPath.addClip()
    let greenGrad = NSGradient(colors: [
        NSColor(calibratedRed: 0.35, green: 0.95, blue: 0.55, alpha: 1),
        NSColor(calibratedRed: 0.15, green: 0.72, blue: 0.38, alpha: 1),
    ])
    greenGrad?.draw(in: fillRect, angle: -90)
    // brillo del segmento
    let fillGloss = NSGradient(colors: [
        NSColor.white.withAlphaComponent(0.30),
        NSColor.white.withAlphaComponent(0.0),
    ])
    fillGloss?.draw(in: NSRect(x: fillRect.minX, y: fillRect.midY, width: fillRect.width, height: fillRect.height / 2), angle: -90)
    ctx.restoreGraphicsState()

    // --- Marca inferior: tres "bloques" de memoria ---
    let blockY: CGFloat = 640
    let blockH: CGFloat = 60
    let widths: [CGFloat] = [190, 190, 190]
    var bx: CGFloat = 150
    for (i, w) in widths.enumerated() {
        let alpha: CGFloat = [0.85, 0.5, 0.25][i]
        NSColor(calibratedRed: 0.35, green: 0.95, blue: 0.55, alpha: alpha).setFill()
        NSBezierPath(roundedRect: NSRect(x: bx * s, y: blockY * s, width: w * s, height: blockH * s),
                     xRadius: 14 * s, yRadius: 14 * s).fill()
        bx += w + 24
    }

    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

// --- Main ---
let args = CommandLine.arguments
guard args.count >= 2 else {
    FileHandle.standardError.write("uso: make_icon <carpeta-salida>\n".data(using: .utf8)!)
    exit(1)
}
let outDir = args[1]
try? FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)

let specs: [(name: String, px: Int)] = [
    ("icon_16x16", 16), ("icon_16x16@2x", 32),
    ("icon_32x32", 32), ("icon_32x32@2x", 64),
    ("icon_128x128", 128), ("icon_128x128@2x", 256),
    ("icon_256x256", 256), ("icon_256x256@2x", 512),
    ("icon_512x512", 512), ("icon_512x512@2x", 1024),
]
for spec in specs {
    let data = renderIcon(sizePx: spec.px)
    let url = URL(fileURLWithPath: outDir).appendingPathComponent("\(spec.name).png")
    try! data.write(to: url)
    print("✔ \(url.path)")
}

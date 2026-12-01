// RamMonitor — gestor de memoria visual para la barra de menús de macOS
// App nativa (AppKit), sin dependencias externas.
//
// Características:
//  · Icono en la barra de menús con % de RAM + mini-gráfica (modo compacto)
//  · Panel con gráfica, memoria comprimida, libre y presión
//  · Top 5 de procesos con cierre directo desde el menú
//  · Gestor de procesos: memoria real, CPU %, tendencia, columnas ordenables
//  · Agrupar por aplicación, cierre en lote, gráfica por proceso (hover)
//  · Protección de procesos críticos del sistema
//  · Atajos: ⌫ cerrar · ⇧⌫ forzar · ⌘R refrescar · ⌘F buscar
//  · Exportar lista a CSV
//  · Notificaciones nativas (con aviso flotante de respaldo)
//  · Detector de fugas · Histórico de 1 h · Atajo global ⌥⌘M
//  · Interfaz en español e inglés
//  · Ajustes + preferencias persistentes

import AppKit
import Darwin
import ServiceManagement
import Carbon.HIToolbox
import UserNotifications
import UniformTypeIdentifiers

// MARK: - Localización (es / en)

enum L10n {
    static var language: String {
        let stored = UserDefaults.standard.string(forKey: "language") ?? "auto"
        if stored == "es" { return "es" }
        if stored == "en" { return "en" }
        let first = Locale.preferredLanguages.first ?? "en"
        return first.lowercased().hasPrefix("es") ? "es" : "en"
    }
}

func tr(_ es: String, _ en: String) -> String {
    L10n.language == "es" ? es : en
}

// MARK: - Modelo

struct MemStats {
    let total: UInt64
    let used: UInt64
    let compressed: UInt64
    let free: UInt64

    var pct: Double { total > 0 ? Double(used) / Double(total) * 100 : 0 }

    static let empty = MemStats(total: 0, used: 0, compressed: 0, free: 0)
}

struct ProcInfo {
    let pid: Int32
    let name: String
    let path: String?
    let icon: NSImage?
    let mem: UInt64
    let cpu: Double
    let trend: Int // 1 sube, -1 baja, 0 estable
}

/// Fila mostrada en la tabla: un proceso individual o un grupo por app.
struct ProcRow {
    let name: String
    let icon: NSImage?
    let mem: UInt64
    let cpu: Double
    let trend: Int
    let pid: Int32          // pid representativo (PID mostrado)
    let isGroup: Bool
    let groupCount: Int
    let mainPid: Int32      // pid al que se le manda la señal
    let critical: Bool
    let tooltip: String

    var killPid: Int32 { isGroup ? mainPid : pid }
}

// MARK: - Procesos críticos del sistema (protegidos)

let criticalProcesses: Set<String> = [
    "kernel_task", "launchd", "windowserver", "loginwindow", "dock",
    "systemuiserver", "finder", "pboard", "securityagent", "coreservicesd",
    "cfprefsd", "powerd", "hidd", "configd",
]

func isCritical(_ name: String) -> Bool {
    criticalProcesses.contains(name.lowercased())
}

// MARK: - Recogida de datos del sistema

func currentMemStats() -> MemStats {
    var stats = vm_statistics64()
    var count = UInt32(MemoryLayout<vm_statistics64_data_t>.size / MemoryLayout<integer_t>.size)
    let kr = withUnsafeMutableBytes(of: &stats) {
        host_statistics64(mach_host_self(), HOST_VM_INFO64,
                          $0.baseAddress!.assumingMemoryBound(to: integer_t.self), &count)
    }
    guard kr == KERN_SUCCESS else { return .empty }
    let page = UInt64(vm_page_size)
    let active = UInt64(stats.active_count) * page
    let wire = UInt64(stats.wire_count) * page
    let comp = UInt64(stats.compressor_page_count) * page
    let free = (UInt64(stats.free_count) + UInt64(stats.speculative_count)) * page
    let total = UInt64(ProcessInfo.processInfo.physicalMemory)
    return MemStats(total: total, used: active + wire + comp, compressed: comp, free: free)
}

/// Uso de un proceso: memoria real (phys_footprint, igual que el Monitor de
/// Actividad) y tiempo total de CPU acumulado (user + system).
func processUsage(_ pid: Int32) -> (footprint: UInt64, cpuTotal: UInt64)? {
    var info: rusage_info_current? = nil
    let r = withUnsafeMutablePointer(to: &info) { ptr -> Int32 in
        proc_pid_rusage(pid, RUSAGE_INFO_CURRENT,
                        UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: rusage_info_t?.self))
    }
    guard r == 0, let i = info else { return nil }
    return (i.ri_phys_footprint, i.ri_user_time &+ i.ri_system_time)
}

/// Devuelve la raíz del paquete .app que contiene una ruta de ejecutable.
func appBundlePath(_ path: String) -> String? {
    var comps = path.split(separator: "/").map(String.init)
    var idx: Int? = nil
    for (i, c) in comps.enumerated() where c.hasSuffix(".app") { idx = i }
    guard let i = idx else { return nil }
    comps.removeSubrange((i + 1)...)
    return "/" + comps.joined(separator: "/")
}

// MARK: - Muestreador de procesos (CPU %, tendencia y detector de fugas)

@MainActor
final class ProcessSampler {
    static let shared = ProcessSampler()
    private(set) var procs: [ProcInfo] = []

    private var lastCpu: [Int32: (tot: UInt64, wall: Double)] = [:]
    private var lastMem: [Int32: UInt64] = [:]

    // Historia de memoria por PID (última hora; alimenta el detector de
    // fugas y la gráfica al pasar el ratón)
    private var leakHistory: [Int32: [(t: Double, mem: UInt64)]] = [:]
    private var announcedLeaks: [Int32: Double] = [:]

    func sample() -> [ProcInfo] {
        let now = Date().timeIntervalSinceReferenceDate
        var newCpu: [Int32: (tot: UInt64, wall: Double)] = [:]
        var newMem: [Int32: UInt64] = [:]
        var names: [Int32: String] = [:]
        var out: [ProcInfo] = []

        let count = proc_listallpids(nil, 0)
        guard count > 0 else { return procs }
        var pids = [Int32](repeating: 0, count: Int(count))
        let n = proc_listallpids(&pids, Int32(count) * Int32(MemoryLayout<Int32>.size))
        guard n > 0 else { return procs }

        var pathBuf = [CChar](repeating: 0, count: 4096) // PROC_PIDPATHINFO_MAXSIZE
        var nameBuf = [CChar](repeating: 0, count: 256)
        out.reserveCapacity(Int(n))

        for i in 0..<Int(n) {
            let pid = pids[i]
            guard pid > 0, let usage = processUsage(pid), usage.footprint > 1 << 20 else { continue }
            let mem = usage.footprint

            let cpu: Double
            if let prev = lastCpu[pid] {
                let dw = max(now - prev.wall, 0.05)
                cpu = min(max(Double(usage.cpuTotal &- prev.tot) / (dw * 1_000_000_000) * 100, 0), 400)
            } else {
                cpu = 0
            }
            newCpu[pid] = (usage.cpuTotal, now)

            let trend: Int
            if let prevMem = lastMem[pid] {
                trend = mem > prevMem + prevMem / 20 ? 1 : (mem < prevMem - prevMem / 20 ? -1 : 0)
            } else {
                trend = 0
            }
            newMem[pid] = mem

            var path: String? = nil
            var name = ""
            var icon: NSImage? = nil
            if proc_pidpath(pid, &pathBuf, 4096) > 0 {
                path = String(cString: pathBuf)
                name = (path! as NSString).lastPathComponent
                icon = NSWorkspace.shared.icon(forFile: path!)
            }
            if proc_name(pid, &nameBuf, 256) > 0, name.isEmpty {
                name = String(cString: nameBuf)
            }
            if let app = NSRunningApplication(processIdentifier: pid) {
                if let loc = app.localizedName, !loc.isEmpty { name = loc }
                icon = app.icon ?? icon
            }
            icon = icon ?? NSWorkspace.shared.icon(for: .application)
            name = name.isEmpty ? "pid \(pid)" : name
            names[pid] = name
            out.append(ProcInfo(pid: pid, name: name, path: path, icon: icon,
                                mem: mem, cpu: cpu, trend: trend))
        }
        lastCpu = newCpu
        lastMem = newMem
        procs = out.sorted { $0.mem > $1.mem }

        // --- Historia de memoria + detector de fugas ---
        for (pid, mem) in newMem {
            leakHistory[pid, default: []].append((now, mem))
        }
        leakHistory = leakHistory.filter { newMem[$0.key] != nil }
        for (pid, hist) in leakHistory {
            leakHistory[pid] = hist.filter { now - $0.t < 3600 }
        }
        for (pid, when) in announcedLeaks where now - when > 1800 {
            announcedLeaks.removeValue(forKey: pid)
        }
        checkLeaks(now: now, names: names)
        return procs
    }

    /// Historia de memoria de un proceso (gráfica al pasar el ratón).
    func memHistory(pid: Int32) -> [(t: Double, mem: UInt64)] {
        leakHistory[pid] ?? []
    }

    /// Un proceso "fuga" si crece ≥ 40 MB/min de forma sostenida durante
    /// ≥ 10 minutos y en total ≥ 200 MB. Se avisa una vez cada 30 min.
    private func checkLeaks(now: Double, names: [Int32: String]) {
        for (pid, hist) in leakHistory {
            guard hist.count >= 8, let first = hist.first, let last = hist.last else { continue }
            let spanMin = (last.t - first.t) / 60
            guard spanMin >= 10 else { continue }
            let growthMB = Double(Int64(last.mem) - Int64(first.mem)) / (1024 * 1024)
            let rate = growthMB / spanMin
            guard rate >= 40, growthMB >= 200, announcedLeaks[pid] == nil else { continue }
            announcedLeaks[pid] = now
            let name = names[pid] ?? "pid \(pid)"
            Notifier.shared.notify(
                title: tr("Posible fuga de memoria", "Possible memory leak"),
                body: tr("«\(name)» está creciendo ~\(Int(rate.rounded())) MB/min. Considera reiniciarlo.",
                         "“\(name)” is growing ~\(Int(rate.rounded())) MB/min. Consider restarting it."),
                color: .systemOrange)
        }
    }
}

// MARK: - Utilidades

let byteFormatter: ByteCountFormatter = {
    let f = ByteCountFormatter()
    f.countStyle = .memory
    return f
}()

func pressureColor(_ pct: Double) -> NSColor {
    if pct < 70 { return NSColor.systemGreen }
    if pct < 85 { return NSColor.systemYellow }
    return NSColor.systemRed
}

func pressureLabel(_ pct: Double) -> String {
    if pct < 70 { return tr("Normal", "Normal") }
    if pct < 85 { return tr("Alta", "High") }
    return tr("Crítica", "Critical")
}

func gb(_ bytes: UInt64) -> String {
    byteFormatter.string(fromByteCount: Int64(bytes))
}

// MARK: - Monitor central (muestreo periódico + histórico + avisos)

@MainActor
final class MemoryMonitor {
    static let shared = MemoryMonitor()
    static let didRefresh = Notification.Name("RamMonitor.didRefresh")

    private(set) var stats: MemStats = .empty
    private(set) var samples: [Double] = []              // mini-gráficas (90 puntos)
    private(set) var history: [(t: Date, pct: Double)] = [] // histórico de 2 h
    private var timer: Timer?
    private var lastAlert = Date.distantPast

    var interval: Double {
        didSet {
            guard oldValue != interval else { return }
            UserDefaults.standard.set(interval, forKey: "refreshInterval")
            restartTimer()
        }
    }
    var alertsEnabled: Bool {
        didSet { UserDefaults.standard.set(alertsEnabled, forKey: "alertsEnabled") }
    }
    var alertThreshold: Double {
        didSet { UserDefaults.standard.set(alertThreshold, forKey: "alertThreshold") }
    }

    init() {
        let d = UserDefaults.standard
        d.register(defaults: [
            "refreshInterval": 2.0,
            "alertsEnabled": true,
            "alertThreshold": 85.0,
            "sparkInBar": true,
            "filterMode": 0,
            "groupByApp": false,
            "nativeNotifications": true,
            "compactIcon": false,
            "language": "auto",
        ])
        interval = d.double(forKey: "refreshInterval")
        alertsEnabled = d.bool(forKey: "alertsEnabled")
        alertThreshold = d.double(forKey: "alertThreshold")
    }

    func start() {
        refresh()
        restartTimer()
    }

    private func restartTimer() {
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: interval, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in self?.refresh() }
        }
    }

    func refresh() {
        stats = currentMemStats()
        samples.append(stats.pct)
        if samples.count > 90 { samples.removeFirst(samples.count - 90) }
        history.append((Date(), stats.pct))
        if history.count > 3600 { history.removeFirst(history.count - 3600) } // ~2 h a 2 s
        NotificationCenter.default.post(name: Self.didRefresh, object: nil)
        checkAlert()
    }

    private func checkAlert() {
        guard alertsEnabled, stats.pct >= alertThreshold else { return }
        // no molestar más de una vez cada 10 minutos
        guard Date().timeIntervalSince(lastAlert) > 600 else { return }
        lastAlert = Date()
        Notifier.shared.notify(
            title: tr("Presión de memoria alta", "High memory pressure"),
            body: tr("RAM al \(Int(stats.pct.rounded())) % — cierra lo que no uses desde RamMonitor.",
                     "RAM at \(Int(stats.pct.rounded()))% — close what you don't use from RamMonitor."),
            color: pressureColor(stats.pct))
    }
}

// MARK: - Notificaciones (nativas con respaldo flotante)

final class NotifierDelegate: NSObject, UNUserNotificationCenterDelegate {
    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                willPresent notification: UNNotification) async
        -> UNNotificationPresentationOptions {
        [.banner]
    }
}

@MainActor
final class Notifier {
    static let shared = Notifier()
    private let center = UNUserNotificationCenter.current()
    private let delegate = NotifierDelegate()

    init() {
        center.delegate = delegate
    }

    func notify(title: String, body: String, color: NSColor) {
        let useNative = UserDefaults.standard.bool(forKey: "nativeNotifications")
        guard useNative else {
            AlertBanner.show(title: title, body: body, color: color)
            return
        }
        Task { @MainActor in
            let granted = (try? await center.requestAuthorization(options: [.alert])) ?? false
            guard granted else {
                AlertBanner.show(title: title, body: body, color: color)
                return
            }
            let content = UNMutableNotificationContent()
            content.title = title
            content.body = body
            let req = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
            do {
                try await center.add(req)
            } catch {
                AlertBanner.show(title: title, body: body, color: color)
            }
        }
    }}

// MARK: - Aviso flotante de respaldo

final class BannerContentView: NSView {
    let title: String
    let body: String
    let color: NSColor

    init(title: String, body: String, color: NSColor) {
        self.title = title
        self.body = body
        self.color = color
        super.init(frame: NSRect(x: 0, y: 0, width: 380, height: 78))
    }
    required init?(coder: NSCoder) { fatalError() }

    override func draw(_ dirtyRect: NSRect) {
        let bg = NSBezierPath(roundedRect: bounds, xRadius: 13, yRadius: 13)
        NSColor.windowBackgroundColor.withAlphaComponent(0.97).setFill()
        bg.fill()
        color.withAlphaComponent(0.9).setStroke()
        bg.lineWidth = 1.5
        bg.stroke()

        let circle = NSBezierPath(ovalIn: NSRect(x: 18, y: bounds.midY - 9, width: 18, height: 18))
        color.setFill()
        circle.fill()
        ("!" as NSString).draw(
            at: NSPoint(x: 22, y: bounds.midY - 6),
            withAttributes: [
                .font: NSFont.systemFont(ofSize: 13, weight: .bold),
                .foregroundColor: NSColor.white,
            ])

        (title as NSString).draw(
            at: NSPoint(x: 46, y: bounds.midY + 2),
            withAttributes: [
                .font: NSFont.systemFont(ofSize: 13, weight: .semibold),
                .foregroundColor: NSColor.labelColor,
            ])
        let bodyAttrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.systemFont(ofSize: 11),
            .foregroundColor: NSColor.secondaryLabelColor,
        ]
        let maxW = bounds.width - 46 - 12
        let br = (body as NSString).boundingRect(
            with: NSSize(width: maxW, height: 40),
            options: [.usesLineFragmentOrigin],
            attributes: bodyAttrs)
        (body as NSString).draw(
            with: NSRect(x: 46, y: bounds.midY - 4 - br.height, width: maxW, height: br.height + 4),
            options: [.usesLineFragmentOrigin],
            attributes: bodyAttrs)

        (tr("Clic para descartar", "Click to dismiss") as NSString).draw(
            at: NSPoint(x: bounds.maxX - 108, y: 8),
            withAttributes: [
                .font: NSFont.systemFont(ofSize: 9),
                .foregroundColor: NSColor.tertiaryLabelColor,
            ])
    }

    override func mouseDown(with event: NSEvent) {
        window?.orderOut(nil)
    }
}

@MainActor
final class AlertBanner {
    private static var current: NSPanel?

    static func show(title: String, body: String, color: NSColor) {
        current?.orderOut(nil)
        let content = BannerContentView(title: title, body: body, color: color)
        let panel = NSPanel(contentRect: content.frame,
                            styleMask: [.borderless, .nonactivatingPanel],
                            backing: .buffered, defer: false)
        panel.level = .floating
        panel.backgroundColor = .clear
        panel.isOpaque = false
        panel.hasShadow = true
        panel.isReleasedWhenClosed = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.contentView = content
        if let screen = NSScreen.main {
            let visible = screen.visibleFrame
            panel.setFrameOrigin(NSPoint(
                x: visible.maxX - content.frame.width - 16,
                y: visible.maxY - content.frame.height - 10))
        }
        panel.orderFrontRegardless()
        current = panel
        DispatchQueue.main.asyncAfter(deadline: .now() + 8) { [weak panel] in
            panel?.orderOut(nil)
        }
    }
}

// MARK: - Panel de cabecera (dentro del menú de la barra)

final class HeaderPanelView: NSView {
    static let width: CGFloat = 300
    static let height: CGFloat = 210

    init() {
        super.init(frame: NSRect(x: 0, y: 0, width: Self.width, height: Self.height))
    }
    required init?(coder: NSCoder) { fatalError() }

    override var isFlipped: Bool { true }

    override func draw(_ dirtyRect: NSRect) {
        let stats = MainActor.assumeIsolated { MemoryMonitor.shared.stats }
        let samples = MainActor.assumeIsolated { MemoryMonitor.shared.samples }
        guard stats.total > 0 else { return }
        let pct = stats.pct
        let color = pressureColor(pct)
        let inset: CGFloat = 14
        var y: CGFloat = 12

        let spanSec = Double(samples.count) * MainActor.assumeIsolated { MemoryMonitor.shared.interval }
        let spanLabel = spanSec < 90
            ? tr("Últimos \(Int(spanSec.rounded())) seg", "Last \(Int(spanSec.rounded())) sec")
            : tr("Últimos \(Int((spanSec / 60).rounded())) min", "Last \(Int((spanSec / 60).rounded())) min")
        (tr("MEMORIA DEL SISTEMA   ·   GRÁFICA DE \(spanLabel.uppercased())",
            "SYSTEM MEMORY   ·   CHART OF \(spanLabel.uppercased())") as NSString).draw(
            at: NSPoint(x: inset, y: y),
            withAttributes: [
                .font: NSFont.systemFont(ofSize: 9, weight: .semibold),
                .foregroundColor: NSColor.secondaryLabelColor,
            ])
        y += 20

        let bigAttrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.monospacedDigitSystemFont(ofSize: 30, weight: .bold),
            .foregroundColor: color,
        ]
        ("\(Int(pct.rounded())) %" as NSString).draw(
            at: NSPoint(x: inset, y: y), withAttributes: bigAttrs)
        let totalStr = tr("\(gb(stats.used)) de \(gb(stats.total)) en uso",
                          "\(gb(stats.used)) of \(gb(stats.total)) in use")
        let tw = (totalStr as NSString).size(
            withAttributes: [.font: NSFont.systemFont(ofSize: 11)]).width
        (totalStr as NSString).draw(
            at: NSPoint(x: Self.width - inset - tw, y: y + 12),
            withAttributes: [
                .font: NSFont.systemFont(ofSize: 11),
                .foregroundColor: NSColor.secondaryLabelColor,
            ])
        y += 44

        let barRect = NSRect(x: inset, y: y, width: Self.width - inset * 2, height: 10)
        NSColor.tertiaryLabelColor.withAlphaComponent(0.25).setFill()
        NSBezierPath(roundedRect: barRect, xRadius: 5, yRadius: 5).fill()
        var fill = barRect
        fill.size.width = max(8, barRect.width * CGFloat(pct / 100))
        color.setFill()
        NSBezierPath(roundedRect: fill, xRadius: 5, yRadius: 5).fill()
        y += 20

        (tr("GRÁFICA DE USO", "USAGE CHART") as NSString).draw(
            at: NSPoint(x: inset, y: y),
            withAttributes: [
                .font: NSFont.systemFont(ofSize: 9, weight: .semibold),
                .foregroundColor: NSColor.tertiaryLabelColor,
            ])
        y += 14
        let graphRect = NSRect(x: inset, y: y, width: Self.width - inset * 2, height: 46)
        NSColor.tertiaryLabelColor.withAlphaComponent(0.12).setFill()
        NSBezierPath(roundedRect: graphRect, xRadius: 6, yRadius: 6).fill()

        NSColor.tertiaryLabelColor.withAlphaComponent(0.25).setStroke()
        for f in [0.25, 0.5, 0.75] {
            let gy = graphRect.minY + graphRect.height * CGFloat(1 - f)
            let line = NSBezierPath()
            line.move(to: NSPoint(x: graphRect.minX, y: gy))
            line.line(to: NSPoint(x: graphRect.maxX, y: gy))
            line.lineWidth = 0.5
            line.stroke()
        }

        if samples.count > 1 {
            let path = NSBezierPath()
            for (i, s) in samples.enumerated() {
                let x = graphRect.minX + graphRect.width * CGFloat(i) / CGFloat(max(samples.count - 1, 60))
                let yy = graphRect.minY + graphRect.height * CGFloat(1 - min(max(s / 100, 0), 1)) * 0.92
                if i == 0 { path.move(to: NSPoint(x: x, y: yy)) }
                else { path.line(to: NSPoint(x: x, y: yy)) }
            }
            color.setStroke()
            path.lineWidth = 1.6
            path.stroke()

            let fillPath = path.copy() as! NSBezierPath
            fillPath.line(to: NSPoint(x: graphRect.maxX, y: graphRect.minY))
            fillPath.line(to: NSPoint(x: graphRect.minX, y: graphRect.minY))
            fillPath.close()
            color.withAlphaComponent(0.15).setFill()
            fillPath.fill()
        }
        y += graphRect.height + 12

        let details = tr("Comprimida \(gb(stats.compressed))   ·   Libre \(gb(stats.free))   ·   Presión: \(pressureLabel(pct))",
                         "Compressed \(gb(stats.compressed))   ·   Free \(gb(stats.free))   ·   Pressure: \(pressureLabel(pct))")
        (details as NSString).draw(
            at: NSPoint(x: inset, y: y),
            withAttributes: [
                .font: NSFont.systemFont(ofSize: 10.5),
                .foregroundColor: NSColor.secondaryLabelColor,
            ])
        y += 18
        let tip = tr("macOS mantiene la RAM ocupada a propósito (caché). No es un problema.",
                     "macOS keeps RAM occupied on purpose (cache). It's not a problem.")
        (tip as NSString).draw(
            at: NSPoint(x: inset, y: y),
            withAttributes: [
                .font: NSFont.systemFont(ofSize: 9.5),
                .foregroundColor: NSColor.tertiaryLabelColor,
            ])
    }
}

// MARK: - Renderizado del icono de la barra (% + mini-gráfica)

func drawSpark(_ samples: [Double], in rect: NSRect, color: NSColor) {
    guard samples.count > 1 else { return }
    let lo = samples.min()! - 2
    var hi = samples.max()! + 2
    if hi - lo < 6 { hi = lo + 6 }
    let path = NSBezierPath()
    for (i, s) in samples.enumerated() {
        let x = rect.minX + rect.width * CGFloat(i) / CGFloat(max(samples.count - 1, 60))
        let f = CGFloat((min(max(s, lo), hi) - lo) / (hi - lo))
        let y = rect.minY + rect.height * f
        if i == 0 { path.move(to: NSPoint(x: x, y: y)) }
        else { path.line(to: NSPoint(x: x, y: y)) }
    }
    color.setStroke()
    path.lineWidth = 1.5
    path.lineCapStyle = .round
    path.lineJoinStyle = .round
    path.stroke()
}

func renderStatusImage(pct: Double, samples: [Double], showGraph: Bool, compact: Bool) -> NSImage {
    let scale: CGFloat = 2.0
    let font = NSFont.monospacedDigitSystemFont(ofSize: compact ? 10 : 11, weight: .medium)
    let text = "\(Int(pct.rounded()))%"
    let textAttr: [NSAttributedString.Key: Any] = [
        .font: font,
        .foregroundColor: pressureColor(pct),
    ]
    let textSize = (text as NSString).size(withAttributes: textAttr)
    let sparkW: CGFloat = showGraph ? (compact ? 38 : 52) : 0
    let sparkH: CGFloat = compact ? 12 : 15
    let gap: CGFloat = showGraph ? 6 : 0
    let w = ceil(textSize.width) + 2 + sparkW + gap
    let h: CGFloat = 22

    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil, pixelsWide: Int(w * scale), pixelsHigh: Int(h * scale),
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: NSColorSpaceName.deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    rep.size = NSSize(width: w, height: h)
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    if showGraph {
        drawSpark(samples, in: NSRect(x: 0, y: (h - sparkH) / 2, width: sparkW, height: sparkH),
                  color: pressureColor(pct))
    }
    (text as NSString).draw(
        at: NSPoint(x: sparkW + gap, y: (h - textSize.height) / 2), withAttributes: textAttr)
    NSGraphicsContext.restoreGraphicsState()

    let img = NSImage(size: rep.size)
    img.addRepresentation(rep)
    return img
}

// MARK: - Atajo global ⌥⌘M (Carbon, sin permisos extra)

final class HotKeyCenter {
    static let shared = HotKeyCenter()
    private var hotKeyRef: EventHotKeyRef?

    func registerToggle() {
        let hotKeyID = EventHotKeyID(signature: OSType(0x524D_484B), id: 1) // 'RMHK'
        var eventType = EventTypeSpec(
            eventClass: OSType(kEventClassKeyboard),
            eventKind: UInt32(kEventHotKeyPressed))
        let handler: EventHandlerUPP = { _, _, _ in
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    WindowController.shared.toggleManager()
                }
            }
            return noErr
        }
        InstallEventHandler(GetApplicationEventTarget(), handler, 1, &eventType, nil, nil)
        RegisterEventHotKey(UInt32(kVK_ANSI_M), UInt32(optionKey | cmdKey),
                            hotKeyID, GetApplicationEventTarget(), 0, &hotKeyRef)
    }
}

// MARK: - Elemento de la barra de menús

@MainActor
final class StatusBarController: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var statusItem: NSStatusItem!
    private let headerView = HeaderPanelView()
    private var loginMenuItem: NSMenuItem!
    private var topItems: [NSMenuItem] = []

    func install() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        rebuildMenu()
        updateTitle()
        HotKeyCenter.shared.registerToggle()
        MemoryMonitor.shared.start()
        NotificationCenter.default.addObserver(
            forName: MemoryMonitor.didRefresh, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.updateTitle()
                self?.headerView.needsDisplay = true
            }
        }
    }

    private func updateTitle() {
        let stats = MemoryMonitor.shared.stats
        guard stats.total > 0 else { return }
        let pct = stats.pct
        let showGraph = UserDefaults.standard.bool(forKey: "sparkInBar")
        let compact = UserDefaults.standard.bool(forKey: "compactIcon")
        statusItem.button?.image = renderStatusImage(
            pct: pct, samples: MemoryMonitor.shared.samples,
            showGraph: showGraph, compact: compact)
        statusItem.button?.title = ""
        statusItem.button?.toolTip = "RamMonitor · RAM \(Int(pct.rounded())) %"
    }

    private func rebuildMenu() {
        let menu = NSMenu()

        let headerItem = NSMenuItem()
        headerItem.view = headerView
        headerItem.isEnabled = false
        menu.addItem(headerItem)
        menu.addItem(.separator())

        let topTitle = NSMenuItem(
            title: tr("TOP 5 POR MEMORIA (clic para cerrar)", "TOP 5 BY MEMORY (click to quit)"),
            action: nil, keyEquivalent: "")
        topTitle.isEnabled = false
        menu.addItem(topTitle)

        for _ in 0..<5 {
            let item = NSMenuItem(title: "…", action: #selector(killTop(_:)), keyEquivalent: "")
            item.target = self
            item.isEnabled = false
            topItems.append(item)
            menu.addItem(item)
        }
        menu.addItem(.separator())

        let open = NSMenuItem(title: tr("Abrir gestor de procesos…", "Open process manager…"),
                              action: #selector(openManager), keyEquivalent: "o")
        open.target = self
        menu.addItem(open)

        let history = NSMenuItem(title: tr("Ver histórico (1 h)…", "View history (1 h)…"),
                                 action: #selector(showHistory), keyEquivalent: "h")
        history.target = self
        menu.addItem(history)

        let purge = NSMenuItem(title: tr("Purgar caché de disco…", "Purge disk cache…"),
                               action: #selector(purgeCache), keyEquivalent: "p")
        purge.target = self
        menu.addItem(purge)

        let export = NSMenuItem(title: tr("Exportar lista (CSV)…", "Export list (CSV)…"),
                                action: #selector(exportList), keyEquivalent: "e")
        export.target = self
        menu.addItem(export)

        menu.addItem(.separator())

        let about = NSMenuItem(title: tr("Acerca de RamMonitor", "About RamMonitor"),
                               action: #selector(showAbout), keyEquivalent: "")
        about.target = self
        menu.addItem(about)

        let settings = NSMenuItem(title: tr("Ajustes…", "Settings…"),
                                  action: #selector(openSettings), keyEquivalent: ",")
        settings.target = self
        menu.addItem(settings)

        loginMenuItem = NSMenuItem(title: tr("Iniciar al arrancar", "Launch at login"),
                                   action: #selector(toggleLogin(_:)), keyEquivalent: "")
        loginMenuItem.target = self
        if #available(macOS 13, *) {
            loginMenuItem.state = SMAppService.mainApp.status == .enabled ? .on : .off
        } else {
            loginMenuItem.isEnabled = false
        }
        menu.addItem(loginMenuItem)

        let quit = NSMenuItem(title: tr("Salir de RamMonitor", "Quit RamMonitor"),
                              action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        menu.addItem(quit)

        menu.delegate = self
        statusItem.menu = menu
    }

    func menuWillOpen(_ menu: NSMenu) {
        MemoryMonitor.shared.refresh()
        headerView.needsDisplay = true
        updateTopItems()
    }

    private func updateTopItems() {
        let top = ProcessSampler.shared.procs.prefix(5)
        for (i, item) in topItems.enumerated() {
            if i < top.count {
                let p = top[i]
                let critical = isCritical(p.name)
                item.title = "\(p.name)  ·  \(byteFormatter.string(fromByteCount: Int64(p.mem)))"
                    + (critical ? " 🔒" : "")
                item.image = p.icon
                item.representedObject = ["pid": Int(p.pid), "name": p.name]
                item.isEnabled = !critical
                item.isHidden = false
            } else {
                item.isHidden = true
            }
        }
    }

    @objc private func killTop(_ sender: NSMenuItem) {
        guard let info = sender.representedObject as? [String: Any],
              let pid = info["pid"] as? Int,
              let name = info["name"] as? String else { return }
        ProcessActions.confirmKill(pid: Int32(pid), name: name, sig: SIGTERM, from: nil)
    }

    @objc private func openManager() {
        WindowController.shared.showAndActivate()
    }

    @objc private func showHistory() {
        WindowController.shared.showHistory()
    }

    @objc private func exportList() {
        WindowController.shared.exportCSV()
    }

    @objc private func openSettings() {
        WindowController.shared.showSettings()
    }

    @objc private func showAbout() {
        WindowController.shared.showAbout()
    }

    @objc private func purgeCache() {
        ProcessActions.purgeCache(from: nil)
    }

    @objc private func toggleLogin(_ sender: NSMenuItem) {
        guard #available(macOS 13, *) else { return }
        do {
            if sender.state == .off {
                try SMAppService.mainApp.register()
                sender.state = .on
            } else {
                try SMAppService.mainApp.unregister()
                sender.state = .off
            }
        } catch {
            let alert = NSAlert()
            alert.messageText = tr("No se pudo cambiar el arranque automático", "Could not change launch at login")
            alert.informativeText = error.localizedDescription
            alert.runModal()
        }
    }

    /// Aplica el idioma nuevo: cierra ventanas y reconstruye la UI.
    func applyLanguage() {
        WindowController.shared.invalidateUI()
        rebuildMenu()
        updateTitle()
    }
}

// MARK: - Acciones sobre procesos (cerrar / forzar / lote / purgar)

@MainActor
enum ProcessActions {
    static func confirmKill(pid: Int32, name: String, sig: Int32, from view: NSView?) {
        if isCritical(name) {
            let a = NSAlert()
            a.messageText = tr("Proceso crítico del sistema", "Critical system process")
            a.informativeText = tr(
                "«\(name)» es esencial para macOS y está protegido: cerrarlo podría cerrar tu sesión o dejar el sistema inestable.",
                "“\(name)” is essential to macOS and is protected: quitting it could end your session or destabilize the system.")
            a.runModal()
            return
        }
        let alert = NSAlert()
        alert.messageText = sig == SIGTERM
            ? tr("¿Cerrar «\(name)»?", "Quit “\(name)”?")
            : tr("¿Forzar cierre de «\(name)»?", "Force quit “\(name)”?")
        alert.informativeText = sig == SIGTERM
            ? tr("Se le pedirá al proceso que se cierre de forma ordenada (puede guardar cambios).",
                 "The process will be asked to quit gracefully (it may save changes).")
            : tr("El proceso se terminará inmediatamente y podría perder datos sin guardar.",
                 "The process will be terminated immediately and unsaved data may be lost.")
        alert.addButton(withTitle: sig == SIGTERM ? tr("Cerrar", "Quit") : tr("Forzar cierre", "Force quit"))
        alert.addButton(withTitle: tr("Cancelar", "Cancel"))
        if sig == SIGKILL { alert.alertStyle = .warning }

        let finish: (NSApplication.ModalResponse) -> Void = { resp in
            guard resp == .alertFirstButtonReturn else { return }
            if kill(pid, sig) != 0 {
                let err = errno
                let a = NSAlert()
                if err == EPERM {
                    a.messageText = tr("Sin permisos", "No permission")
                    a.informativeText = tr(
                        "«\(name)» pertenece a otro usuario o al sistema. Ejecuta RamMonitor con sudo, o ciérralo desde una sesión de administrador.",
                        "“\(name)” belongs to another user or to the system. Run RamMonitor with sudo, or quit it from an admin session.")
                } else {
                    a.messageText = tr("No se pudo cerrar el proceso", "Could not quit the process")
                    a.informativeText = String(cString: strerror(err))
                }
                a.runModal()
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                MainActor.assumeIsolated {
                    MemoryMonitor.shared.refresh()
                }
            }
        }

        if let view = view, let win = view.window {
            alert.beginSheetModal(for: win, completionHandler: finish)
        } else {
            finish(alert.runModal())
        }
    }

    /// Cierra en lote (uno o varios). Para grupos, manda la señal al
    /// proceso principal de la app. Omite procesos críticos protegidos.
    static func confirmKillBatch(_ rows: [ProcRow], sig: Int32, from view: NSView?) {
        guard !rows.isEmpty else { return }
        if rows.count == 1 {
            confirmKill(pid: rows[0].killPid, name: rows[0].name, sig: sig, from: view)
            return
        }
        let protectedRows = rows.filter { $0.critical }
        let killable = rows.filter { !$0.critical }
        if killable.isEmpty {
            let a = NSAlert()
            a.messageText = tr("Procesos críticos protegidos", "Protected critical processes")
            a.informativeText = tr(
                "Todos los procesos seleccionados son críticos del sistema y están protegidos.",
                "All selected processes are critical to the system and are protected.")
            a.runModal()
            return
        }

        let verb = sig == SIGTERM ? tr("Cerrar", "Quit") : tr("Forzar cierre de", "Force quit")
        let alert = NSAlert()
        alert.messageText = tr("¿\(verb) \(killable.count) procesos?", "\(verb) \(killable.count) processes?")
        var preview = killable.prefix(6).map { "· \($0.name)" }.joined(separator: "\n")
        if killable.count > 6 { preview += "\n… " + tr("y \(killable.count - 6) más", "and \(killable.count - 6) more") }
        if !protectedRows.isEmpty {
            preview += "\n" + tr("🔒 Se omitirán \(protectedRows.count) procesos críticos protegidos.",
                                 "🔒 \(protectedRows.count) protected critical processes will be skipped.")
        }
        alert.informativeText = preview
        alert.addButton(withTitle: sig == SIGTERM ? tr("Cerrar \(killable.count)", "Quit \(killable.count)")
                                                  : tr("Forzar \(killable.count)", "Force \(killable.count)"))
        alert.addButton(withTitle: tr("Cancelar", "Cancel"))
        if sig == SIGKILL { alert.alertStyle = .warning }

        let finish: (NSApplication.ModalResponse) -> Void = { resp in
            guard resp == .alertFirstButtonReturn else { return }
            var fails: [(String, Int32)] = []
            for row in killable {
                if kill(row.killPid, sig) != 0 {
                    fails.append((row.name, errno))
                }
            }
            if !fails.isEmpty || !protectedRows.isEmpty {
                let a = NSAlert()
                if fails.isEmpty {
                    a.messageText = tr("Procesos cerrados", "Processes quit")
                } else {
                    a.messageText = tr("No se pudieron cerrar \(fails.count) de \(killable.count)",
                                       "Could not quit \(fails.count) of \(killable.count)")
                    a.alertStyle = .warning
                }
                var detail = fails.prefix(6).map { name, err -> String in
                    "· \(name) — \(err == EPERM ? tr("sin permisos", "no permission") : String(cString: strerror(err)))"
                }.joined(separator: "\n")
                if fails.count > 6 { detail += "\n… " + tr("y \(fails.count - 6) más", "and \(fails.count - 6) more") }
                if !protectedRows.isEmpty {
                    if !detail.isEmpty { detail += "\n" }
                    detail += tr("🔒 Omitidos: \(protectedRows.map { $0.name }.joined(separator: ", "))",
                                 "🔒 Skipped: \(protectedRows.map { $0.name }.joined(separator: ", "))")
                }
                a.informativeText = detail
                a.runModal()
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                MainActor.assumeIsolated {
                    MemoryMonitor.shared.refresh()
                }
            }
        }

        if let view = view, let win = view.window {
            alert.beginSheetModal(for: win, completionHandler: finish)
        } else {
            finish(alert.runModal())
        }
    }

    static func purgeCache(from view: NSView?, completion: (() -> Void)? = nil) {
        let exe = ["/usr/sbin/purge", "/usr/bin/purge"].first {
            FileManager.default.fileExists(atPath: $0)
        }
        guard let exe else {
            let alert = NSAlert()
            alert.messageText = tr("«purge» no está disponible en este sistema",
                                   "“purge” is not available on this system")
            alert.runModal()
            return
        }
        let script = "do shell script \"\(exe)\" with administrator privileges"

        Task.detached(priority: .userInitiated) {
            let osa = Process()
            osa.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            osa.arguments = ["-e", script]
            do {
                try osa.run()
                osa.waitUntilExit()
            } catch {
                await MainActor.run {
                    let alert = NSAlert()
                    alert.messageText = tr("No se pudo ejecutar la purga", "Could not run the purge")
                    alert.informativeText = error.localizedDescription
                    alert.runModal()
                }
            }
            await MainActor.run {
                MemoryMonitor.shared.refresh()
                completion?()
            }
        }
    }
}

// MARK: - Celdas de la tabla

final class NameCellView: NSView {
    let iconView = NSImageView()
    let label = NSTextField(labelWithString: "")

    override init(frame: NSRect) {
        super.init(frame: frame)
        let stack = NSStackView(views: [iconView, label])
        stack.orientation = .horizontal
        stack.spacing = 8
        stack.alignment = .centerY
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 6),
            stack.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor, constant: -6),
            stack.topAnchor.constraint(equalTo: topAnchor),
            stack.bottomAnchor.constraint(equalTo: bottomAnchor),
            iconView.widthAnchor.constraint(equalToConstant: 16),
            iconView.heightAnchor.constraint(equalToConstant: 16),
        ])
        label.lineBreakMode = .byTruncatingMiddle
    }
    required init?(coder: NSCoder) { fatalError() }
}

// MARK: - Gráfica flotante por proceso (hover)

final class ProcSparkView: NSView {
    let title: String
    let footer: String
    let points: [(t: Double, mem: UInt64)]

    init(title: String, footer: String, points: [(t: Double, mem: UInt64)]) {
        self.title = title
        self.footer = footer
        self.points = points
        super.init(frame: NSRect(x: 0, y: 0, width: 230, height: 96))
    }
    required init?(coder: NSCoder) { fatalError() }

    override var isFlipped: Bool { true }

    override func draw(_ dirtyRect: NSRect) {
        let inset: CGFloat = 10
        let bg = NSBezierPath(roundedRect: bounds, xRadius: 11, yRadius: 11)
        NSColor.windowBackgroundColor.withAlphaComponent(0.97).setFill()
        bg.fill()
        NSColor.separatorColor.setStroke()
        bg.lineWidth = 1
        bg.stroke()

        let valueStr = points.last.map { byteFormatter.string(fromByteCount: Int64($0.mem)) } ?? "—"
        let valueAttrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.monospacedDigitSystemFont(ofSize: 11, weight: .semibold),
            .foregroundColor: NSColor.labelColor,
        ]
        let vW = (valueStr as NSString).size(withAttributes: valueAttrs).width
        (valueStr as NSString).draw(
            at: NSPoint(x: bounds.width - inset - vW, y: 8), withAttributes: valueAttrs)

        let nameAttrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.systemFont(ofSize: 10.5, weight: .semibold),
            .foregroundColor: NSColor.labelColor,
        ]
        let nameMax = bounds.width - inset * 2 - vW - 8
        (title as NSString).draw(
            with: NSRect(x: inset, y: 8, width: nameMax, height: 14),
            options: [.truncatesLastVisibleLine, .usesLineFragmentOrigin],
            attributes: nameAttrs)

        let graphRect = NSRect(x: inset, y: 28, width: bounds.width - inset * 2, height: 40)
        NSColor.tertiaryLabelColor.withAlphaComponent(0.12).setFill()
        NSBezierPath(roundedRect: graphRect, xRadius: 5, yRadius: 5).fill()

        if points.count >= 2 {
            let lo = Double(points.min { $0.mem < $1.mem }!.mem) - 1_048_576
            var hi = Double(points.max { $0.mem < $1.mem }!.mem) + 1_048_576
            if hi - lo < 2_097_152 { hi = lo + 2_097_152 }
            let path = NSBezierPath()
            for (i, p) in points.enumerated() {
                let x = graphRect.minX + graphRect.width * CGFloat(i) / CGFloat(max(points.count - 1, 60))
                let f = CGFloat((Double(p.mem) - lo) / (hi - lo))
                let y = graphRect.minY + graphRect.height * (1 - min(max(f, 0), 1))
                if i == 0 { path.move(to: NSPoint(x: x, y: y)) }
                else { path.line(to: NSPoint(x: x, y: y)) }
            }
            NSColor.controlAccentColor.setStroke()
            path.lineWidth = 1.4
            path.stroke()

            let fillPath = path.copy() as! NSBezierPath
            fillPath.line(to: NSPoint(x: graphRect.maxX, y: graphRect.maxY))
            fillPath.line(to: NSPoint(x: graphRect.minX, y: graphRect.maxY))
            fillPath.close()
            NSColor.controlAccentColor.withAlphaComponent(0.14).setFill()
            fillPath.fill()
        } else {
            let msg = tr("Sin datos suficientes todavía", "Not enough data yet")
            let mw = (msg as NSString).size(
                withAttributes: [.font: NSFont.systemFont(ofSize: 10)]).width
            (msg as NSString).draw(
                at: NSPoint(x: graphRect.midX - mw / 2, y: graphRect.midY - 6),
                withAttributes: [
                    .font: NSFont.systemFont(ofSize: 10),
                    .foregroundColor: NSColor.tertiaryLabelColor,
                ])
        }

        var footerText = footer
        var footerColor = NSColor.secondaryLabelColor
        if points.count >= 2 {
            let diffMB = Double(Int64(points.last!.mem) - Int64(points.first!.mem)) / (1024 * 1024)
            let spanMin = Int(((points.last!.t - points.first!.t) / 60).rounded())
            let sign = diffMB >= 0 ? "+" : ""
            footerText = "\(sign)\(String(format: "%.1f", diffMB)) MB "
                + tr("en \(max(spanMin, 1)) min", "in \(max(spanMin, 1)) min")
            footerColor = diffMB > 1 ? .systemRed : (diffMB < -1 ? .systemGreen : .secondaryLabelColor)
        }
        (footerText as NSString).draw(
            at: NSPoint(x: inset, y: bounds.height - 18),
            withAttributes: [
                .font: NSFont.systemFont(ofSize: 10),
                .foregroundColor: footerColor,
            ])
    }
}

// MARK: - Ventana del gestor de procesos

@MainActor
final class WindowController: NSObject, NSTableViewDataSource, NSTableViewDelegate, NSWindowDelegate {
    static let shared = WindowController()

    private var window: NSWindow!
    private var tableView: NSTableView!
    private var searchField: NSSearchField!
    private var filterControl: NSSegmentedControl!
    private var groupCheck: NSButton!
    private var terminateButton: NSButton!
    private var forceButton: NSButton!
    private var purgeButton: NSButton!
    private var summaryView: MemorySummaryView!
    private var timer: Timer?

    private var procs: [ProcInfo] = []
    private var rows: [ProcRow] = []
    private var visible: [ProcRow] = []
    private var pendingSelection: Set<Int32> = []

    private var prevGroupMem: [String: UInt64] = [:]

    private var settingsWindow: NSWindow?
    private var thresholdLabel: NSTextField?
    private var historyWindow: NSWindow?
    private var historyView: HistoryGraphView?
    private var aboutWindow: NSWindow?

    private var eventMonitor: Any?
    private var hoverPanel: NSPanel?
    private var hoverRowIdx: Int = -1

    private var filterMode: Int {
        get { UserDefaults.standard.integer(forKey: "filterMode") }
        set { UserDefaults.standard.set(newValue, forKey: "filterMode") }
    }

    func showAndActivate() {
        if window == nil { buildWindow() }
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        if timer == nil {
            refreshData()
            timer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
                Task { @MainActor [weak self] in self?.refreshData() }
            }
        }
    }

    func toggleManager() {
        if window != nil, window.isVisible, window.isKeyWindow {
            window.orderOut(nil)
        } else {
            showAndActivate()
        }
    }

    func windowWillClose(_ notification: Notification) {
        timer?.invalidate()
        timer = nil
        hideHover()
    }

    /// Cierra y descarta todas las ventanas (p. ej. al cambiar de idioma).
    func invalidateUI() {
        timer?.invalidate()
        timer = nil
        hideHover()
        window?.close()
        window = nil
        settingsWindow?.close()
        settingsWindow = nil
        historyWindow?.close()
        historyWindow = nil
        aboutWindow?.close()
        aboutWindow = nil
    }

    private func buildWindow() {
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 840, height: 560),
            styleMask: [.titled, .closable, .resizable, .miniaturizable],
            backing: .buffered, defer: false)
        win.title = tr("Gestor de memoria", "Memory Manager")
        win.minSize = NSSize(width: 700, height: 420)
        win.center()
        win.delegate = self
        win.isReleasedWhenClosed = false
        win.setFrameAutosaveName("ManagerWindow")

        let stack = NSStackView()
        stack.orientation = .vertical
        stack.alignment = .width
        stack.spacing = 10
        stack.edgeInsets = NSEdgeInsets(top: 14, left: 14, bottom: 14, right: 14)
        stack.translatesAutoresizingMaskIntoConstraints = false
        win.contentView = stack

        summaryView = MemorySummaryView()
        summaryView.translatesAutoresizingMaskIntoConstraints = false
        summaryView.heightAnchor.constraint(equalToConstant: 120).isActive = true
        stack.addArrangedSubview(summaryView)

        let topRow = NSStackView()
        topRow.orientation = .horizontal
        topRow.spacing = 8
        topRow.translatesAutoresizingMaskIntoConstraints = false

        searchField = NSSearchField()
        searchField.placeholderString = tr("Buscar proceso…", "Search process…")
        searchField.target = self
        searchField.action = #selector(searchChanged)
        searchField.sendsSearchStringImmediately = true
        searchField.setContentHuggingPriority(.defaultLow, for: .horizontal)
        topRow.addArrangedSubview(searchField)

        filterControl = NSSegmentedControl(
            labels: [tr("Todos", "All"), tr("Solo > 500 MB", "Only > 500 MB"), tr("Solo mis apps", "My apps only")],
            trackingMode: .selectOne, target: self, action: #selector(filterChanged))
        filterControl.selectedSegment = min(max(filterMode, 0), 2)
        topRow.addArrangedSubview(filterControl)

        groupCheck = NSButton(checkboxWithTitle: tr("Agrupar por app", "Group by app"),
                              target: self, action: #selector(groupChanged))
        groupCheck.state = UserDefaults.standard.bool(forKey: "groupByApp") ? .on : .off
        topRow.addArrangedSubview(groupCheck)

        let historyButton = NSButton(title: "📈 " + tr("Histórico", "History"),
                                     target: self, action: #selector(showHistoryTapped))
        historyButton.bezelStyle = .rounded
        topRow.addArrangedSubview(historyButton)

        topRow.translatesAutoresizingMaskIntoConstraints = false
        topRow.heightAnchor.constraint(equalToConstant: 28).isActive = true
        stack.addArrangedSubview(topRow)

        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.borderType = .grooveBorder
        scroll.translatesAutoresizingMaskIntoConstraints = false

        tableView = NSTableView()
        tableView.style = .inset
        tableView.rowHeight = 30
        tableView.headerView = NSTableHeaderView()
        tableView.dataSource = self
        tableView.delegate = self
        tableView.doubleAction = #selector(doubleClickedRow)
        tableView.target = self
        tableView.allowsColumnReordering = false
        tableView.allowsMultipleSelection = true
        tableView.usesAlternatingRowBackgroundColors = true

        let nameCol = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("name"))
        nameCol.title = tr("Proceso", "Process")
        nameCol.width = 300
        nameCol.minWidth = 150
        nameCol.resizingMask = .autoresizingMask
        nameCol.sortDescriptorPrototype = NSSortDescriptor(
            key: "name", ascending: true,
            selector: #selector(NSString.caseInsensitiveCompare(_:)))
        tableView.addTableColumn(nameCol)

        let cpuCol = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("cpu"))
        cpuCol.title = "CPU"
        cpuCol.width = 80
        cpuCol.resizingMask = .userResizingMask
        cpuCol.sortDescriptorPrototype = NSSortDescriptor(key: "cpu", ascending: false)
        tableView.addTableColumn(cpuCol)

        let memCol = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("mem"))
        memCol.title = tr("Memoria", "Memory")
        memCol.width = 120
        memCol.resizingMask = .userResizingMask
        memCol.sortDescriptorPrototype = NSSortDescriptor(key: "mem", ascending: false)
        tableView.addTableColumn(memCol)

        let pidCol = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("pid"))
        pidCol.title = "PID"
        pidCol.width = 70
        pidCol.resizingMask = .userResizingMask
        pidCol.sortDescriptorPrototype = NSSortDescriptor(key: "pid", ascending: false)
        tableView.addTableColumn(pidCol)

        let savedKey = UserDefaults.standard.string(forKey: "sortKey") ?? "mem"
        let savedAsc = UserDefaults.standard.bool(forKey: "sortAscending")

        scroll.documentView = tableView
        stack.addArrangedSubview(scroll)
        scroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 200).isActive = true

        let buttonRow = NSStackView()
        buttonRow.orientation = .horizontal
        buttonRow.spacing = 8
        buttonRow.translatesAutoresizingMaskIntoConstraints = false

        let exportButton = NSButton(title: "⬇ CSV", target: self, action: #selector(exportTapped))
        exportButton.bezelStyle = .rounded
        buttonRow.addArrangedSubview(exportButton)

        purgeButton = NSButton(title: tr("Purgar caché de disco…", "Purge disk cache…"),
                               target: self, action: #selector(purgeTapped))
        purgeButton.bezelStyle = .rounded
        buttonRow.addArrangedSubview(purgeButton)

        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        buttonRow.addArrangedSubview(spacer)

        terminateButton = NSButton(title: tr("Cerrar proceso", "Quit process"),
                                   target: self, action: #selector(terminateTapped))
        terminateButton.bezelStyle = .rounded
        buttonRow.addArrangedSubview(terminateButton)

        forceButton = NSButton(title: tr("Forzar cierre", "Force quit"),
                               target: self, action: #selector(forceTapped))
        forceButton.bezelStyle = .rounded
        buttonRow.addArrangedSubview(forceButton)

        buttonRow.translatesAutoresizingMaskIntoConstraints = false
        stack.addArrangedSubview(buttonRow)

        let tip = NSTextField(labelWithString: tr(
            "⌘-clic = selección múltiple · ⌫ cerrar · ⇧⌫ forzar · ⌘R refrescar · ⌘F buscar · pasa el ratón para ver la gráfica · 🔒 = proceso crítico protegido",
            "⌘-click = multi-select · ⌫ quit · ⇧⌫ force · ⌘R refresh · ⌘F search · hover for the chart · 🔒 = protected critical process"))
        tip.font = NSFont.systemFont(ofSize: 10.5)
        tip.textColor = .tertiaryLabelColor
        tip.lineBreakMode = .byWordWrapping
        tip.translatesAutoresizingMaskIntoConstraints = false
        stack.addArrangedSubview(tip)

        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: win.contentView!.topAnchor),
            stack.bottomAnchor.constraint(equalTo: win.contentView!.bottomAnchor),
            stack.leadingAnchor.constraint(equalTo: win.contentView!.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: win.contentView!.trailingAnchor),
            scroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 200),
        ])

        updateButtons()
        window = win
        tableView.sortDescriptors = [NSSortDescriptor(key: savedKey, ascending: savedAsc)]

        eventMonitor = NSEvent.addLocalMonitorForEvents(matching: [.mouseMoved, .mouseExited, .keyDown]) { [weak self] ev -> NSEvent? in
            var consumed = false
            MainActor.assumeIsolated {
                if ev.type == .keyDown {
                    consumed = self?.handleKey(ev) == true
                } else {
                    self?.handleHover(ev)
                }
            }
            if consumed { return nil }
            return ev
        }

        NotificationCenter.default.addObserver(
            forName: MemoryMonitor.didRefresh, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.summaryView.needsDisplay = true
                self?.historyView?.needsDisplay = true
                if let idx = self?.hoverRowIdx, idx >= 0, let rows = self?.visible,
                   idx < rows.count {
                    self?.showHover(rows[idx])
                }
            }
        }
    }

    private func refreshData() {
        procs = ProcessSampler.shared.sample()
        rows = buildRows()
        applyFilter()
    }

    // MARK: Atajos de teclado

    private func handleKey(_ ev: NSEvent) -> Bool {
        guard let win = window, ev.window === win, win.isKeyWindow else { return false }
        if win.firstResponder is NSTextView { return false } // escribiendo en el buscador
        let chars = ev.charactersIgnoringModifiers ?? ""
        let mods = ev.modifierFlags.intersection(.deviceIndependentFlagsMask)
        let onlyCmd = mods.contains(.command) && !mods.contains(.shift)
            && !mods.contains(.control) && !mods.contains(.option)
        let onlyShift = mods.contains(.shift) && !mods.contains(.command)
            && !mods.contains(.control) && !mods.contains(.option)
        let plain = !mods.contains(.command) && !mods.contains(.shift)
            && !mods.contains(.control) && !mods.contains(.option)

        if chars == "\u{7F}" && plain {
            if selectedRows().isEmpty { return false }
            terminateTapped()
            return true
        }
        if chars == "\u{7F}" && onlyShift {
            if selectedRows().isEmpty { return false }
            forceTapped()
            return true
        }
        if onlyCmd && (chars == "r" || chars == "R") {
            refreshData()
            return true
        }
        if onlyCmd && (chars == "f" || chars == "F") {
            win.makeFirstResponder(searchField)
            return true
        }
        return false
    }

    // MARK: Agrupación por aplicación

    private func buildRows() -> [ProcRow] {
        let groupBy = UserDefaults.standard.bool(forKey: "groupByApp")
        if !groupBy {
            prevGroupMem.removeAll()
            return procs.map { ProcRow(from: $0) }
        }

        var acc: [String: (members: [ProcInfo], appPath: String?)] = [:]
        for p in procs {
            let bundle = p.path.flatMap(appBundlePath)
            let key = bundle ?? p.path ?? p.name
            var entry = acc[key] ?? (members: [], appPath: bundle)
            entry.members.append(p)
            acc[key] = entry
        }

        var newPrev: [String: UInt64] = [:]
        var out: [ProcRow] = []
        for (key, g) in acc {
            let mem = g.members.reduce(UInt64(0)) { $0 + $1.mem }
            let cpu = g.members.reduce(0.0) { $0 + $1.cpu }
            let name: String
            let icon: NSImage?
            if let bundle = g.appPath {
                name = ((bundle as NSString).lastPathComponent as NSString).deletingPathExtension
                icon = NSWorkspace.shared.icon(forFile: bundle)
            } else {
                name = g.members.first?.name ?? "—"
                icon = g.members.first?.icon
            }
            var trend = 0
            if let prev = prevGroupMem[key] {
                trend = mem > prev + prev / 20 ? 1 : (mem < prev - prev / 20 ? -1 : 0)
            }
            newPrev[key] = mem

            let main = g.members.first { p in
                guard let bundle = g.appPath, let path = p.path else { return false }
                return (path as NSString).deletingLastPathComponent == bundle + "/Contents/MacOS"
            } ?? g.members.max { $0.mem < $1.mem } ?? g.members[0]

            out.append(ProcRow(
                name: name, icon: icon, mem: mem, cpu: cpu, trend: trend,
                pid: main.pid, isGroup: true, groupCount: g.members.count, mainPid: main.pid,
                critical: false,
                tooltip: tr("\(g.members.count) procesos · \(byteFormatter.string(fromByteCount: Int64(mem))) en total · cerrar cierra la app completa",
                            "\(g.members.count) processes · \(byteFormatter.string(fromByteCount: Int64(mem))) total · quitting closes the whole app")))
        }
        prevGroupMem = newPrev
        return out
    }

    // MARK: Filtro, búsqueda y orden

    private func compare(_ a: ProcRow, _ b: ProcRow, key: String?, asc: Bool) -> Int {
        let r: Int
        switch key {
        case "name":
            let an = a.name.lowercased(), bn = b.name.lowercased()
            r = an < bn ? -1 : (an == bn ? 0 : 1)
        case "cpu":
            r = a.cpu < b.cpu ? -1 : (a.cpu == b.cpu ? 0 : 1)
        case "pid":
            r = a.pid < b.pid ? -1 : (a.pid == b.pid ? 0 : 1)
        default:
            r = a.mem < b.mem ? -1 : (a.mem == b.mem ? 0 : 1)
        }
        return asc ? -r : r
    }

    private func applyFilter() {
        let query = (searchField?.stringValue ?? "").lowercased()
        var filtered = rows
        switch filterMode {
        case 1: filtered = filtered.filter { $0.mem > 500 << 20 }
        case 2:
            filtered = filtered.filter {
                NSRunningApplication(processIdentifier: $0.killPid)?.activationPolicy == .regular
            }
        default: break
        }
        if !query.isEmpty {
            filtered = filtered.filter { $0.name.lowercased().contains(query) }
        }

        let descs = tableView?.sortDescriptors ?? []
        visible = filtered.sorted { a, b in
            for d in descs {
                let r = compare(a, b, key: d.key, asc: d.ascending)
                if r != 0 { return r < 0 }
            }
            return a.mem > b.mem
        }

        let selPids: Set<Int32> = Set((tableView?.selectedRowIndexes ?? IndexSet()).compactMap { row -> Int32? in
            guard row >= 0 && row < visible.count else { return nil }
            return visible[row].killPid
        })
        tableView?.reloadData()
        if !selPids.isEmpty {
            var sel = IndexSet()
            for (i, r) in visible.enumerated() where selPids.contains(r.killPid) {
                sel.insert(i)
            }
            if !sel.isEmpty {
                tableView.selectRowIndexes(sel, byExtendingSelection: false)
            }
        }
        updateButtons()
    }

    @objc private func searchChanged() { applyFilter() }

    @objc private func filterChanged() {
        filterMode = filterControl.selectedSegment
        applyFilter()
    }

    @objc private func groupChanged() {
        UserDefaults.standard.set(groupCheck.state == .on, forKey: "groupByApp")
        refreshData()
    }

    @objc private func showHistoryTapped() {
        showHistory()
    }

    // MARK: Selección y cierre

    private func selectedRows() -> [ProcRow] {
        tableView.selectedRowIndexes.compactMap { row -> ProcRow? in
            guard row >= 0 && row < visible.count else { return nil }
            return visible[row]
        }
    }

    private func updateButtons() {
        guard let tb = terminateButton, let fb = forceButton else { return }
        let sel = selectedRows()
        let n = sel.count
        let allCritical = n > 0 && sel.allSatisfy { $0.critical }
        tb.isEnabled = n > 0 && !allCritical
        fb.isEnabled = n > 0 && !allCritical
        if allCritical {
            tb.title = "🔒 " + tr("Protegidos", "Protected")
            fb.title = "🔒 " + tr("Protegidos", "Protected")
        } else {
            tb.title = n > 1 ? tr("Cerrar \(n) procesos", "Quit \(n) processes")
                             : tr("Cerrar proceso", "Quit process")
            fb.title = n > 1 ? tr("Forzar \(n)", "Force \(n)") : tr("Forzar cierre", "Force quit")
        }
    }

    @objc private func doubleClickedRow() {
        let row = tableView.clickedRow
        guard row >= 0 && row < visible.count else { return }
        let r = visible[row]
        ProcessActions.confirmKill(pid: r.killPid, name: r.name, sig: SIGTERM, from: tableView)
    }

    @objc private func terminateTapped() {
        ProcessActions.confirmKillBatch(selectedRows(), sig: SIGTERM, from: tableView)
    }

    @objc private func forceTapped() {
        ProcessActions.confirmKillBatch(selectedRows(), sig: SIGKILL, from: tableView)
    }

    @objc private func exportTapped() {
        exportCSV()
    }

    @objc private func purgeTapped() {
        purgeButton.isEnabled = false
        ProcessActions.purgeCache(from: purgeButton) { [weak self] in
            self?.purgeButton.isEnabled = true
        }
    }

    // MARK: Exportar CSV

    func exportCSV() {
        showAndActivate()
        let panel = NSSavePanel()
        panel.allowedContentTypes = [UTType.commaSeparatedText]
        panel.title = tr("Exportar lista de procesos", "Export process list")
        let df = DateFormatter()
        df.dateFormat = "yyyyMMdd-HHmm"
        panel.nameFieldStringValue = "RamMonitor-\(df.string(from: Date())).csv"
        panel.beginSheetModal(for: window) { [weak self] resp in
            guard resp == .OK, let url = panel.url else { return }
            self?.writeCSV(to: url)
        }
    }

    private func writeCSV(to url: URL) {
        var lines = ["name,pid,memory_bytes,cpu_percent,trend,kind,group_count"]
        for r in visible {
            let kind = r.isGroup ? "app_group" : "process"
            lines.append("\(csvEscape(r.name)),\(r.killPid),\(r.mem),\(String(format: "%.2f", r.cpu)),\(r.trend),\(kind),\(r.groupCount)")
        }
        let csv = "\u{FEFF}" + lines.joined(separator: "\n") + "\n"
        do {
            try csv.write(to: url, atomically: true, encoding: .utf8)
        } catch {
            let a = NSAlert()
            a.messageText = tr("No se pudo guardar el archivo", "Could not save the file")
            a.informativeText = error.localizedDescription
            a.runModal()
        }
    }

    private func csvEscape(_ s: String) -> String {
        if s.contains(",") || s.contains("\"") || s.contains("\n") {
            return "\"" + s.replacingOccurrences(of: "\"", with: "\"\"") + "\""
        }
        return s
    }

    // MARK: Gráfica por proceso (hover)

    private func handleHover(_ ev: NSEvent) {
        guard let win = window, ev.window === win else { return }
        if ev.type == .mouseExited {
            hideHover()
            return
        }
        guard win.isKeyWindow else { return }
        let loc = tableView.convert(ev.locationInWindow, from: nil)
        let row = tableView.row(at: loc)
        if row < 0 || row >= visible.count {
            hideHover()
            return
        }
        if row != hoverRowIdx {
            hoverRowIdx = row
            showHover(visible[row])
        }
    }

    private func hideHover() {
        hoverRowIdx = -1
        hoverPanel?.orderOut(nil)
    }

    private func showHover(_ r: ProcRow) {
        let points = r.isGroup ? [] : ProcessSampler.shared.memHistory(pid: r.pid)
        let footer = r.isGroup
            ? tr("×\(r.groupCount) procesos — cerrar cierra la app completa",
                 "×\(r.groupCount) processes — quitting closes the whole app")
            : ""
        let content = ProcSparkView(title: r.name, footer: footer, points: points)

        let panel: NSPanel
        if let p = hoverPanel {
            panel = p
        } else {
            panel = NSPanel(contentRect: content.frame,
                            styleMask: [.borderless, .nonactivatingPanel],
                            backing: .buffered, defer: false)
            panel.level = .floating
            panel.isOpaque = false
            panel.backgroundColor = .clear
            panel.hasShadow = true
            panel.isReleasedWhenClosed = false
            hoverPanel = panel
        }
        panel.setFrame(content.frame, display: false)
        panel.contentView = content

        var origin = NSEvent.mouseLocation
        origin.x += 18
        origin.y -= content.frame.height + 18
        if let screen = NSScreen.main {
            let vf = screen.visibleFrame
            origin.x = min(max(origin.x, vf.minX + 8), vf.maxX - content.frame.width - 8)
            origin.y = min(max(origin.y, vf.minY + 8), vf.maxY - content.frame.height - 40)
        }
        panel.setFrameOrigin(origin)
        panel.orderFrontRegardless()
    }

    // MARK: Orden por columnas (persistente)

    func tableView(_ tableView: NSTableView, sortDescriptorsDidChange oldDescriptors: [NSSortDescriptor]) {
        if let d = tableView.sortDescriptors.first {
            UserDefaults.standard.set(d.key, forKey: "sortKey")
            UserDefaults.standard.set(d.ascending, forKey: "sortAscending")
        }
        applyFilter()
    }

    // MARK: Ajustes

    func showSettings() {
        if settingsWindow == nil { buildSettings() }
        settingsWindow?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    private func buildSettings() {
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 440, height: 360),
            styleMask: [.titled, .closable],
            backing: .buffered, defer: false)
        win.title = tr("Ajustes de RamMonitor", "RamMonitor Settings")
        win.center()
        win.isReleasedWhenClosed = false

        let stack = NSStackView()
        stack.orientation = .vertical
        stack.alignment = .width
        stack.spacing = 14
        stack.edgeInsets = NSEdgeInsets(top: 20, left: 20, bottom: 20, right: 20)
        stack.translatesAutoresizingMaskIntoConstraints = false
        win.contentView = stack

        let monitor = MemoryMonitor.shared

        let intervalTitle = NSTextField(labelWithString: tr("Intervalo de refresco", "Refresh interval"))
        intervalTitle.font = .systemFont(ofSize: 11, weight: .semibold)
        intervalTitle.textColor = .secondaryLabelColor
        stack.addArrangedSubview(intervalTitle)

        let intervalPop = NSPopUpButton()
        intervalPop.addItems(withTitles: [
            tr("1 segundo", "1 second"), tr("2 segundos", "2 seconds"), tr("5 segundos", "5 seconds"),
        ])
        switch monitor.interval {
        case ..<1.5: intervalPop.selectItem(at: 0)
        case ..<3: intervalPop.selectItem(at: 1)
        default: intervalPop.selectItem(at: 2)
        }
        intervalPop.target = self
        intervalPop.action = #selector(intervalChanged(_:))
        stack.addArrangedSubview(intervalPop)

        stack.addArrangedSubview(makeSeparator())

        let alertsTitle = NSTextField(labelWithString: tr("Aviso de presión de memoria", "Memory pressure alert"))
        alertsTitle.font = .systemFont(ofSize: 11, weight: .semibold)
        alertsTitle.textColor = .secondaryLabelColor
        stack.addArrangedSubview(alertsTitle)

        let alertsCheck = NSButton(
            checkboxWithTitle: tr("Mostrar aviso cuando la memoria pase del umbral",
                                  "Notify when memory exceeds the threshold"),
            target: self, action: #selector(alertsChanged(_:)))
        alertsCheck.state = monitor.alertsEnabled ? .on : .off
        stack.addArrangedSubview(alertsCheck)

        let nativeCheck = NSButton(
            checkboxWithTitle: tr("Usar notificaciones del sistema (si no, aviso flotante)",
                                  "Use system notifications (otherwise a floating alert)"),
            target: self, action: #selector(nativeChanged(_:)))
        nativeCheck.state = UserDefaults.standard.bool(forKey: "nativeNotifications") ? .on : .off
        stack.addArrangedSubview(nativeCheck)

        let tl = NSTextField(labelWithString: tr("Umbral: \(Int(monitor.alertThreshold)) %", "Threshold: \(Int(monitor.alertThreshold))%"))
        tl.font = .monospacedDigitSystemFont(ofSize: 11, weight: .regular)
        tl.textColor = .secondaryLabelColor
        thresholdLabel = tl
        stack.addArrangedSubview(tl)

        let slider = NSSlider(value: monitor.alertThreshold, minValue: 80, maxValue: 95,
                              target: self, action: #selector(thresholdChanged(_:)))
        slider.isContinuous = true
        stack.addArrangedSubview(slider)

        stack.addArrangedSubview(makeSeparator())

        let barTitle = NSTextField(labelWithString: tr("Barra de menús", "Menu bar"))
        barTitle.font = .systemFont(ofSize: 11, weight: .semibold)
        barTitle.textColor = .secondaryLabelColor
        stack.addArrangedSubview(barTitle)

        let sparkCheck = NSButton(
            checkboxWithTitle: tr("Mostrar mini-gráfica junto al porcentaje",
                                  "Show mini chart next to the percentage"),
            target: self, action: #selector(sparkChanged(_:)))
        sparkCheck.state = UserDefaults.standard.bool(forKey: "sparkInBar") ? .on : .off
        stack.addArrangedSubview(sparkCheck)

        let compactCheck = NSButton(
            checkboxWithTitle: tr("Icono compacto (más pequeño)", "Compact icon (smaller)"),
            target: self, action: #selector(compactChanged(_:)))
        compactCheck.state = UserDefaults.standard.bool(forKey: "compactIcon") ? .on : .off
        stack.addArrangedSubview(compactCheck)

        stack.addArrangedSubview(makeSeparator())

        let langTitle = NSTextField(labelWithString: tr("Idioma", "Language"))
        langTitle.font = .systemFont(ofSize: 11, weight: .semibold)
        langTitle.textColor = .secondaryLabelColor
        stack.addArrangedSubview(langTitle)

        let langPop = NSPopUpButton()
        langPop.addItems(withTitles: [
            tr("Automático (del sistema)", "Automatic (system)"),
            "Español",
            "English",
        ])
        let stored = UserDefaults.standard.string(forKey: "language") ?? "auto"
        langPop.selectItem(at: stored == "es" ? 1 : (stored == "en" ? 2 : 0))
        langPop.target = self
        langPop.action = #selector(languageChanged(_:))
        stack.addArrangedSubview(langPop)

        let hotkeyLabel = NSTextField(labelWithString: tr(
            "Atajo global: ⌥⌘M abre o cierra el gestor",
            "Global shortcut: ⌥⌘M toggles the manager"))
        hotkeyLabel.font = .systemFont(ofSize: 11)
        hotkeyLabel.textColor = .tertiaryLabelColor
        stack.addArrangedSubview(hotkeyLabel)

        stack.addArrangedSubview(makeSeparator())

        let resetButton = NSButton(title: tr("Restablecer ajustes…", "Reset settings…"),
                                   target: self, action: #selector(resetSettings(_:)))
        resetButton.bezelStyle = .rounded
        stack.addArrangedSubview(resetButton)

        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: win.contentView!.topAnchor),
            stack.bottomAnchor.constraint(equalTo: win.contentView!.bottomAnchor),
            stack.leadingAnchor.constraint(equalTo: win.contentView!.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: win.contentView!.trailingAnchor),
        ])

        settingsWindow = win
    }

    private func makeSeparator() -> NSBox {
        let box = NSBox()
        box.boxType = .separator
        return box
    }

    @objc private func intervalChanged(_ sender: NSPopUpButton) {
        MemoryMonitor.shared.interval = [1.0, 2.0, 5.0][sender.indexOfSelectedItem]
    }

    @objc private func alertsChanged(_ sender: NSButton) {
        MemoryMonitor.shared.alertsEnabled = sender.state == .on
    }

    @objc private func nativeChanged(_ sender: NSButton) {
        UserDefaults.standard.set(sender.state == .on, forKey: "nativeNotifications")
    }

    @objc private func thresholdChanged(_ sender: NSSlider) {
        MemoryMonitor.shared.alertThreshold = sender.doubleValue
        thresholdLabel?.stringValue = tr("Umbral: \(Int(sender.doubleValue)) %", "Threshold: \(Int(sender.doubleValue))%")
    }

    @objc private func sparkChanged(_ sender: NSButton) {
        UserDefaults.standard.set(sender.state == .on, forKey: "sparkInBar")
        NotificationCenter.default.post(name: MemoryMonitor.didRefresh, object: nil)
    }

    @objc private func compactChanged(_ sender: NSButton) {
        UserDefaults.standard.set(sender.state == .on, forKey: "compactIcon")
        NotificationCenter.default.post(name: MemoryMonitor.didRefresh, object: nil)
    }

    @objc private func languageChanged(_ sender: NSPopUpButton) {
        let vals = ["auto", "es", "en"]
        UserDefaults.standard.set(vals[sender.indexOfSelectedItem], forKey: "language")
        StatusBarControllerHolder.applyLanguage()
    }

    @objc private func resetSettings(_ sender: NSButton) {
        let a = NSAlert()
        a.messageText = tr("¿Restablecer todos los ajustes?", "Reset all settings?")
        a.informativeText = tr(
            "Se borrarán: idioma, filtros, orden de columnas, umbral de aviso, intervalo de refresco y preferencias de la barra de menús.",
            "This clears: language, filters, column order, alert threshold, refresh interval and menu bar preferences.")
        a.addButton(withTitle: tr("Restablecer", "Reset"))
        a.addButton(withTitle: tr("Cancelar", "Cancel"))
        a.alertStyle = .warning
        guard a.runModal() == .alertFirstButtonReturn else { return }

        let keys = ["refreshInterval", "alertsEnabled", "alertThreshold", "sparkInBar",
                    "filterMode", "groupByApp", "nativeNotifications", "compactIcon",
                    "language", "sortKey", "sortAscending"]
        for key in keys { UserDefaults.standard.removeObject(forKey: key) }
        MemoryMonitor.shared.interval = 2.0
        MemoryMonitor.shared.alertsEnabled = true
        MemoryMonitor.shared.alertThreshold = 85.0

        StatusBarControllerHolder.applyLanguage()

        let b = NSAlert()
        b.messageText = tr("Ajustes restablecidos", "Settings reset")
        b.informativeText = tr("Todo volvió a los valores por defecto.", "Everything is back to its default value.")
        b.runModal()
    }

    // MARK: Acerca de

    func showAbout() {
        if aboutWindow == nil { buildAbout() }
        aboutWindow?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    private func buildAbout() {
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 360, height: 330),
            styleMask: [.titled, .closable],
            backing: .buffered, defer: false)
        win.title = tr("Acerca de RamMonitor", "About RamMonitor")
        win.center()
        win.isReleasedWhenClosed = false

        let stack = NSStackView()
        stack.orientation = .vertical
        stack.alignment = .centerX
        stack.spacing = 8
        stack.edgeInsets = NSEdgeInsets(top: 22, left: 22, bottom: 18, right: 22)
        stack.translatesAutoresizingMaskIntoConstraints = false
        win.contentView = stack

        let iconView = NSImageView()
        iconView.image = NSApp.applicationIconImage
        iconView.translatesAutoresizingMaskIntoConstraints = false
        iconView.widthAnchor.constraint(equalToConstant: 72).isActive = true
        iconView.heightAnchor.constraint(equalToConstant: 72).isActive = true
        stack.addArrangedSubview(iconView)

        let name = NSTextField(labelWithString: "RamMonitor")
        name.font = .systemFont(ofSize: 20, weight: .bold)
        stack.addArrangedSubview(name)

        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0"
        let versionLabel = NSTextField(labelWithString: tr("Versión \(version)", "Version \(version)"))
        versionLabel.font = .systemFont(ofSize: 11)
        versionLabel.textColor = .secondaryLabelColor
        stack.addArrangedSubview(versionLabel)

        let subtitle = NSTextField(labelWithString: tr(
            "Gestor visual de memoria para macOS",
            "Visual memory manager for macOS"))
        subtitle.font = .systemFont(ofSize: 12)
        subtitle.textColor = .secondaryLabelColor
        stack.addArrangedSubview(subtitle)

        let sep = NSBox()
        sep.boxType = .separator
        sep.translatesAutoresizingMaskIntoConstraints = false
        sep.widthAnchor.constraint(equalToConstant: 280).isActive = true
        stack.addArrangedSubview(sep)

        let shortcuts = NSTextField(wrappingLabelWithString: tr(
            "⌥⌘M   abrir / cerrar el gestor\n⌘O    gestor   ·   ⌘H  histórico   ·   ⌘P  purgar\n⌘E    exportar CSV   ·   ⌘,  ajustes\n⌫ / ⇧⌫   cerrar / forzar en el gestor\n⌘R / ⌘F   refrescar / buscar",
            "⌥⌘M   open / close the manager\n⌘O    manager   ·   ⌘H  history   ·   ⌘P  purge\n⌘E    export CSV   ·   ⌘,  settings\n⌫ / ⇧⌫   quit / force in the manager\n⌘R / ⌘F   refresh / search"))
        shortcuts.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        shortcuts.alignment = .center
        shortcuts.textColor = .labelColor
        stack.addArrangedSubview(shortcuts)

        let footer = NSTextField(labelWithString: tr(
            "App nativa en Swift · sin Electron · ~30 MB de RAM",
            "Native Swift app · no Electron · ~30 MB of RAM"))
        footer.font = .systemFont(ofSize: 10)
        footer.textColor = .tertiaryLabelColor
        stack.addArrangedSubview(footer)

        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: win.contentView!.topAnchor),
            stack.bottomAnchor.constraint(equalTo: win.contentView!.bottomAnchor),
            stack.leadingAnchor.constraint(equalTo: win.contentView!.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: win.contentView!.trailingAnchor),
        ])

        aboutWindow = win
    }

    // MARK: Histórico

    func showHistory() {
        if historyWindow == nil {
            let win = NSWindow(
                contentRect: NSRect(x: 0, y: 0, width: 760, height: 320),
                styleMask: [.titled, .closable, .resizable],
                backing: .buffered, defer: false)
            win.title = tr("Histórico de memoria (última hora)", "Memory history (last hour)")
            win.minSize = NSSize(width: 560, height: 260)
            win.center()
            win.isReleasedWhenClosed = false
            win.setFrameAutosaveName("HistoryWindow")

            let view = HistoryGraphView()
            view.translatesAutoresizingMaskIntoConstraints = false
            win.contentView = view
            NSLayoutConstraint.activate([
                view.topAnchor.constraint(equalTo: win.contentView!.topAnchor),
                view.bottomAnchor.constraint(equalTo: win.contentView!.bottomAnchor),
                view.leadingAnchor.constraint(equalTo: win.contentView!.leadingAnchor),
                view.trailingAnchor.constraint(equalTo: win.contentView!.trailingAnchor),
            ])
            historyView = view
            historyWindow = win
        }
        historyWindow?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    // MARK: Table view

    func numberOfRows(in tableView: NSTableView) -> Int { visible.count }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        guard row < visible.count, let col = tableColumn else { return nil }
        let r = visible[row]

        switch col.identifier.rawValue {
        case "name":
            let cell = (tableView.makeView(withIdentifier: NSUserInterfaceItemIdentifier("nameCell"), owner: nil) as? NameCellView) ?? NameCellView(frame: .zero)
            cell.identifier = NSUserInterfaceItemIdentifier("nameCell")
            cell.iconView.image = r.icon
            cell.label.stringValue = r.name + (r.critical ? " 🔒" : "")
            cell.label.font = .systemFont(ofSize: 13)
            cell.toolTip = r.critical
                ? r.tooltip + " · " + tr("proceso crítico protegido", "protected critical process")
                : r.tooltip
            return cell
        case "cpu":
            let id = NSUserInterfaceItemIdentifier("cpuCell")
            let cell = (tableView.makeView(withIdentifier: id, owner: nil) as? NSTextField) ?? {
                let t = NSTextField(labelWithString: "")
                t.alignment = .right
                return t
            }()
            cell.identifier = id
            cell.stringValue = String(format: "%.1f %%", r.cpu)
            cell.font = .monospacedDigitSystemFont(ofSize: 12, weight: .regular)
            cell.textColor = r.cpu >= 50 ? .systemOrange : .secondaryLabelColor
            return cell
        case "mem":
            let id = NSUserInterfaceItemIdentifier("memCell")
            let cell = (tableView.makeView(withIdentifier: id, owner: nil) as? NSTextField) ?? {
                let t = NSTextField(labelWithString: "")
                t.alignment = .right
                return t
            }()
            cell.identifier = id

            let attr = NSMutableAttributedString()
            let arrowFont = NSFont.systemFont(ofSize: 10, weight: .bold)
            if r.trend > 0 {
                attr.append(NSAttributedString(string: "▲ ", attributes: [
                    .font: arrowFont, .foregroundColor: NSColor.systemRed,
                ]))
            } else if r.trend < 0 {
                attr.append(NSAttributedString(string: "▼ ", attributes: [
                    .font: arrowFont, .foregroundColor: NSColor.systemGreen,
                ]))
            }
            attr.append(NSAttributedString(string: byteFormatter.string(fromByteCount: Int64(r.mem)), attributes: [
                .font: NSFont.monospacedDigitSystemFont(ofSize: 12.5, weight: .regular),
                .foregroundColor: NSColor.labelColor,
            ]))
            cell.attributedStringValue = attr
            return cell
        case "pid":
            let id = NSUserInterfaceItemIdentifier("pidCell")
            let cell = (tableView.makeView(withIdentifier: id, owner: nil) as? NSTextField) ?? NSTextField(labelWithString: "")
            cell.identifier = id
            cell.stringValue = r.isGroup ? "×\(r.groupCount)" : "\(r.pid)"
            cell.font = .monospacedDigitSystemFont(ofSize: 11, weight: .regular)
            cell.textColor = .tertiaryLabelColor
            return cell
        default:
            return nil
        }
    }

    func tableViewSelectionDidChange(_ notification: Notification) {
        updateButtons()
    }
}

// Aplica el idioma nuevo (necesita acceder al delegado de la app)
@MainActor
enum StatusBarControllerHolder {
    static func applyLanguage() {
        (NSApp.delegate as? StatusBarController)?.applyLanguage()
    }
}

extension ProcRow {
    init(from p: ProcInfo) {
        let critical = isCritical(p.name)
        self.init(
            name: p.name,
            icon: p.icon,
            mem: p.mem,
            cpu: p.cpu,
            trend: p.trend,
            pid: p.pid,
            isGroup: false,
            groupCount: 1,
            mainPid: p.pid,
            critical: critical,
            tooltip: "PID \(p.pid) · \(byteFormatter.string(fromByteCount: Int64(p.mem))) · CPU \(String(format: "%.1f", p.cpu)) %"
                + (critical ? " · " + tr("proceso crítico protegido", "protected critical process") : ""))
    }
}

// MARK: - Gráfica de histórico (1 h)

final class HistoryGraphView: NSView {
    override var isFlipped: Bool { true }
    static let span: TimeInterval = 3600

    override func draw(_ dirtyRect: NSRect) {
        let monitor = MainActor.assumeIsolated { MemoryMonitor.shared }
        guard monitor.stats.total > 0 else { return }
        let insetL: CGFloat = 44, insetR: CGFloat = 16, insetT: CGFloat = 18, insetB: CGFloat = 28
        let plot = NSRect(x: insetL, y: insetT,
                          width: bounds.width - insetL - insetR,
                          height: bounds.height - insetT - insetB)
        guard plot.width > 50, plot.height > 40 else { return }

        NSColor.tertiaryLabelColor.withAlphaComponent(0.08).setFill()
        NSBezierPath(roundedRect: plot, xRadius: 8, yRadius: 8).fill()

        let labelFont = NSFont.systemFont(ofSize: 9)
        let labelAttrs: [NSAttributedString.Key: Any] = [
            .font: labelFont,
            .foregroundColor: NSColor.secondaryLabelColor,
        ]

        NSColor.tertiaryLabelColor.withAlphaComponent(0.3).setStroke()
        for v in [0, 25, 50, 75, 100] {
            let y = plot.minY + plot.height * CGFloat(1 - Double(v) / 100)
            let line = NSBezierPath()
            line.move(to: NSPoint(x: plot.minX, y: y))
            line.line(to: NSPoint(x: plot.maxX, y: y))
            line.lineWidth = 0.5
            line.stroke()
            ("\(v) %" as NSString).draw(
                at: NSPoint(x: 6, y: y - 5), withAttributes: labelAttrs)
        }

        for mins in [60, 45, 30, 15] {
            let x = plot.minX + plot.width * CGFloat(1 - Double(mins) / 60)
            let line = NSBezierPath()
            line.move(to: NSPoint(x: x, y: plot.minY))
            line.line(to: NSPoint(x: x, y: plot.maxY))
            line.lineWidth = 0.5
            line.stroke()
            let text = "-\(mins) min"
            let tw = (text as NSString).size(withAttributes: labelAttrs).width
            (text as NSString).draw(
                at: NSPoint(x: x - tw / 2, y: plot.maxY + 6), withAttributes: labelAttrs)
        }
        let nowText = tr("Ahora", "Now")
        let nowW = (nowText as NSString).size(withAttributes: labelAttrs).width
        (nowText as NSString).draw(
            at: NSPoint(x: plot.maxX - nowW, y: plot.maxY + 6), withAttributes: labelAttrs)

        let start = Date().addingTimeInterval(-Self.span)
        let data = monitor.history.filter { $0.t >= start }
        guard data.count > 1 else {
            let msg = tr("Recopilando datos… la curva aparecerá al cabo de unos minutos",
                         "Collecting data… the curve will appear in a few minutes")
            let mw = (msg as NSString).size(withAttributes: labelAttrs).width
            (msg as NSString).draw(
                at: NSPoint(x: plot.midX - mw / 2, y: plot.midY), withAttributes: labelAttrs)
            return
        }

        let color = pressureColor(monitor.stats.pct)
        let path = NSBezierPath()
        for (i, e) in data.enumerated() {
            let f = CGFloat(e.t.timeIntervalSince(start) / Self.span)
            let x = plot.minX + plot.width * min(max(f, 0), 1)
            let y = plot.minY + plot.height * CGFloat(1 - min(max(e.pct / 100, 0), 1))
            if i == 0 { path.move(to: NSPoint(x: x, y: y)) }
            else { path.line(to: NSPoint(x: x, y: y)) }
        }
        color.setStroke()
        path.lineWidth = 1.8
        path.stroke()

        let fillPath = path.copy() as! NSBezierPath
        fillPath.line(to: NSPoint(x: plot.maxX, y: plot.minY))
        fillPath.line(to: NSPoint(x: plot.minX, y: plot.minY))
        fillPath.close()
        color.withAlphaComponent(0.12).setFill()
        fillPath.fill()

        if let last = data.last {
            let f = CGFloat(last.t.timeIntervalSince(start) / Self.span)
            let x = plot.minX + plot.width * min(max(f, 0), 1)
            let y = plot.minY + plot.height * CGFloat(1 - min(max(last.pct / 100, 0), 1))
            let dot = NSBezierPath(ovalIn: NSRect(x: x - 3.5, y: y - 3.5, width: 7, height: 7))
            color.setFill()
            dot.fill()
            let text = "\(Int(last.pct.rounded())) %"
            let tw = (text as NSString).size(withAttributes: labelAttrs).width
            let lx = min(x + 8, plot.maxX - tw)
            (text as NSString).draw(at: NSPoint(x: lx, y: y - 6), withAttributes: labelAttrs)
        }
    }
}

// MARK: - Resumen superior de la ventana

final class MemorySummaryView: NSView {
    override var isFlipped: Bool { true }

    override func draw(_ dirtyRect: NSRect) {
        let stats = MainActor.assumeIsolated { MemoryMonitor.shared.stats }
        guard stats.total > 0 else { return }
        let pct = stats.pct
        let color = pressureColor(pct)
        let inset: CGFloat = 16
        var y: CGFloat = 10

        (tr("MEMORIA EN USO", "MEMORY IN USE") as NSString).draw(
            at: NSPoint(x: inset, y: y),
            withAttributes: [
                .font: NSFont.systemFont(ofSize: 10, weight: .semibold),
                .foregroundColor: NSColor.secondaryLabelColor,
            ])
        y += 18

        ("\(Int(pct.rounded())) %" as NSString).draw(
            at: NSPoint(x: inset, y: y),
            withAttributes: [
                .font: NSFont.monospacedDigitSystemFont(ofSize: 34, weight: .bold),
                .foregroundColor: color,
            ])
        let right = tr("Presión: \(pressureLabel(pct))", "Pressure: \(pressureLabel(pct))")
        let rw = (right as NSString).size(withAttributes: [
            .font: NSFont.systemFont(ofSize: 12, weight: .medium),
            .foregroundColor: color,
        ]).width
        (right as NSString).draw(
            at: NSPoint(x: bounds.width - inset - rw, y: y + 14),
            withAttributes: [
                .font: NSFont.systemFont(ofSize: 12, weight: .medium),
                .foregroundColor: color,
            ])
        y += 46

        let barRect = NSRect(x: inset, y: y, width: bounds.width - inset * 2, height: 14)
        NSColor.tertiaryLabelColor.withAlphaComponent(0.25).setFill()
        NSBezierPath(roundedRect: barRect, xRadius: 7, yRadius: 7).fill()

        let usedW = barRect.width * CGFloat(pct / 100)
        let compW = barRect.width * CGFloat(Double(stats.compressed) / Double(stats.total))
        let compRect = NSRect(x: barRect.minX, y: barRect.minY, width: min(compW, usedW), height: barRect.height)
        if compRect.width > 1 {
            NSColor.systemPurple.withAlphaComponent(0.85).setFill()
            NSBezierPath(roundedRect: compRect, xRadius: 7, yRadius: 7).fill()
        }
        let usedRect = NSRect(x: barRect.minX, y: barRect.minY, width: max(usedW - compRect.width, 0), height: barRect.height)
        if usedRect.width > 1 {
            NSColor.systemBlue.withAlphaComponent(0.85).setFill()
            NSBezierPath(roundedRect: usedRect, xRadius: 7, yRadius: 7).fill()
        }
        y += barRect.height + 10

        let legend = NSMutableAttributedString()
        legend.append(leg(tr("●  Apps y sistema \(gb(stats.used - stats.compressed))",
                             "●  Apps & system \(gb(stats.used - stats.compressed))"), .systemBlue))
        legend.append(leg("   "))
        legend.append(leg(tr("●  Comprimida \(gb(stats.compressed))",
                             "●  Compressed \(gb(stats.compressed))"), .systemPurple))
        legend.append(leg("   "))
        legend.append(leg(tr("●  Libre \(gb(stats.free))",
                             "●  Free \(gb(stats.free))"), .secondaryLabelColor))
        legend.draw(at: NSPoint(x: inset, y: y))
    }

    private func leg(_ text: String, _ color: NSColor = .labelColor) -> NSAttributedString {
        NSAttributedString(string: text, attributes: [
            .font: NSFont.systemFont(ofSize: 11),
            .foregroundColor: color,
        ])
    }
}

// MARK: - Arranque

final class AppDelegateBox {
    static var main: StatusBarController?
}

let app = NSApplication.shared
MainActor.assumeIsolated {
    let delegate = StatusBarController()
    AppDelegateBox.main = delegate
    app.delegate = delegate
    app.setActivationPolicy(.accessory) // sin icono en el Dock
    delegate.install()
}
app.run()

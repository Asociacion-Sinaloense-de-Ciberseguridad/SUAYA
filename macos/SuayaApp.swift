import SwiftUI
import AppKit
import UniformTypeIdentifiers

final class ScanJob: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false
    private var process: Process?
    func run(_ process: Process) throws {
        lock.lock(); defer { lock.unlock() }
        if cancelled { throw CancellationError() }
        self.process = process
        try process.run()
    }
    func cancel() {
        lock.lock(); defer { lock.unlock() }
        cancelled = true
        if let process, process.isRunning { process.terminate() }
    }
}

/// Perfiles de política incluidos en el motor: (identificador, nombre).
let perfiles: [(String, String)] = [
    ("", "Sin perfil"),
    ("nist-ir-8547", "NIST IR 8547"),
    ("cnsa-2.0", "CNSA 2.0 (NSA)"),
    ("ue-hoja-de-ruta", "Unión Europea"),
    ("ncsc-reino-unido", "Reino Unido (NCSC)"),
    ("canada-cccs", "Canadá (CCCS)"),
    ("pci-dss-4", "PCI DSS v4.0.1"),
]

/// Lo que se puede exportar de un inventario.
enum Exportacion { case cbom, html, csv, sarif }

@MainActor final class ScanModel: ObservableObject {
    @Published var status = "Selecciona una carpeta para inventariar su criptografía."
    @Published var busy = false
    @Published var target: URL?
    @Published var profile = ""
    @Published var organization: URL?
    @Published var keychain = false
    @Published var components: [String] = []
    @Published var critical = 0
    /// nil antes de escanear; false si el motor terminó con avisos.
    @Published var completo: Bool?
    @Published var cbom: Data?
    @Published var html: Data?
    @Published var csv: Data?
    @Published var sarif: Data?
    private var job: ScanJob?
    private var generation = UUID()

    var canScan: Bool { !busy && (target != nil || keychain) }

    func choose() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true; panel.canChooseFiles = true
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK { target = panel.url }
    }
    func chooseOrganization() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false; panel.canChooseFiles = true
        panel.allowsMultipleSelection = false
        if let toml = UTType(filenameExtension: "toml") { panel.allowedContentTypes = [toml, .plainText] }
        if panel.runModal() == .OK { organization = panel.url }
    }
    func cancel() {
        generation = UUID()
        job?.cancel(); job = nil; busy = false
        status = "Escaneo cancelado."
    }
    func clear() {
        cancel(); cbom = nil; html = nil; csv = nil; sarif = nil; components = []; critical = 0; completo = nil
        status = "Inventario borrado de la sesión."
    }
    func scan() {
        guard canScan else { return }
        guard let executable = Bundle.main.url(forAuxiliaryExecutable: "suaya-engine") else {
            status = "El paquete no contiene el motor SUAYA. Reinstala la aplicación."; return
        }
        let id = UUID(); generation = id
        busy = true; cbom = nil; html = nil; csv = nil; sarif = nil; components = []; critical = 0; completo = nil
        status = target.map { "Analizando \($0.lastPathComponent)…" } ?? "Analizando el llavero…"
        let (target, profile, organization, keychain) = (self.target, self.profile, self.organization, self.keychain)
        let proc = Process(); let job = ScanJob(); self.job = job
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let dir = FileManager.default.temporaryDirectory.appendingPathComponent("suaya-\(id)")
            defer { try? FileManager.default.removeItem(at: dir) }
            do {
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
                let json = dir.appendingPathComponent("cbom.json")
                let report = dir.appendingPathComponent("reporte.html")
                let csvFile = dir.appendingPathComponent("inventario.csv")
                let sarifFile = dir.appendingPathComponent("hallazgos.sarif")
                let log = dir.appendingPathComponent("stderr.log")
                FileManager.default.createFile(atPath: log.path, contents: nil, attributes: [.posixPermissions: 0o600])
                let handle = try FileHandle(forWritingTo: log)
                defer { try? handle.close() }
                var args = ["escanear", "--hilos", "2", "-o", json.path, "-r", report.path, "--csv", csvFile.path, "--sarif", sarifFile.path]
                if !profile.isEmpty { args += ["--perfil", profile] }
                if let organization { args += ["--organizacion", organization.path] }
                if keychain { args.append("--llavero") }
                // «--» cierra las opciones: la ruta elegida solo puede ser un objetivo.
                if let target { args += ["--", target.path] }
                proc.executableURL = executable
                proc.arguments = args
                proc.standardOutput = FileHandle.nullDevice; proc.standardError = handle
                try job.run(proc); proc.waitUntilExit()
                guard proc.terminationStatus == 0 else {
                    DispatchQueue.main.async {
                        guard let self, self.generation == id else { return }
                        self.busy = false; self.job = nil
                        self.status = "El escaneo falló (código \(proc.terminationStatus)). Revisa permisos, el objetivo y el archivo de organización con la CLI."
                    }; return
                }
                let bytes = try Data(contentsOf: json)
                let reportBytes = try Data(contentsOf: report)
                let csvBytes = try Data(contentsOf: csvFile)
                let sarifBytes = try Data(contentsOf: sarifFile)
                let object = try JSONSerialization.jsonObject(with: bytes) as? [String: Any]
                let items = object?["components"] as? [[String: Any]] ?? []
                let names = items.map { ($0["name"] as? String) ?? "Activo" }
                let count = items.filter { item in
                    (item["properties"] as? [[String: Any]] ?? []).contains { ($0["name"] as? String) == "suaya:prioridad" && ($0["value"] as? String) == "1" }
                }.count
                let metadata = object?["metadata"] as? [String: Any]
                let properties = metadata?["properties"] as? [[String: Any]] ?? []
                let completed = properties.contains { ($0["name"] as? String) == "suaya:estado" && ($0["value"] as? String) == "completed" }
                let warnings = !completed
                DispatchQueue.main.async {
                    guard let self, self.generation == id else { return }
                    self.cbom = bytes; self.html = reportBytes; self.csv = csvBytes; self.sarif = sarifBytes
                    self.components = names; self.critical = count; self.completo = !warnings
                    self.busy = false; self.job = nil
                    self.status = warnings ? "Inventario generado con avisos. Consulta el reporte y la CLI antes de concluir cobertura completa." : "Inventario generado: \(names.count) activos, \(count) críticos."
                }
            } catch {
                DispatchQueue.main.async {
                    guard let self, self.generation == id else { return }
                    self.busy = false; self.job = nil; self.status = "No se pudo generar el inventario: \(error.localizedDescription)"
                }
            }
        }
    }
    func export(_ kind: Exportacion) {
        let (data, name, type): (Data?, String, UTType) = switch kind {
        case .cbom: (cbom, "suaya-cbom.json", .json)
        case .html: (html, "suaya-reporte.html", .html)
        case .csv: (csv, "suaya-inventario.csv", .commaSeparatedText)
        case .sarif: (sarif, "suaya-hallazgos.sarif", UTType(filenameExtension: "sarif") ?? .json)
        }
        guard let data else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        panel.allowedContentTypes = [type]
        if panel.runModal() == .OK, let url = panel.url {
            do {
                try writePrivately(data, to: url)
                status = "Archivo guardado: \(url.lastPathComponent)"
            } catch { status = "Error de exportación: \(error.localizedDescription)" }
        }
    }
}

/// Escribe en un archivo privado en el mismo directorio y reemplaza atómicamente.
func writePrivately(_ data: Data, to url: URL) throws {
    let tmp = url.deletingLastPathComponent().appendingPathComponent(".suaya-\(UUID())")
    defer { try? FileManager.default.removeItem(at: tmp) }
    try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    // Eliminar ACL heredadas antes de escribir contenido dentro del directorio privado.
    let acl = Process()
    acl.executableURL = URL(fileURLWithPath: "/bin/chmod")
    acl.arguments = ["-N", tmp.path]
    try acl.run(); acl.waitUntilExit()
    guard acl.terminationStatus == 0 else { throw CocoaError(.fileWriteNoPermission) }
    let file = tmp.appendingPathComponent("export")
    guard FileManager.default.createFile(atPath: file.path, contents: data, attributes: [.posixPermissions: 0o600]) else { throw CocoaError(.fileWriteUnknown) }
    // rename reemplaza el inode atómicamente, sin copiar ACL del destino anterior.
    guard rename(file.path, url.path) == 0 else {
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
    }
    // fin de escritura privada
}

// MARK: - Diagnóstico de red

struct Hallazgo: Decodable, Hashable { let nivel: String; let codigo: String; let mensaje: String }
struct Direccion: Decodable, Hashable { let ip: String; let familia: String; let estado: String; let milisegundos: Int? }
struct Conectividad: Decodable, Hashable {
    let resolucion_ms: Int?; let error_resolucion: String?; let direcciones: [Direccion]
    let starttls: String?; let saludo_ms: Int?
}
struct SaludoTls: Decodable, Hashable {
    let cliente: String; let exito: Bool; let error: String?; let version: String?; let suite: String?
    let grupo: String?; let riesgo_grupo: String?; let reintento: Bool; let esquema_firma: String?; let firma_verificada: Bool?
}
struct IntercambioTls: Decodable, Hashable { let moderno: SaludoTls; let clasico: SaludoTls }
struct CertificadoDiag: Decodable, Hashable { let nombre: String; let algoritmo_llave: String; let no_despues: String; let dias_restantes: Int }
struct Cadena: Decodable, Hashable {
    let error_validacion: String?; let error_nombre: String?; let bytes: Int; let certificados: [CertificadoDiag]
}
struct IntercambioSsh: Decodable, Hashable { let identificacion: String; let kex: [String]; let kex_poscuanticos: [String]; let kex_estricto: Bool }
struct IntercambioIke: Decodable, Hashable { let grupos: [String]; let preferido: String?; let mlkem: String? }
struct IntercambioDns: Decodable, Hashable {
    let resolvedor: String; let validada: Bool; let llaves: [String]; let delegaciones: [String]
    let firmas: [String]; let caa: [String]; let tlsa: [String]; let dkim: [String]
}
struct IntercambioIdentidad: Decodable, Hashable {
    let documento: String; let emisor: String?; let algoritmos: [String]; let jwks: String?
    let llaves: [String]; let certificados: [String]
}
struct RecetaDiag: Decodable, Hashable { let id: String; let titulo: String; let pasos: [String]; let hallazgos: [String] }
struct Diagnostico: Decodable, Hashable, Identifiable {
    var id: String { objetivo }
    let objetivo: String; let protocolo: String; let conectividad: Conectividad
    let tls: IntercambioTls?; let certificados: Cadena?; let ssh: IntercambioSsh?
    let ike: IntercambioIke?; let dns: IntercambioDns?; let identidad: IntercambioIdentidad?
    let hallazgos: [Hallazgo]
    let recetas: [RecetaDiag]?
    var peor: String? { ["critico", "alto", "medio", "bajo", "info"].first { n in hallazgos.contains { $0.nivel == n } } }
}
struct DocumentoDiagnostico: Decodable { let diagnosticos: [Diagnostico] }

func colorNivel(_ nivel: String?) -> Color {
    switch nivel {
    case "critico": return .red
    case "alto": return .orange
    case "medio": return Marca.ambar
    case "bajo": return .blue
    case nil: return .green
    default: return .secondary
    }
}

func etiquetaNivel(_ nivel: String) -> String {
    ["critico": "CRÍTICO", "alto": "ALTO", "medio": "MEDIO", "bajo": "BAJO", "info": "INFO"][nivel] ?? nivel.uppercased()
}

@MainActor final class DiagnosisModel: ObservableObject {
    static let maximoObjetivos = 20
    @Published var input = ""
    @Published var authority: URL?
    @Published var status = "Escribe uno o más servicios (p. ej. www.ejemplo.mx, smtp://correo.ejemplo.mx, ssh://bastion:22, dns://ejemplo.mx, oidc://login.ejemplo.mx)."
    @Published var busy = false
    @Published var results: [Diagnostico] = []
    @Published var json: Data?
    private var job: ScanJob?
    private var generation = UUID()

    /// Objetivos escritos por la persona; nunca se interpretan como opciones del motor.
    var targets: [String] {
        input.split(whereSeparator: { $0 == "," || $0.isWhitespace }).map(String.init).filter { !$0.isEmpty }
    }
    func chooseAuthority() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true; panel.canChooseDirectories = false; panel.allowsMultipleSelection = false
        if panel.runModal() == .OK { authority = panel.url }
    }
    func cancel() {
        generation = UUID()
        job?.cancel(); job = nil
        if busy { status = "Diagnóstico cancelado." }
        busy = false
    }
    func run() {
        let targets = self.targets
        guard !busy, !targets.isEmpty else { return }
        guard targets.count <= Self.maximoObjetivos else {
            status = "Diagnostica como máximo \(Self.maximoObjetivos) servicios a la vez."; return
        }
        guard !targets.contains(where: { $0.hasPrefix("-") }) else {
            status = "Un servicio no puede empezar con «-»."; return
        }
        guard let executable = Bundle.main.url(forAuxiliaryExecutable: "suaya-engine") else {
            status = "El paquete no contiene el motor SUAYA. Reinstala la aplicación."; return
        }
        let id = UUID(); generation = id
        busy = true; results = []; json = nil
        status = "Diagnosticando \(targets.count) servicio(s)… cada uno recibe unas pocas conexiones breves."
        let authority = self.authority
        let proc = Process(); let job = ScanJob(); self.job = job
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let dir = FileManager.default.temporaryDirectory.appendingPathComponent("suaya-diag-\(id)")
            defer { try? FileManager.default.removeItem(at: dir) }
            do {
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
                let out = dir.appendingPathComponent("diagnostico.json")
                var args = ["diagnosticar", "--json", out.path]
                if let authority { args += ["--ca", authority.path] }
                // «--» cierra las opciones: lo escrito solo puede ser un objetivo.
                args += ["--"] + targets
                proc.executableURL = executable
                proc.arguments = args
                proc.standardOutput = FileHandle.nullDevice; proc.standardError = FileHandle.nullDevice
                try job.run(proc); proc.waitUntilExit()
                guard proc.terminationStatus == 0 else {
                    DispatchQueue.main.async {
                        guard let self, self.generation == id else { return }
                        self.busy = false; self.job = nil
                        self.status = "El diagnóstico falló (código \(proc.terminationStatus)). Revisa la escritura de los servicios."
                    }; return
                }
                let bytes = try Data(contentsOf: out)
                let documento = try JSONDecoder().decode(DocumentoDiagnostico.self, from: bytes)
                DispatchQueue.main.async {
                    guard let self, self.generation == id else { return }
                    self.results = documento.diagnosticos; self.json = bytes
                    self.busy = false; self.job = nil
                    let criticos = documento.diagnosticos.filter { $0.peor == "critico" }.count
                    self.status = "Diagnóstico terminado: \(documento.diagnosticos.count) servicio(s), \(criticos) con hallazgos críticos."
                }
            } catch {
                DispatchQueue.main.async {
                    guard let self, self.generation == id else { return }
                    self.busy = false; self.job = nil
                    self.status = "No se pudo completar el diagnóstico: \(error.localizedDescription)"
                }
            }
        }
    }
    func export() {
        guard let json else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "suaya-diagnostico.json"
        panel.allowedContentTypes = [.json]
        if panel.runModal() == .OK, let url = panel.url {
            do {
                try writePrivately(json, to: url)
                status = "Archivo guardado: \(url.lastPathComponent)"
            } catch { status = "Error de exportación: \(error.localizedDescription)" }
        }
    }
}

struct DiagnosisRow: View {
    let d: Diagnostico
    func saludo(_ s: SaludoTls) -> String {
        guard s.exito else { return "falló (\(s.error ?? ""))" }
        var partes = [s.version, s.grupo].compactMap { $0 }
        if s.reintento { partes.append("HelloRetryRequest") }
        if let f = s.esquema_firma { partes.append(s.firma_verificada == true ? "firma \(f) verificada" : "firma \(f)") }
        return partes.joined(separator: " · ")
    }
    var body: some View {
        DisclosureGroup {
            VStack(alignment: .leading, spacing: 4) {
                let k = d.conectividad
                if let e = k.error_resolucion { Text("DNS: sin resolver (\(e))") }
                ForEach(k.direcciones, id: \.self) { x in
                    Text("\(x.ip) (\(x.familia)): \(x.estado)\(x.milisegundos.map { " en \($0) ms" } ?? "")")
                }
                if let st = k.starttls { Text("STARTTLS: \(st)") }
                if let t = d.tls {
                    Text("Cliente moderno: \(saludo(t.moderno))")
                    Text("Cliente clásico: \(saludo(t.clasico))")
                }
                if let c = d.certificados {
                    Text("Cadena (\(c.certificados.count), \(c.bytes) bytes): \(c.error_nombre ?? c.error_validacion ?? "válida para un cliente estándar")")
                    ForEach(Array(c.certificados.enumerated()), id: \.offset) { i, x in
                        Text("  \(i + 1). \(x.nombre) · \(x.algoritmo_llave) · vence \(String(x.no_despues.prefix(10))) (\(x.dias_restantes) días)")
                    }
                }
                if let s = d.ssh {
                    Text(s.identificacion)
                    Text("KEX: \(s.kex.joined(separator: ", "))")
                    Text(s.kex_estricto ? "strict KEX anunciado" : "sin strict KEX")
                }
                if let i = d.ike {
                    Text("IKEv2: \(i.grupos.joined(separator: ", "))")
                    if let m = i.mlkem { Text("Intercambio adicional: \(m)") }
                }
                if let x = d.dns {
                    Text("Resolvedor: \(x.resolvedor)\(x.validada ? " · cadena DNSSEC validada" : "")")
                    ForEach([("DNSKEY", x.llaves), ("DS", x.delegaciones), ("RRSIG", x.firmas), ("CAA", x.caa), ("TLSA", x.tlsa), ("DKIM", x.dkim)], id: \.0) { titulo, lista in
                        if !lista.isEmpty { Text("\(titulo): \(lista.joined(separator: " | "))") }
                    }
                }
                if let x = d.identidad {
                    Text("Documento: \(x.documento)")
                    ForEach(x.algoritmos, id: \.self) { Text($0) }
                    if let j = x.jwks { Text("JWKS: \(j) (\(x.llaves.count) llaves)") }
                    ForEach(x.certificados, id: \.self) { Text("Certificado \($0)") }
                }
                Divider()
                ForEach(d.hallazgos, id: \.self) { h in
                    HStack(alignment: .firstTextBaseline) {
                        Nivel(nivel: h.nivel).frame(width: 86, alignment: .leading)
                        Text(h.codigo).font(.caption.monospaced()).frame(width: 170, alignment: .leading)
                        Text(h.mensaje)
                    }
                }
                if let recetas = d.recetas, !recetas.isEmpty {
                    Divider()
                    Label("Cómo corregir", systemImage: "wrench.and.screwdriver").font(.callout.bold()).foregroundStyle(Marca.acento)
                    ForEach(recetas, id: \.self) { r in
                        Text("\(r.titulo) (\(r.hallazgos.joined(separator: ", ")))").bold()
                        ForEach(Array(r.pasos.enumerated()), id: \.offset) { i, paso in Text("  \(i + 1). \(paso)") }
                    }
                }
            }.textSelection(.enabled).font(.callout).padding(.vertical, 4)
        } label: {
            HStack {
                Circle().fill(colorNivel(d.peor)).frame(width: 10, height: 10)
                Text(d.objetivo).font(.headline)
                Spacer()
                if let g = d.tls?.moderno.grupo { Text(g).font(.caption.monospaced()).foregroundStyle(.secondary) }
                Nivel(nivel: d.peor)
            }
        }
    }
}

// MARK: - Identidad visual

/// Colores y recursos tomados del logotipo de Suaya.
enum Marca {
    static func nscolor(_ hex: UInt32) -> NSColor {
        NSColor(srgbRed: CGFloat((hex >> 16) & 0xff) / 255, green: CGFloat((hex >> 8) & 0xff) / 255,
                blue: CGFloat(hex & 0xff) / 255, alpha: 1)
    }
    /// Color que cambia entre la apariencia clara y la oscura.
    static func adaptable(_ claro: UInt32, _ oscuro: UInt32) -> Color {
        Color(nsColor: NSColor(name: nil) { apariencia in
            apariencia.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? nscolor(oscuro) : nscolor(claro)
        })
    }
    static let marino = Color(nsColor: nscolor(0x0D1B3E))
    static let morado = Color(nsColor: nscolor(0x4A1A90))
    static let azul = Color(nsColor: nscolor(0x0A7FC8))
    /// Acento de controles y títulos: el morado del escudo, más claro en modo oscuro.
    static let acento = adaptable(0x4A1A90, 0xA88BF0)
    static let tinta = adaptable(0x0D1B3E, 0xE6E9F2)
    static let ambar = adaptable(0x9A6B00, 0xF2C94C)
    static let degradado = LinearGradient(colors: [marino, morado, azul], startPoint: .topLeading, endPoint: .bottomTrailing)
    /// Emblema sin texto, incluido en Contents/Resources por empaquetado/build-macos.sh.
    static let emblema: NSImage? = Bundle.main.image(forResource: "emblema")
    static var version: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String).map { "v\($0)" } ?? ""
    }
}

/// El emblema sobre una placa clara: el venado es azul marino y se perdería en fondos oscuros.
struct Insignia: View {
    var lado: CGFloat = 84
    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: lado * 0.24, style: .continuous).fill(Color.white)
                .shadow(color: .black.opacity(0.25), radius: 6, y: 3)
            if let imagen = Marca.emblema {
                Image(nsImage: imagen).resizable().interpolation(.high).aspectRatio(contentMode: .fit).padding(lado * 0.07)
            } else {
                Image(systemName: "shield.lefthalf.filled").font(.system(size: lado * 0.5)).foregroundStyle(Marca.degradado)
            }
        }
        .frame(width: lado, height: lado)
        .accessibilityHidden(true)
    }
}

/// Greca de rombos, como el bordado del venado.
struct Greca: View {
    var color = Color.white.opacity(0.24)
    var body: some View {
        Canvas { contexto, tamano in
            let paso: CGFloat = 14, radio: CGFloat = 4.5, y = tamano.height / 2
            var x = paso / 2
            while x < tamano.width {
                var rombo = Path()
                rombo.move(to: CGPoint(x: x, y: y - radio))
                rombo.addLine(to: CGPoint(x: x + radio, y: y))
                rombo.addLine(to: CGPoint(x: x, y: y + radio))
                rombo.addLine(to: CGPoint(x: x - radio, y: y))
                rombo.closeSubpath()
                contexto.stroke(rombo, with: .color(color), lineWidth: 1.5)
                x += paso
            }
        }
        .frame(height: 12)
        .accessibilityHidden(true)
    }
}

struct Encabezado: View {
    var body: some View {
        VStack(spacing: 0) {
            HStack(alignment: .center, spacing: 18) {
                Insignia(lado: 84)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Text("SUAYA").font(.system(size: 34, weight: .heavy)).kerning(3)
                        Text(Marca.version).font(.caption.monospaced()).opacity(0.75)
                    }
                    Text("Inventario criptográfico (CBOM)").font(.headline)
                    Text("Diagnóstico y migración a estándares poscuánticos").font(.subheadline).opacity(0.85)
                }
                Spacer(minLength: 12)
                Text("Protege lo que sostiene tu criptografía.")
                    .font(.callout.weight(.semibold)).italic()
                    .padding(.horizontal, 14).padding(.vertical, 7)
                    .background(Capsule().fill(Color.white.opacity(0.14)))
                    .overlay(Capsule().stroke(Color.white.opacity(0.35)))
            }
            .padding(.horizontal, 20).padding(.top, 16).padding(.bottom, 8)
            Greca().padding(.horizontal, 20).padding(.bottom, 8)
        }
        .foregroundColor(.white)
        .background(Marca.degradado)
        .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
    }
}

struct Tarjeta<Contenido: View>: View {
    let titulo: String
    let icono: String
    @ViewBuilder let contenido: () -> Contenido
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label(titulo, systemImage: icono).font(.headline).foregroundStyle(Marca.acento)
            contenido()
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(Color.primary.opacity(0.08)))
    }
}

struct Indicador: View {
    let valor: String
    let etiqueta: String
    let icono: String
    var color = Marca.tinta
    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: icono).font(.title2).foregroundStyle(color).frame(width: 30)
            VStack(alignment: .leading, spacing: 0) {
                Text(valor).font(.system(size: 24, weight: .bold, design: .rounded)).foregroundStyle(color)
                Text(etiqueta).font(.caption).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
        .padding(12)
        .frame(maxWidth: .infinity)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(color.opacity(0.08)))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(color.opacity(0.18)))
    }
}

struct Nivel: View {
    let nivel: String?
    var body: some View {
        Text(nivel.map(etiquetaNivel) ?? "SIN HALLAZGOS")
            .font(.caption2.weight(.bold))
            .padding(.horizontal, 7).padding(.vertical, 2)
            .foregroundStyle(colorNivel(nivel))
            .background(Capsule().fill(colorNivel(nivel).opacity(0.15)))
    }
}

struct LineaEstado: View {
    let texto: String
    let ocupado: Bool
    var body: some View {
        HStack(spacing: 8) {
            if ocupado { ProgressView().controlSize(.small) } else { Image(systemName: "info.circle").foregroundStyle(.secondary) }
            Text(texto).textSelection(.enabled)
        }
        .font(.callout)
    }
}

struct Vacio: View {
    let texto: String
    var body: some View {
        VStack(spacing: 12) {
            Insignia(lado: 64).opacity(0.55)
            Text(texto).multilineTextAlignment(.center).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true).frame(maxWidth: 440)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(.vertical, 24)
    }
}

// MARK: - Vistas

struct DiagnosisView: View {
    @ObservedObject var model: DiagnosisModel
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Tarjeta(titulo: "Servicios a diagnosticar", icono: "network") {
                HStack(spacing: 10) {
                    TextField("www.ejemplo.mx  ssh://bastion:22  ike://vpn.ejemplo.mx  dns://ejemplo.mx  oidc://login.ejemplo.mx", text: $model.input)
                        .textFieldStyle(.roundedBorder).disabled(model.busy).onSubmit { model.run() }
                    if model.busy { Button("Cancelar") { model.cancel() } }
                    Button { model.run() } label: { Label("Diagnosticar", systemImage: "stethoscope") }
                        .buttonStyle(.borderedProminent).controlSize(.large)
                        .disabled(model.targets.isEmpty || model.busy).keyboardShortcut(.return)
                }
                HStack(spacing: 10) {
                    Button("Autoridad propia (PEM)…") { model.chooseAuthority() }.disabled(model.busy)
                    Text(model.authority?.lastPathComponent ?? "Autoridades del sistema").foregroundStyle(.secondary).lineLimit(1)
                    if model.authority != nil { Button("Quitar") { model.authority = nil }.disabled(model.busy) }
                    Spacer()
                    Button { model.export() } label: { Label("Exportar JSON", systemImage: "square.and.arrow.up") }
                        .disabled(model.json == nil)
                }
                LineaEstado(texto: model.status, ocupado: model.busy)
            }
            Tarjeta(titulo: "Resultados", icono: "checklist") {
                if model.results.isEmpty {
                    Vacio(texto: "Aún no hay diagnósticos. Escribe uno o más servicios y pulsa Diagnosticar.")
                } else {
                    List(model.results) { d in DiagnosisRow(d: d) }
                        .listStyle(.inset)
                }
            }
            Text("Diagnostique solo sistemas que administre o que tenga autorización expresa para evaluar. No se envían datos de aplicación.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}

enum Seccion: Hashable { case inventario, diagnostico }

/// Sección visible. Es un objeto observable y no @State: el swiftc de Command
/// Line Tools no incluye el complemento de macros de SwiftUI.
@MainActor final class Navegacion: ObservableObject { @Published var seccion = Seccion.inventario }

struct ContentView: View {
    // Los modelos viven aquí para conservar resultados y trabajos al cambiar de sección.
    @StateObject private var inventario = ScanModel()
    @StateObject private var diagnostico = DiagnosisModel()
    @StateObject private var navegacion = Navegacion()
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Encabezado()
            Picker("Sección", selection: $navegacion.seccion) {
                Label("Inventario", systemImage: "square.stack.3d.up").tag(Seccion.inventario)
                Label("Diagnóstico de red", systemImage: "network").tag(Seccion.diagnostico)
            }
            .pickerStyle(.segmented).labelsHidden().fixedSize()
            switch navegacion.seccion {
            case .inventario: InventoryView(model: inventario)
            case .diagnostico: DiagnosisView(model: diagnostico)
            }
        }
        .padding(20)
        .frame(minWidth: 960, minHeight: 700)
        .tint(Marca.acento)
        .onDisappear { inventario.cancel(); diagnostico.cancel() }
    }
}

struct InventoryView: View {
    @ObservedObject var model: ScanModel
    var cobertura: (String, String, Color) {
        switch model.completo {
        case .some(true): return ("Completa", "checkmark.seal.fill", .green)
        case .some(false): return ("Con avisos", "exclamationmark.bubble.fill", Marca.ambar)
        case .none: return ("Sin escanear", "seal", Marca.tinta)
        }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Tarjeta(titulo: "Qué inventariar", icono: "folder.badge.gearshape") {
                HStack(spacing: 10) {
                    Image(systemName: model.target == nil ? "folder" : "folder.fill").foregroundStyle(.secondary)
                    Text(model.target?.path ?? "Sin objetivo seleccionado").lineLimit(1).truncationMode(.middle)
                        .foregroundStyle(model.target == nil ? .secondary : .primary)
                    Spacer()
                    if model.target != nil { Button("Quitar") { model.target = nil }.disabled(model.busy) }
                    Button("Elegir archivo o carpeta…") { model.choose() }.disabled(model.busy)
                }
                HStack(spacing: 10) {
                    Picker("Perfil", selection: $model.profile) {
                        ForEach(perfiles, id: \.0) { id, nombre in Text(nombre).tag(id) }
                    }.frame(maxWidth: 280).disabled(model.busy)
                    Button("Organización (TOML)…") { model.chooseOrganization() }.disabled(model.busy)
                    Text(model.organization?.lastPathComponent ?? "Sin contexto").foregroundStyle(.secondary).lineLimit(1)
                    if model.organization != nil { Button("Quitar") { model.organization = nil }.disabled(model.busy) }
                    Spacer()
                    Toggle("Incluir el llavero de macOS", isOn: $model.keychain).toggleStyle(.switch).controlSize(.small).disabled(model.busy)
                        .help("Agrega los certificados del llavero (raíces del sistema, llavero del sistema y del usuario). Nunca lee llaves privadas.")
                }
                HStack(spacing: 10) {
                    LineaEstado(texto: model.status, ocupado: model.busy)
                    Spacer()
                    if model.busy { Button("Cancelar") { model.cancel() } }
                    Button { model.scan() } label: { Label("Escanear", systemImage: "magnifyingglass") }
                        .buttonStyle(.borderedProminent).controlSize(.large)
                        .disabled(!model.canScan).keyboardShortcut(.return)
                }
            }
            HStack(spacing: 12) {
                Indicador(valor: "\(model.components.count)", etiqueta: "Activos criptográficos", icono: "key.fill")
                Indicador(valor: "\(model.critical)", etiqueta: "Críticos (prioridad 1)", icono: "exclamationmark.triangle.fill",
                          color: model.critical > 0 ? .red : Marca.tinta)
                Indicador(valor: cobertura.0, etiqueta: "Cobertura del escaneo", icono: cobertura.1, color: cobertura.2)
            }
            Tarjeta(titulo: "Activos encontrados", icono: "list.bullet.rectangle") {
                HStack {
                    Text("Clasificación, evidencia y recetas de migración en el reporte HTML.").font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Menu {
                        Button("CBOM (CycloneDX JSON)") { model.export(.cbom) }.disabled(model.cbom == nil)
                        Button("Reporte HTML") { model.export(.html) }.disabled(model.html == nil)
                        Button("Inventario CSV") { model.export(.csv) }.disabled(model.csv == nil)
                        Button("Hallazgos SARIF") { model.export(.sarif) }.disabled(model.sarif == nil)
                    } label: { Label("Exportar", systemImage: "square.and.arrow.up") }
                        .fixedSize().disabled(model.cbom == nil)
                    Button { model.clear() } label: { Label("Limpiar", systemImage: "trash") }
                }
                if model.components.isEmpty {
                    Vacio(texto: "Aún no hay inventario. Elige un archivo o carpeta, o incluye el llavero, y pulsa Escanear.")
                } else {
                    List(Array(model.components.enumerated()), id: \.offset) { _, name in
                        Label(name, systemImage: "key").textSelection(.enabled)
                    }
                    .listStyle(.inset(alternatesRowBackgrounds: true))
                }
            }
            Text("RSA, ECC y DH requieren evaluación de migración poscuántica independientemente de su tamaño. La clasificación y evidencia están en el reporte.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}

@main struct SuayaApp: App {
    var body: some Scene {
        WindowGroup("SUAYA") { ContentView() }
            .defaultSize(width: 1120, height: 860)
            .commands { CommandGroup(replacing: .newItem) {} }
    }
}

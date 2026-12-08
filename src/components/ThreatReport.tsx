"use client";

import { useState } from "react";
import { ScanResult, Severity, SourceStatus } from "@/lib/types";
import { formatDate, severityLabel } from "@/lib/utils";
import { RiskGauge } from "./RiskGauge";

const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

const SEV_PILL: Record<Severity, string> = {
  critical: "text-[#FF3333] bg-[#FF3333]/12 border-[#FF3333]/35",
  high: "text-[#FF7A2F] bg-[#FF7A2F]/12 border-[#FF7A2F]/32",
  medium: "text-[#E5B842] bg-[#E5B842]/11 border-[#E5B842]/30",
  low: "text-[#78A9FF] bg-[#78A9FF]/11 border-[#78A9FF]/28",
  info: "text-[#A3A3A3] bg-white/5 border-white/15",
};

const SEV_BORDER: Record<Severity, string> = {
  critical: "border-l-[#FF3333]",
  high: "border-l-[#FF7A2F]",
  medium: "border-l-[#E5B842]",
  low: "border-l-[#78A9FF]",
  info: "border-l-[#444444]",
};

function classifyThreat(result: ScanResult): string {
  if (result.verdict === "clean") return "SIN AMENAZAS DETECTADAS";

  const blob = [
    result.summary,
    ...result.findings.map((f) => `${f.title} ${f.description} ${f.mitre ?? ""}`),
  ]
    .join(" ")
    .toLowerCase();

  if (result.type === "apk") {
    if (blob.includes("sms") || blob.includes("accessibility") || blob.includes("troyano")) {
      return "MALWARE · TROYANO APK";
    }
    return result.verdict === "malicious" ? "MALWARE · APK" : "APK SOSPECHOSO";
  }

  if (result.type === "file" || result.type === "hash") {
    if (blob.includes("ransomware")) return "MALWARE · RANSOMWARE";
    if (blob.includes("eicar")) return "FIRMA DE PRUEBA EICAR";
    return result.verdict === "malicious" ? "MALWARE DETECTADO" : "ARCHIVO SOSPECHOSO";
  }

  if (result.type === "ip") {
    if (blob.includes("tor")) return "NODO TOR · ESCANEO / ABUSO";
    if (blob.includes("botnet") || blob.includes("c2")) return "INFRAESTRUCTURA C2 / BOTNET";
    return result.verdict === "malicious" ? "IP MALICIOSA" : "IP SOSPECHOSA";
  }

  // URL / Domain
  if (
    blob.includes("phishing") ||
    blob.includes("typosquatting") ||
    blob.includes("suplantación") ||
    blob.includes("credenciales") ||
    blob.includes("homográfico") ||
    blob.includes("punycode")
  ) {
    return "PHISHING";
  }
  if (blob.includes("malware") || blob.includes("payload") || blob.includes("descarga")) {
    return "DISTRIBUCIÓN DE MALWARE";
  }

  return result.verdict === "malicious" ? "AMENAZA ACTIVA" : "ACTIVIDAD SOSPECHOSA";
}

function getSourceTag(sources: Record<string, SourceStatus> | undefined, keys: string[], isLiveResult: boolean): string {
  if (!isLiveResult) return " [Simulado]";
  if (!sources) return "";
  const matched = keys.some((k) => sources[k] === "live");
  return matched ? "" : " [Simulado]";
}

function buildTelemetryRows(result: ScanResult): [string, string][] {
  const rows: [string, string][] = [];
  const ev = result.evidence;
  const isLive = Boolean(result.isLive || result.dataSource === "live");
  const src = result.sources;

  rows.push(["Clasificación", classifyThreat(result)]);

  if (ev.whois) {
    const tag = getSourceTag(src, ["rdap", "whois"], isLive);
    if (ev.whois.ageDays !== undefined) {
      rows.push(["Edad WHOIS", `${ev.whois.ageDays} días${ev.whois.created ? ` (${ev.whois.created})` : ""}${tag}`]);
    } else if (ev.whois.registrar) {
      rows.push(["Registrador", `${ev.whois.registrar}${tag}`]);
    }
  }

  if (ev.dns?.a && ev.dns.a.length > 0) {
    const tag = getSourceTag(src, ["dns"], isLive);
    rows.push(["DNS A", `${ev.dns.a.slice(0, 2).join(", ")}${tag}`]);
  }

  if (ev.ssl) {
    const tag = getSourceTag(src, ["tls", "ssl"], isLive);
    const status = ev.ssl.expired
      ? "Expirado"
      : ev.ssl.daysUntilExpiry !== undefined
      ? `Válido · ${ev.ssl.daysUntilExpiry}d`
      : "Válido";
    rows.push(["TLS / SSL", `${ev.ssl.issuer ?? "Certificado"} · ${status}${tag}`]);
  }

  if (ev.redirectChain && ev.redirectChain.length > 0) {
    rows.push(["Redirecciones", `${ev.redirectChain.length} salto${ev.redirectChain.length > 1 ? "s" : ""}`]);
  }

  if (ev.geolocation) {
    const tag = getSourceTag(src, ["geo", "ipinfo"], isLive);
    rows.push([
      "ASN / Ubicación",
      `${ev.geolocation.asn} · ${ev.geolocation.country}${ev.geolocation.city ? ` (${ev.geolocation.city})` : ""}${tag}`,
    ]);
  }

  if (ev.reverseDns) {
    rows.push(["Reverse DNS", ev.reverseDns]);
  }

  if (ev.reputation) {
    const tag = getSourceTag(src, ["abuseipdb", "virustotal", "threatintel"], isLive);
    const listedCount = ev.reputation.blacklists.filter((b) => b.listed).length;
    rows.push([
      "Reputación / Listas",
      `Abuse ${ev.reputation.abuseScore}/100 · ${listedCount}/${ev.reputation.blacklists.length} listas${tag}`,
    ]);
  }

  if (ev.ports && ev.ports.length > 0) {
    const open = ev.ports.filter((p) => p.state === "open").map((p) => p.port);
    if (open.length > 0) {
      const tag = getSourceTag(src, ["shodan", "ports"], isLive);
      rows.push(["Puertos abiertos", `${open.slice(0, 6).join(", ")}${tag}`]);
    }
  }

  if (ev.fileInfo) {
    rows.push(["Archivo", `${ev.fileInfo.name} (${ev.fileInfo.size})`]);
    if (ev.fileInfo.sha256) {
      rows.push(["SHA-256", `${ev.fileInfo.sha256.slice(0, 16)}…${ev.fileInfo.sha256.slice(-8)}`]);
    }
    if (ev.fileInfo.entropy !== undefined) {
      const level = ev.fileInfo.entropy >= 7.2 ? "alta / posible ofuscación" : ev.fileInfo.entropy >= 6.0 ? "moderada" : "normal";
      rows.push(["Entropía", `${ev.fileInfo.entropy.toFixed(2)} / 8.00 (${level})`]);
    }
  }

  if (ev.permissions && ev.permissions.length > 0) {
    const risky = ev.permissions.filter((p) => p.requested && (p.severity === "critical" || p.severity === "high")).length;
    const total = ev.permissions.filter((p) => p.requested).length;
    rows.push(["Permisos APK", `${risky} peligrosos / ${total} solicitados`]);
  }

  if (ev.vtDetections && ev.vtDetections.length > 0) {
    const tag = getSourceTag(src, ["virustotal"], isLive);
    rows.push(["Detecciones motores", `${ev.vtDetections.length} motores alertan${tag}`]);
  }

  if (ev.iocs && ev.iocs.length > 0) {
    rows.push(["IOCs extraídos", `${ev.iocs.length} indicador${ev.iocs.length > 1 ? "es" : ""}`]);
  }

  rows.push(["Fecha de análisis", formatDate(result.timestamp)]);

  return rows.slice(0, 7);
}

function buildFiveActions(result: ScanResult): string[] {
  const base = result.recommendations
    .map((r) => r.trim())
    .filter((r) => r.length > 0);

  const fallbacksByContext: Record<string, string[]> = {
    url: [
      "Cierra el enlace de inmediato y no ingreses contraseñas, códigos 2FA ni datos bancarios.",
      "Si ya enviaste credenciales, cámbialas de inmediato en el sitio oficial y en cuentas donde las repitas.",
      "Activa verificación en dos pasos (2FA por app autenticadora) en las cuentas relacionadas.",
      "Bloquea el dominio en tu DNS, firewall corporativo o filtro de correo entrante.",
      "Reporta la URL a Google Safe Browsing y audita accesos recientes en los logs de red.",
    ],
    apk: [
      "No instales este archivo APK y elimínalo de inmediato de tu carpeta de descargas.",
      "Si ya fue instalado, desconecta Wi-Fi/datos móviles y desinstálalo desde el Modo Seguro de Android.",
      "Revoca permisos de Accesibilidad y Administrador de dispositivos en Ajustes si bloquea la desinstalación.",
      "Cambia desde otro dispositivo limpio las contraseñas de banca, correo y cuentas críticas.",
      "Ejecuta un análisis con Google Play Protect y bloquea cualquier IP o dominio C2 detectado.",
    ],
    ip: [
      "Bloquea esta IP en tu firewall perimetral o WAF si detectas tráfico hacia rutas sensibles.",
      "Audita los logs de autenticación de las últimas 48h buscando intentos de fuerza bruta desde esta IP.",
      "Aplica rate limiting estricto y bloqueo temporal tras múltiples intentos fallidos de acceso.",
      "Deshabilita el acceso SSH por contraseña y exige autenticación por llaves públicas.",
      "Agrega esta dirección a las listas de vigilancia de tu SIEM o fail2ban.",
    ],
    hash: [
      "No ejecutes el binario asociado a este hash y muévelo a cuarentena aislada.",
      "Busca este SHA-256/MD5 en tus endpoints o EDR para verificar si estuvo presente en otros equipos.",
      "Desconecta de la red cualquier equipo donde el archivo haya sido ejecutado.",
      "Restaura archivos afectados desde copias de seguridad verificadas y rota credenciales locales.",
      "Registra el hash en las reglas de bloqueo de tu antivirus o política AppLocker/EDR.",
    ],
    clean: [
      "No se detectaron amenazas activas; puedes continuar con precaución estándar.",
      "Verifica siempre que el dominio o remitente coincida letra por letra antes de autenticarte.",
      "Evita reutilizar contraseñas entre distintos servicios y mantén 2FA habilitado.",
      "Mantén navegador, sistema operativo y certificados raíz actualizados.",
      "Si el recurso solicita descargas inesperadas o permisos inusuales, vuelve a escanearlo.",
    ],
  };

  const poolKey =
    result.verdict === "clean"
      ? "clean"
      : result.type === "apk"
      ? "apk"
      : result.type === "ip"
      ? "ip"
      : result.type === "hash" || result.type === "file"
      ? "hash"
      : "url";

  const merged: string[] = [];
  const seen = new Set<string>();

  for (const item of [...base, ...fallbacksByContext[poolKey]]) {
    const key = item.toLowerCase().slice(0, 40);
    if (!seen.has(key)) {
      seen.add(key);
      merged.push(item);
    }
    if (merged.length >= 5) break;
  }

  return merged;
}

export function ThreatReport({
  result,
  onNewScan,
}: {
  result: ScanResult;
  onNewScan: () => void;
}) {
  const [copied, setCopied] = useState(false);
  const [showDeepEvidence, setShowDeepEvidence] = useState(false);

  const isLive = Boolean(result.isLive || result.dataSource === "live");
  const threatClass = classifyThreat(result);

  const sortedFindings = [...result.findings].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
  );

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of sortedFindings) {
    if (f.severity in counts) {
      counts[f.severity as keyof typeof counts] += 1;
    }
  }

  const telemetryRows = buildTelemetryRows(result);
  const actions = buildFiveActions(result);

  const verdictLabel =
    result.verdict === "malicious"
      ? "Malicioso"
      : result.verdict === "suspicious"
      ? "Sospechoso"
      : result.verdict === "clean"
      ? "Limpio"
      : "Desconocido";

  const verdictPillClass =
    result.verdict === "malicious"
      ? SEV_PILL.critical
      : result.verdict === "suspicious"
      ? SEV_PILL.high
      : "text-[#D8D8D8] bg-white/6 border-white/20";

  const handleCopyIoc = async () => {
    try {
      await navigator.clipboard.writeText(result.normalizedInput || result.input);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignorar si clipboard no está disponible
    }
  };

  const handleExportJson = () => {
    const payload = {
      ...result,
      dataSource: isLive ? "live" : "simulated",
      simulatedNotice: isLive
        ? undefined
        : "Este reporte contiene módulos heurísticos/simulados marcados explícitamente.",
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `secscanner-${result.type}-${result.id.slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handlePrint = () => {
    window.print();
  };

  const hasDeepTables = Boolean(
    (result.evidence.permissions && result.evidence.permissions.length > 0) ||
      (result.evidence.httpHeaders && Object.keys(result.evidence.httpHeaders).length > 0) ||
      (result.evidence.ports && result.evidence.ports.length > 0) ||
      (result.evidence.vtDetections && result.evidence.vtDetections.length > 0) ||
      (result.evidence.redirectChain && result.evidence.redirectChain.length > 0) ||
      (result.evidence.iocs && result.evidence.iocs.length > 0)
  );

  return (
    <div className="w-full space-y-3.5 animate-fade-up">
      {/* ── 1. CABECERA BENTO DIRECTA AL GRANO ── */}
      <section className="rounded-xl bg-[#0D0D0D]/90 backdrop-blur-xl border border-white/12 p-5 sm:p-6 grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_auto] gap-6 items-center">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2 mb-2.5">
            <span className="inline-flex items-center font-mono text-[10.5px] font-bold tracking-[0.08em] uppercase px-2.5 py-1 rounded bg-white text-black">
              {threatClass}
            </span>
            <span
              className={`inline-flex items-center font-mono text-[10px] font-bold tracking-[0.08em] uppercase px-2 py-0.5 rounded border ${verdictPillClass}`}
            >
              {verdictLabel}
            </span>
            <span className="inline-flex items-center font-mono text-[10.5px] uppercase text-[#CCCCCC] bg-white/5 border border-white/12 px-2 py-0.5 rounded">
              {result.type}
            </span>
            <span
              title={
                isLive
                  ? "Consulta ejecutada con verificación en vivo."
                  : "Incluye módulos heurísticos/simulados marcados en la evidencia."
              }
              className={`inline-flex items-center font-mono text-[10.5px] px-2 py-0.5 rounded border ${
                isLive
                  ? "text-[#E0E0E0] bg-white/5 border-white/20"
                  : "text-[#E5B842] bg-[#E5B842]/10 border-[#E5B842]/28"
              }`}
            >
              {isLive ? "Verificado en vivo" : "Heurística local + módulos simulados"}
            </span>
            <span className="font-mono text-[11px] text-[#8A8A8A] tabular-nums">
              {(result.scanDurationMs / 1000).toFixed(2)}s
            </span>
          </div>

          <h1 className="font-mono text-base sm:text-lg font-semibold text-white break-all tracking-tight mb-3">
            {result.normalizedInput || result.input}
          </h1>

          <div className="flex flex-wrap items-center gap-2 print:hidden">
            <button
              type="button"
              onClick={handleExportJson}
              className="font-mono text-[11px] font-bold px-3 py-1.5 rounded-md bg-white text-black hover:bg-[#E0E0E0] transition cursor-pointer"
            >
              Exportar JSON
            </button>
            <button
              type="button"
              onClick={handlePrint}
              className="font-mono text-[11px] px-3 py-1.5 rounded-md bg-[#141414]/85 border border-white/12 text-[#CCCCCC] hover:border-white/30 hover:text-white transition cursor-pointer"
            >
              Imprimir PDF
            </button>
            <button
              type="button"
              onClick={handleCopyIoc}
              className="font-mono text-[11px] px-3 py-1.5 rounded-md bg-[#141414]/85 border border-white/12 text-[#CCCCCC] hover:border-white/30 hover:text-white transition cursor-pointer"
            >
              {copied ? "IOC copiado" : "Copiar IOC"}
            </button>
            <button
              type="button"
              onClick={onNewScan}
              className="font-mono text-[11px] px-3 py-1.5 rounded-md bg-[#141414]/85 border border-white/12 text-[#CCCCCC] hover:border-white/30 hover:text-white transition cursor-pointer"
            >
              Nuevo escaneo
            </button>
          </div>
        </div>

        <div className="flex items-center gap-5 lg:pl-6 lg:border-l lg:border-white/10 pt-4 lg:pt-0 border-t lg:border-t-0 border-white/10">
          <RiskGauge score={result.riskScore} grade={result.grade} verdict={result.verdict} />
          <div className="grid grid-cols-2 gap-x-4 gap-y-2 font-mono text-[11px] tabular-nums text-[#CCCCCC]">
            <div className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-[2px] bg-[#FF3333] inline-block" />
              <span>{counts.critical} Crítico</span>
            </div>
            <div className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-[2px] bg-[#FF7A2F] inline-block" />
              <span>{counts.high} Alto</span>
            </div>
            <div className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-[2px] bg-[#E5B842] inline-block" />
              <span>{counts.medium} Medio</span>
            </div>
            <div className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-[2px] bg-[#78A9FF] inline-block" />
              <span>{counts.low} Bajo</span>
            </div>
          </div>
        </div>
      </section>

      {/* ── 2. CUERPO BENTO (IZQUIERDA: QUÉ SE ENCONTRÓ | DERECHA: TELEMETRÍA + 5 PASOS) ── */}
      <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1.35fr)_minmax(270px,0.95fr)] gap-3.5 items-start">
        {/* Columna izquierda: Hallazgos detallados y comprensibles */}
        <section
          aria-label="Hallazgos detallados"
          className="rounded-xl bg-[#0D0D0D]/90 backdrop-blur-xl border border-white/12 overflow-hidden"
        >
          <div className="px-4 sm:px-5 py-3 border-b border-white/8 bg-[#080808]/60 flex items-center justify-between gap-2 font-mono text-[11px] uppercase tracking-[0.08em] text-[#8A8A8A]">
            <span>Qué se encontró ({sortedFindings.length})</span>
            <span>Detalle por severidad</span>
          </div>

          {sortedFindings.length === 0 ? (
            <div className="p-6 text-sm text-[#CCCCCC] leading-relaxed">
              No se encontraron indicadores de phishing, malware ni anomalías estructurales en este objetivo.
            </div>
          ) : (
            <div>
              {sortedFindings.map((finding) => (
                <article
                  key={finding.id}
                  className={`p-4 sm:p-5 border-b border-white/7 last:border-b-0 border-l-[3px] ${SEV_BORDER[finding.severity]}`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`inline-flex items-center font-mono text-[10px] font-bold tracking-[0.08em] uppercase px-2 py-0.5 rounded border ${SEV_PILL[finding.severity]}`}
                      >
                        {severityLabel(finding.severity)}
                      </span>
                      <h2 className="text-sm font-semibold text-white">
                        {finding.title}
                      </h2>
                    </div>

                    {(finding.mitre || finding.cwe) && (
                      <span className="inline-flex items-center font-mono text-[10.5px] text-[#CCCCCC] bg-white/5 border border-white/12 px-2 py-0.5 rounded">
                        {[finding.mitre, finding.cwe].filter(Boolean).join(" · ")}
                      </span>
                    )}
                  </div>

                  <p className="text-[13px] text-[#CCCCCC] leading-relaxed mb-2.5">
                    {finding.description}
                  </p>

                  {finding.evidence && (
                    <div className="font-mono text-[11.5px] text-[#E0E0E0] bg-[#080808]/95 border border-white/8 rounded-md px-3 py-2 overflow-x-auto">
                      {finding.evidence}
                    </div>
                  )}
                </article>
              ))}
            </div>
          )}
        </section>

        {/* Columna derecha: Telemetría + Qué hacer ahora (5 pasos) */}
        <aside className="space-y-3.5">
          {/* Telemetría */}
          <section
            aria-label="Telemetría técnica"
            className="rounded-xl bg-[#0D0D0D]/90 backdrop-blur-xl border border-white/12 overflow-hidden"
          >
            <div className="px-4 sm:px-5 py-3 border-b border-white/8 bg-[#080808]/60 flex items-center justify-between gap-2 font-mono text-[11px] uppercase tracking-[0.08em] text-[#8A8A8A]">
              <span>Telemetría ({result.type.toUpperCase()})</span>
              <span>Datos técnicos</span>
            </div>

            <div className="px-4 sm:px-5 py-3">
              <table className="w-full border-collapse text-xs">
                <tbody>
                  {telemetryRows.map(([label, value]) => (
                    <tr key={label} className="border-b border-white/6 last:border-b-0">
                      <td className="py-2 pr-3 font-mono text-[11px] text-[#8A8A8A] w-[38%] align-top">
                        {label}
                      </td>
                      <td className="py-2 font-mono text-[#E0E0E0] break-words align-top">
                        {value}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>

              {hasDeepTables && (
                <button
                  type="button"
                  onClick={() => setShowDeepEvidence((v) => !v)}
                  className="mt-3 w-full font-mono text-[11px] py-2 px-3 rounded-md bg-[#141414]/85 border border-white/12 text-[#CCCCCC] hover:border-white/30 hover:text-white transition cursor-pointer print:hidden"
                >
                  {showDeepEvidence
                    ? "Ocultar evidencia técnica completa"
                    : "Ver evidencia técnica completa"}
                </button>
              )}
            </div>
          </section>

          {/* Qué hacer ahora (5 pasos concretos de mitigación) */}
          <section
            aria-label="Qué hacer ahora"
            className="rounded-xl bg-[#0D0D0D]/90 backdrop-blur-xl border border-white/12 overflow-hidden"
          >
            <div className="px-4 sm:px-5 py-3 border-b border-white/8 bg-[#080808]/60 flex items-center justify-between gap-2 font-mono text-[11px] uppercase tracking-[0.08em] text-[#8A8A8A]">
              <span>Qué hacer ahora ({actions.length} pasos)</span>
              <span>Mitigación rápida</span>
            </div>

            <div className="px-4 sm:px-5 py-3.5">
              <ol className="space-y-2.5">
                {actions.map((step, idx) => (
                  <li
                    key={idx}
                    className="flex items-baseline gap-2.5 text-[12.5px] text-[#CCCCCC] leading-snug pb-2.5 border-b border-white/6 last:pb-0 last:border-b-0"
                  >
                    <span className="font-mono text-[10.5px] font-bold text-white shrink-0 tabular-nums">
                      0{idx + 1}
                    </span>
                    <span>{step}</span>
                  </li>
                ))}
              </ol>
            </div>
          </section>
        </aside>
      </div>

      {/* ── 3. EVIDENCIA TÉCNICA PROFUNDA OPCIONAL (SIN PERDER NINGÚN DATO FORENSE) ── */}
      {showDeepEvidence && hasDeepTables && (
        <section className="rounded-xl bg-[#0D0D0D]/90 backdrop-blur-xl border border-white/12 overflow-hidden">
          <div className="px-4 sm:px-5 py-3 border-b border-white/8 bg-[#080808]/60 flex items-center justify-between font-mono text-[11px] uppercase tracking-[0.08em] text-[#8A8A8A]">
            <span>Evidencia técnica completa</span>
            <span>{isLive ? "Consulta en vivo" : "Incluye módulos simulados"}</span>
          </div>

          <div className="p-4 sm:p-5 grid grid-cols-1 md:grid-cols-2 gap-4">
            {result.evidence.permissions && result.evidence.permissions.length > 0 && (
              <div className="rounded-lg bg-[#080808]/85 border border-white/8 p-4">
                <div className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#8A8A8A] mb-3">
                  Permisos APK ({result.evidence.permissions.length})
                </div>
                <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
                  {result.evidence.permissions.map((perm) => (
                    <div key={perm.name} className="flex items-start justify-between gap-2 text-xs pb-2 border-b border-white/6 last:border-b-0">
                      <div className="min-w-0">
                        <div className="font-mono text-white break-all">{perm.name}</div>
                        <div className="text-[#8A8A8A] mt-0.5">{perm.description}</div>
                      </div>
                      <span className={`font-mono text-[10px] uppercase px-1.5 py-0.5 rounded border shrink-0 ${SEV_PILL[perm.severity]}`}>
                        {severityLabel(perm.severity)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {result.evidence.httpHeaders && Object.keys(result.evidence.httpHeaders).length > 0 && (
              <div className="rounded-lg bg-[#080808]/85 border border-white/8 p-4">
                <div className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#8A8A8A] mb-3">
                  Cabeceras HTTP
                </div>
                <div className="space-y-1.5 max-h-64 overflow-y-auto pr-1 font-mono text-[11px]">
                  {Object.entries(result.evidence.httpHeaders).map(([k, v]) => (
                    <div key={k} className="pb-1.5 border-b border-white/6 last:border-b-0">
                      <span className="text-[#8A8A8A]">{k}: </span>
                      <span className="text-[#E0E0E0] break-all">{v}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {result.evidence.ports && result.evidence.ports.length > 0 && (
              <div className="rounded-lg bg-[#080808]/85 border border-white/8 p-4">
                <div className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#8A8A8A] mb-3">
                  Puertos detectados
                </div>
                <div className="space-y-1.5 font-mono text-[11px]">
                  {result.evidence.ports.map((p) => (
                    <div key={`${p.port}-${p.service}`} className="flex items-center justify-between pb-1.5 border-b border-white/6 last:border-b-0">
                      <span className="text-white">{p.port} / {p.service} ({p.state})</span>
                      <span className={`text-[10px] uppercase px-1.5 py-0.5 rounded border ${SEV_PILL[p.risk]}`}>
                        {severityLabel(p.risk)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {result.evidence.vtDetections && result.evidence.vtDetections.length > 0 && (
              <div className="rounded-lg bg-[#080808]/85 border border-white/8 p-4">
                <div className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#8A8A8A] mb-3">
                  Detecciones por motor
                </div>
                <div className="space-y-1.5 max-h-64 overflow-y-auto pr-1 font-mono text-[11px]">
                  {result.evidence.vtDetections.map((det) => (
                    <div key={det.engine} className="flex items-center justify-between gap-2 pb-1.5 border-b border-white/6 last:border-b-0">
                      <span className="text-[#CCCCCC]">{det.engine}</span>
                      <span className="text-[#FF3333]">{det.result}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {result.evidence.redirectChain && result.evidence.redirectChain.length > 0 && (
              <div className="rounded-lg bg-[#080808]/85 border border-white/8 p-4">
                <div className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#8A8A8A] mb-3">
                  Cadena de redirecciones
                </div>
                <div className="space-y-1.5 font-mono text-[11px]">
                  {result.evidence.redirectChain.map((hop, idx) => (
                    <div key={idx} className="pb-1.5 border-b border-white/6 last:border-b-0 break-all">
                      <span className="text-[#8A8A8A]">[{hop.status}] </span>
                      <span className="text-[#E0E0E0]">{hop.url}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {result.evidence.iocs && result.evidence.iocs.length > 0 && (
              <div className="rounded-lg bg-[#080808]/85 border border-white/8 p-4">
                <div className="font-mono text-[11px] uppercase tracking-[0.08em] text-[#8A8A8A] mb-3">
                  Indicadores extraídos (IOCs)
                </div>
                <div className="space-y-1.5 max-h-64 overflow-y-auto pr-1 font-mono text-[11px]">
                  {result.evidence.iocs.map((ioc, idx) => (
                    <div key={idx} className="pb-1.5 border-b border-white/6 last:border-b-0 break-all">
                      <span className="text-[#8A8A8A] uppercase">[{ioc.type}] </span>
                      <span className="text-[#E0E0E0]">{ioc.value}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </section>
      )}
    </div>
  );
}

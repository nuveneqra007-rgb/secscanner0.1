import crypto from "crypto";
import zlib from "zlib";
import { Finding, Severity, TechnicalEvidence } from "../types";

const MAGIC_SIGNATURES: { magic: string; mime: string; desc: string; ext: string }[] = [
  { magic: "504b0304", mime: "application/zip", desc: "ZIP Archive / Android APK", ext: "apk" },
  { magic: "504b0506", mime: "application/zip", desc: "ZIP Archive (spanned/vacío)", ext: "zip" },
  { magic: "4d5a",     mime: "application/x-dosexec", desc: "Windows PE Executable / DLL", ext: "exe" },
  { magic: "7f454c46", mime: "application/x-elf", desc: "Linux ELF Binary", ext: "elf" },
  { magic: "cafebabe", mime: "application/java-vm", desc: "Java Class / Mach-O Fat", ext: "class" },
  { magic: "feedface", mime: "application/x-mach-binary", desc: "Mach-O Binary (32-bit)", ext: "macho" },
  { magic: "feedfacf", mime: "application/x-mach-binary", desc: "Mach-O Binary (64-bit)", ext: "macho" },
  { magic: "25504446", mime: "application/pdf", desc: "Documento PDF", ext: "pdf" },
  { magic: "d0cf11e0", mime: "application/x-ole-storage", desc: "Microsoft Compound Document", ext: "doc" },
  { magic: "52617221", mime: "application/x-rar-compressed", desc: "RAR Archive", ext: "rar" },
  { magic: "1f8b08",   mime: "application/gzip", desc: "GZIP Compressed Archive", ext: "gz" },
];

const DANGEROUS_PERMISSIONS: Record<string, { severity: Severity; desc: string }> = {
  "android.permission.SEND_SMS": {
    severity: "critical",
    desc: "Permite enviar SMS sin consentimiento — típico de troyanos bancarios para suscripciones premium y fraude.",
  },
  "android.permission.READ_SMS": {
    severity: "critical",
    desc: "Lee todos los SMS entrantes, incluyendo códigos de autenticación 2FA y mensajes bancarios OTP.",
  },
  "android.permission.RECEIVE_SMS": {
    severity: "critical",
    desc: "Intercepta mensajes SMS en tiempo real antes de que el usuario los note.",
  },
  "android.permission.READ_CONTACTS": {
    severity: "high",
    desc: "Exfiltración de agenda telefónica completa para campañas de propagación por spam.",
  },
  "android.permission.READ_CALL_LOG": {
    severity: "high",
    desc: "Historial completo de llamadas telefónicas — comportamiento habitual de spyware.",
  },
  "android.permission.CALL_PHONE": {
    severity: "high",
    desc: "Realiza llamadas telefónicas sin interacción del usuario.",
  },
  "android.permission.RECORD_AUDIO": {
    severity: "critical",
    desc: "Activación del micrófono en segundo plano — riesgo de espionaje ambiental.",
  },
  "android.permission.CAMERA": {
    severity: "high",
    desc: "Acceso encubierto a la cámara del dispositivo para captura de imágenes o video.",
  },
  "android.permission.ACCESS_FINE_LOCATION": {
    severity: "high",
    desc: "Geolocalización GPS exacta en tiempo real.",
  },
  "android.permission.REQUEST_INSTALL_PACKAGES": {
    severity: "critical",
    desc: "Permite instalar otros paquetes de aplicaciones (Dropper / Carga útil secundaria).",
  },
  "android.permission.SYSTEM_ALERT_WINDOW": {
    severity: "high",
    desc: "Superposición de ventanas (Overlay attack) utilizado para secuestrar pantallas de login bancario.",
  },
  "android.permission.BIND_DEVICE_ADMIN": {
    severity: "critical",
    desc: "Privilegios de Administrador de Dispositivo — impide la desinstalación manual de la app.",
  },
  "android.permission.RECEIVE_BOOT_COMPLETED": {
    severity: "medium",
    desc: "Persistencia tras el reinicio del sistema operativo.",
  },
  "android.permission.WRITE_EXTERNAL_STORAGE": {
    severity: "low",
    desc: "Escritura en almacenamiento compartido del dispositivo.",
  },
  "android.permission.READ_EXTERNAL_STORAGE": {
    severity: "low",
    desc: "Lectura de archivos personales almacenados en memoria externa.",
  },
};

export interface FileAnalysisResult {
  fileInfo: TechnicalEvidence["fileInfo"];
  permissions?: TechnicalEvidence["permissions"];
  findings: Finding[];
  riskContribution: number;
}

export interface ClientStaticMetadata {
  fileName: string;
  sizeBytes: number;
  sha256: string;
  sha1?: string;
  md5?: string;
  entropy: number;
  magicHex: string;
  permissions?: string[];
  manifestParsed?: boolean;
}

const NATURALLY_COMPRESSED_MAGICS = ["504b0304", "504b0506", "1f8b08", "52617221"];

function buildPermissionsAnalysis(
  rawPermissions: string[],
  findings: Finding[],
  manifestParsed = false
): { permissions: NonNullable<TechnicalEvidence["permissions"]>; riskDelta: number } {
  const uniquePerms = Array.from(
    new Set(rawPermissions.filter((p) => /^android\.permission\.[A-Z0-9_]{2,64}$/.test(p)))
  ).slice(0, 60);

  const permissions: NonNullable<TechnicalEvidence["permissions"]> = [];
  let criticalCount = 0;
  let highCount = 0;

  for (const perm of uniquePerms) {
    const danger = DANGEROUS_PERMISSIONS[perm];
    const severity = danger ? danger.severity : "info";
    const description = danger ? danger.desc : "Permiso estándar de Android";

    permissions.push({
      name: perm,
      severity,
      description,
      requested: true,
    });

    if (danger && (danger.severity === "critical" || danger.severity === "high")) {
      if (danger.severity === "critical") criticalCount++;
      else highCount++;

      findings.push({
        id: `perm-${perm.replace(/\./g, "-")}`,
        severity: danger.severity,
        title: `Permiso Android de alto riesgo: ${perm.split(".").pop()}`,
        description: danger.desc,
        evidence: `Declarado en APK: ${perm}`,
      });
    }
  }

  if (uniquePerms.length > 0) {
    findings.push({
      id: "apk-permissions-extracted",
      severity: "info",
      title: `Manifiesto de APK analizado (${uniquePerms.length} permisos declarados)`,
      description: manifestParsed
        ? "AndroidManifest.xml descomprimido y analizado estáticamente (AXML / UTF-16LE)."
        : "Extracción estática completada sobre el contenedor de la aplicación.",
    });
  }

  const riskDelta = Math.min(55, criticalCount * 18 + highCount * 8);
  return { permissions, riskDelta };
}

/**
 * Evalúa en servidor metadatos estáticos extraídos localmente en el cliente (Zero-Upload).
 * Todo el scoring y clasificación de hallazgos se ejecuta en el servidor.
 */
export function evaluateStaticMetadata(meta: ClientStaticMetadata): FileAnalysisResult {
  const findings: Finding[] = [];
  let riskScore = 0;

  const hexHeader = meta.magicHex.toLowerCase();
  const matchedMagic = MAGIC_SIGNATURES.find((s) => hexHeader.startsWith(s.magic));
  const lowerName = meta.fileName.toLowerCase();
  const detectedType = matchedMagic
    ? lowerName.endsWith(".apk") && matchedMagic.magic === "504b0304"
      ? "Paquete Android (APK)"
      : matchedMagic.desc
    : "Archivo Binario";

  // 1. Alerta de camuflaje de ejecutable (MZ PE con extensión engañosa)
  const isExe = hexHeader.startsWith("4d5a");
  if (isExe && !lowerName.endsWith(".exe") && !lowerName.endsWith(".dll") && !lowerName.endsWith(".scr")) {
    findings.push({
      id: "spoofed-exe-extension",
      severity: "critical",
      title: "Extensión camuflada: Ejecutable Windows (MZ PE) disfrazado",
      description: `El archivo presenta firma binaria MZ (ejecutable de Windows) pero posee extensión '${meta.fileName.split(".").pop()}'. Técnica frecuente en droppers para eludir filtros.`,
      evidence: `Magic Header: 0x4D5A (MZ) | Archivo: ${meta.fileName}`,
    });
    riskScore += 50;
  }

  // 2. Evaluación de entropía Shannon (distinguiendo contenedores comprimidos legítimos)
  const isNaturallyCompressed =
    NATURALLY_COMPRESSED_MAGICS.some((m) => hexHeader.startsWith(m)) ||
    lowerName.endsWith(".apk") ||
    lowerName.endsWith(".zip") ||
    lowerName.endsWith(".gz") ||
    lowerName.endsWith(".rar");

  if (meta.entropy > 7.2 && !isNaturallyCompressed) {
    findings.push({
      id: "high-entropy-packed",
      severity: "high",
      title: `Alta entropía detectada (${meta.entropy.toFixed(2)} / 8.0)`,
      description: "Nivel de entropía elevado característico de ejecutables comprimidos con empaquetadores evasivos (UPX, Themida), código ofuscado o payloads cifrados.",
      evidence: `Entropía Shannon: ${meta.entropy.toFixed(3)} bits/byte (Umbral de empaquetado: > 7.2)`,
    });
    riskScore += 25;
  } else if (isNaturallyCompressed) {
    findings.push({
      id: "entropy-compressed-archive",
      severity: "info",
      title: `Entropía propia de contenedor comprimido (${meta.entropy.toFixed(2)} / 8.0)`,
      description: "Los contenedores ZIP/APK/GZIP presentan entropía alta por su compresión DEFLATE estándar; no indica empaquetado evasivo por sí sola.",
      evidence: `Entropía Shannon: ${meta.entropy.toFixed(3)} bits/byte | Formato: ${detectedType}`,
    });
  } else {
    findings.push({
      id: "entropy-normal",
      severity: "info",
      title: `Entropía estándar (${meta.entropy.toFixed(2)} / 8.0)`,
      description: "Distribución uniforme de bytes dentro de los parámetros habituales de código no empaquetado.",
    });
  }

  // 3. Permisos Android si aplica
  let permissions: TechnicalEvidence["permissions"] | undefined = undefined;
  if (lowerName.endsWith(".apk") || hexHeader.startsWith("504b0304")) {
    const permRes = buildPermissionsAnalysis(meta.permissions ?? [], findings, meta.manifestParsed);
    permissions = permRes.permissions;
    riskScore += permRes.riskDelta;
  }

  const fileSizeMb = (meta.sizeBytes / (1024 * 1024)).toFixed(2);

  return {
    fileInfo: {
      name: meta.fileName,
      size: `${fileSizeMb} MB (${meta.sizeBytes.toLocaleString()} bytes)`,
      type: detectedType,
      md5: meta.md5 || "N/A (Zero-Upload WebCrypto)",
      sha1: meta.sha1 || "N/A",
      sha256: meta.sha256,
      entropy: Number(meta.entropy.toFixed(2)),
      magic: matchedMagic ? `${matchedMagic.magic.toUpperCase()} (${detectedType})` : hexHeader.slice(0, 8) || "N/A",
    },
    permissions,
    findings,
    riskContribution: Math.min(100, riskScore),
  };
}

/**
 * Realiza un análisis estático 100% real sobre el buffer de un archivo binario o paquete APK.
 */
export function analyzeBuffer(buffer: Buffer, fileName: string): FileAnalysisResult {
  // 1. Hashes criptográficos reales
  const md5 = crypto.createHash("md5").update(buffer).digest("hex");
  const sha1 = crypto.createHash("sha1").update(buffer).digest("hex");
  const sha256 = crypto.createHash("sha256").update(buffer).digest("hex");

  // 2. Entropía de Shannon real byte a byte
  const byteFreq = new Uint32Array(256);
  for (let i = 0; i < buffer.length; i++) {
    byteFreq[buffer[i]]++;
  }

  let entropy = 0;
  if (buffer.length > 0) {
    for (let i = 0; i < 256; i++) {
      if (byteFreq[i] > 0) {
        const p = byteFreq[i] / buffer.length;
        entropy -= p * Math.log2(p);
      }
    }
  }

  const hexHeader = buffer.subarray(0, 8).toString("hex").toLowerCase();
  const lowerName = fileName.toLowerCase();

  let rawPermissions: string[] = [];
  let manifestParsed = false;

  if (lowerName.endsWith(".apk") || hexHeader.startsWith("504b0304")) {
    const extracted = extractAndroidPermissionsFromBuffer(buffer);
    rawPermissions = extracted.permissions;
    manifestParsed = extracted.manifestParsed;
  }

  return evaluateStaticMetadata({
    fileName,
    sizeBytes: buffer.length,
    sha256,
    sha1,
    md5,
    entropy: Number(entropy.toFixed(3)),
    magicHex: hexHeader,
    permissions: rawPermissions,
    manifestParsed,
  });
}

function scanBytesForPermissions(buf: Buffer, matchesSet: Set<string>): void {
  const permissionRegex = /android\.permission\.[A-Z0-9_]{2,64}/g;
  const latin1Matches = buf.toString("latin1").match(permissionRegex);
  if (latin1Matches) {
    for (const p of latin1Matches) matchesSet.add(p);
  }
  if (buf.length >= 4) {
    const aligned = buf.subarray(0, buf.length - (buf.length % 2));
    const utf16Matches = aligned.toString("utf16le").match(permissionRegex);
    if (utf16Matches) {
      for (const p of utf16Matches) matchesSet.add(p);
    }
  }
}

/**
 * Escanea el contenedor APK (formato ZIP), descomprimiendo AndroidManifest.xml si usa DEFLATE.
 */
function extractAndroidPermissionsFromBuffer(buffer: Buffer): { permissions: string[]; manifestParsed: boolean } {
  const matchesSet = new Set<string>();
  let manifestParsed = false;

  // 1. Buscar End of Central Directory (0x06054b50) y descomprimir AndroidManifest.xml
  const minEocdPos = Math.max(0, buffer.length - 65557);
  let eocdOffset = -1;
  for (let i = buffer.length - 22; i >= minEocdPos; i--) {
    if (buffer.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }

  if (eocdOffset !== -1) {
    const cdSize = buffer.readUInt32LE(eocdOffset + 12);
    const cdOffset = buffer.readUInt32LE(eocdOffset + 16);
    const cdEnd = Math.min(buffer.length, cdOffset + cdSize);

    let ptr = cdOffset;
    while (ptr + 46 <= cdEnd) {
      if (buffer.readUInt32LE(ptr) !== 0x02014b50) break;

      const compressionMethod = buffer.readUInt16LE(ptr + 10);
      const compressedSize = buffer.readUInt32LE(ptr + 20);
      const fileNameLen = buffer.readUInt16LE(ptr + 28);
      const extraLen = buffer.readUInt16LE(ptr + 30);
      const commentLen = buffer.readUInt16LE(ptr + 32);
      const localHeaderOffset = buffer.readUInt32LE(ptr + 42);

      const entryName = buffer.subarray(ptr + 46, ptr + 46 + fileNameLen).toString("utf8");

      if (entryName === "AndroidManifest.xml" && compressedSize > 0 && compressedSize <= 4 * 1024 * 1024) {
        if (localHeaderOffset + 30 <= buffer.length && buffer.readUInt32LE(localHeaderOffset) === 0x04034b50) {
          const lhNameLen = buffer.readUInt16LE(localHeaderOffset + 26);
          const lhExtraLen = buffer.readUInt16LE(localHeaderOffset + 28);
          const dataStart = localHeaderOffset + 30 + lhNameLen + lhExtraLen;
          const dataEnd = Math.min(buffer.length, dataStart + compressedSize);
          const entryData = buffer.subarray(dataStart, dataEnd);

          if (compressionMethod === 0) {
            scanBytesForPermissions(entryData, matchesSet);
            manifestParsed = true;
          } else if (compressionMethod === 8) {
            try {
              const inflated = zlib.inflateRawSync(entryData, { maxOutputLength: 4 * 1024 * 1024 });
              scanBytesForPermissions(inflated, matchesSet);
              manifestParsed = true;
            } catch {
              // Si el manifest está corrupto, continuar al respaldo
            }
          }
        }
        break;
      }

      ptr += 46 + fileNameLen + extraLen + commentLen;
    }
  }

  // 2. Respaldo si no se encontró EOCD estándar
  if (!manifestParsed) {
    const CHUNK_SIZE = 512 * 1024;
    const OVERLAP = 256;
    const maxScanBytes = Math.min(buffer.length, 4 * 1024 * 1024);

    for (let offset = 0; offset < maxScanBytes; offset += CHUNK_SIZE - OVERLAP) {
      const end = Math.min(offset + CHUNK_SIZE, buffer.length);
      scanBytesForPermissions(buffer.subarray(offset, end), matchesSet);
      if (end >= buffer.length) break;
    }
  }

  return { permissions: Array.from(matchesSet), manifestParsed };
}

/**
 * Analizador estático local en navegador (Zero-Upload).
 * Permite analizar archivos y APKs de hasta 100 MB sin superar el límite de 4.5 MB de Vercel Serverless.
 * Calcula hashes reales (SHA-256 / SHA-1), entropía Shannon, Magic Bytes y extrae
 * permisos reales de AndroidManifest.xml (incluyendo entradas ZIP comprimidas con DEFLATE y UTF-16LE).
 */

export const MAX_CLIENT_FILE_BYTES = 100 * 1024 * 1024; // 100 MB

export interface ClientStaticPayload {
  fileName: string;
  sizeBytes: number;
  sha256: string;
  sha1: string;
  entropy: number;
  magicHex: string;
  permissions: string[];
  manifestParsed: boolean;
}

function bufferToHex(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

function computeShannonEntropy(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0;

  // Muestreo determinista para archivos muy grandes (> 8 MB) sin congelar el hilo principal
  const MAX_SAMPLE = 8 * 1024 * 1024;
  const step = bytes.length > MAX_SAMPLE ? Math.floor(bytes.length / MAX_SAMPLE) : 1;
  const freq = new Uint32Array(256);
  let total = 0;

  for (let i = 0; i < bytes.length; i += step) {
    freq[bytes[i]]++;
    total++;
  }

  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (freq[i] > 0) {
      const p = freq[i] / total;
      entropy -= p * Math.log2(p);
    }
  }
  return Number(entropy.toFixed(3));
}

function extractPermissionsFromBytes(data: Uint8Array, out: Set<string>): void {
  const permRegex = /android\.permission\.[A-Z0-9_]{2,64}/g;

  // 1. Escaneo ASCII / UTF-8
  const latin1 = new TextDecoder("latin1").decode(data);
  const asciiMatches = latin1.match(permRegex);
  if (asciiMatches) {
    for (const m of asciiMatches) out.add(m);
  }

  // 2. Escaneo UTF-16LE (formato nativo del StringPool de Android Binary XML / AXML)
  if (data.length >= 4) {
    try {
      const alignedLen = data.length - (data.length % 2);
      const utf16 = new TextDecoder("utf-16le").decode(data.subarray(0, alignedLen));
      const utf16Matches = utf16.match(permRegex);
      if (utf16Matches) {
        for (const m of utf16Matches) out.add(m);
      }
    } catch {
      // Ignorar errores de decodificación en bloques binarios arbitrarios
    }
  }
}

async function inflateRaw(compressed: Uint8Array): Promise<Uint8Array | null> {
  if (typeof DecompressionStream === "undefined") return null;
  try {
    const copy = new Uint8Array(compressed.byteLength);
    copy.set(compressed);

    const decompressedStream = new Blob([copy])
      .stream()
      .pipeThrough(new DecompressionStream("deflate-raw"));

    const readWithCap = async (): Promise<Uint8Array> => {
      const reader = decompressedStream.getReader();
      const chunks: Uint8Array[] = [];
      let totalLen = 0;
      const MAX_UNCOMPRESSED = 4 * 1024 * 1024; // 4 MB tope anti zip-bomb

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value) {
          const remaining = MAX_UNCOMPRESSED - totalLen;
          if (remaining <= 0) {
            await reader.cancel();
            break;
          }
          const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
          chunks.push(slice);
          totalLen += slice.byteLength;
        }
      }

      const merged = new Uint8Array(totalLen);
      let offset = 0;
      for (const c of chunks) {
        merged.set(c, offset);
        offset += c.byteLength;
      }
      return merged;
    };

    const timeout = new Promise<null>((resolve) => setTimeout(() => resolve(null), 3500));
    return await Promise.race([readWithCap(), timeout]);
  } catch {
    return null;
  }
}

/**
 * Busca y extrae AndroidManifest.xml dentro de un archivo ZIP/APK usando el Central Directory
 * (funciona incluso cuando el APK tiene data descriptors o pesa decenas de MB).
 */
async function extractApkManifestPermissions(bytes: Uint8Array): Promise<{ permissions: string[]; manifestParsed: boolean }> {
  const perms = new Set<string>();
  let manifestParsed = false;

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  // Localizar End of Central Directory (EOCD: 0x06054b50) en los últimos 66 KB
  const minEocdPos = Math.max(0, bytes.length - 65557);
  let eocdOffset = -1;
  for (let i = bytes.length - 22; i >= minEocdPos; i--) {
    if (view.getUint32(i, true) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }

  if (eocdOffset !== -1) {
    const cdSize = view.getUint32(eocdOffset + 12, true);
    const cdOffset = view.getUint32(eocdOffset + 16, true);
    const cdEnd = Math.min(bytes.length, cdOffset + cdSize);

    let ptr = cdOffset;
    const decoder = new TextDecoder("utf-8", { fatal: false });

    while (ptr + 46 <= cdEnd) {
      if (view.getUint32(ptr, true) !== 0x02014b50) break;

      const compressionMethod = view.getUint16(ptr + 10, true);
      const compressedSize = view.getUint32(ptr + 20, true);
      const fileNameLen = view.getUint16(ptr + 28, true);
      const extraLen = view.getUint16(ptr + 30, true);
      const commentLen = view.getUint16(ptr + 32, true);
      const localHeaderOffset = view.getUint32(ptr + 42, true);

      const entryName = decoder.decode(bytes.subarray(ptr + 46, ptr + 46 + fileNameLen));

      if (entryName === "AndroidManifest.xml" && compressedSize > 0 && compressedSize <= 4 * 1024 * 1024) {
        if (localHeaderOffset + 30 <= bytes.length && view.getUint32(localHeaderOffset, true) === 0x04034b50) {
          const lhNameLen = view.getUint16(localHeaderOffset + 26, true);
          const lhExtraLen = view.getUint16(localHeaderOffset + 28, true);
          const dataStart = localHeaderOffset + 30 + lhNameLen + lhExtraLen;
          const dataEnd = Math.min(bytes.length, dataStart + compressedSize);
          const entryData = bytes.subarray(dataStart, dataEnd);

          if (compressionMethod === 0) {
            extractPermissionsFromBytes(entryData, perms);
            manifestParsed = true;
          } else if (compressionMethod === 8) {
            const inflated = await inflateRaw(entryData);
            if (inflated) {
              extractPermissionsFromBytes(inflated, perms);
              manifestParsed = true;
            }
          }
        }
        break;
      }

      ptr += 46 + fileNameLen + extraLen + commentLen;
    }
  }

  // Respaldo: si es un ZIP/APK sin EOCD estándar o con strings sin comprimir en los primeros 2 MB
  if (!manifestParsed) {
    const scanSlice = bytes.subarray(0, Math.min(bytes.length, 2 * 1024 * 1024));
    extractPermissionsFromBytes(scanSlice, perms);
  }

  return {
    permissions: Array.from(perms).slice(0, 60),
    manifestParsed,
  };
}

export async function analyzeFileLocally(file: File): Promise<ClientStaticPayload> {
  if (file.size === 0) {
    throw new Error("El archivo está vacío (0 bytes). Selecciona un archivo válido.");
  }
  if (file.size > MAX_CLIENT_FILE_BYTES) {
    throw new Error("El archivo supera el límite máximo de 100 MB.");
  }

  const arrayBuffer = await file.arrayBuffer();
  const bytes = new Uint8Array(arrayBuffer);

  // Hashes criptográficos reales con Web Crypto API
  const [sha256Buf, sha1Buf] = await Promise.all([
    crypto.subtle.digest("SHA-256", arrayBuffer),
    crypto.subtle.digest("SHA-1", arrayBuffer),
  ]);

  const sha256 = bufferToHex(sha256Buf);
  const sha1 = bufferToHex(sha1Buf);
  const magicHex = bufferToHex(bytes.subarray(0, 8)).toLowerCase();
  const entropy = computeShannonEntropy(bytes);

  const lowerName = file.name.toLowerCase();
  const isZipOrApk = lowerName.endsWith(".apk") || magicHex.startsWith("504b0304");

  let permissions: string[] = [];
  let manifestParsed = false;

  if (isZipOrApk) {
    const apkRes = await extractApkManifestPermissions(bytes);
    permissions = apkRes.permissions;
    manifestParsed = apkRes.manifestParsed;
  }

  return {
    fileName: file.name.slice(0, 255),
    sizeBytes: file.size,
    sha256,
    sha1,
    entropy,
    magicHex,
    permissions,
    manifestParsed,
  };
}

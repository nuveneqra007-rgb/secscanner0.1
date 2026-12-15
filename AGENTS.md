# ThreatScan / SecScanner

Herramienta web de análisis de amenazas: detecta anomalías en URLs, IPs, hashes y APKs/archivos y genera un reporte de riesgo (score 0-100, grado A-F, hallazgos por severidad).

## Stack
Next.js 16 (App Router) · React 19 · TypeScript 5 · Tailwind 4. Hosting: Vercel.

## Estructura
- `src/app/page.tsx`: orquesta input → escaneo real (`/api/scan`) → reporte Bento Forense v3 + historial aislado
- `src/app/api/scan/route.ts`: endpoint servidor de análisis (URL, IP, hash/APK)
- `src/lib/services/`: 12 servicios reales (`dns`, `tls`, `headers`, `rdap`, `geolocation`, `shodan`, `virustotal`, `abuseipdb`, `abusech`, `phishing`, `file-static`, `heuristic`)
- `src/lib/server/`: blindaje servidor (`ssrf-guard`, `rate-limiter`, `validator`, `safe-request`, `cache`)
- `src/lib/types.ts`: contrato `ScanResult`, `Finding`, `TechnicalEvidence`. No romper sin avisar
- `src/lib/utils.ts`: `detectIndicatorType`, `entropy`, `grade`, `verdict`
- `src/lib/storage.ts`: historial aislado por usuario en LocalStorage
- `src/components/`: `ScannerInput`, `ScanningProgress`, `ThreatReport`, `HistoryPanel`, `RiskGauge`, `HalftoneBackground`, `BootSequence`

## Comandos
- `npm run dev` (puerto 3000) · `npm run build` · `npm run lint`
- Antes de dar una tarea por terminada: `npm run lint` y `npm run build` deben pasar.

## ESTADO REAL DEL PROYECTO
El motor ya consulta **fuentes reales en servidor** (`src/lib/services/` + `src/app/api/scan/route.ts`) con blindaje anti-SSRF/anti-rebinding, rate limiting (Upstash) y validación Zod.

Reglas derivadas:
1. Nunca presentar datos no verificados o fallbacks heurísticos como datos reales de terceros. Marcar claramente `dataSource` / estado por módulo cuando falte API key o un proveedor externo falle.
2. Mantener el contrato `ScanResult` y el aislamiento estricto de claves API en servidor.

## Reglas de seguridad (es una herramienta de seguridad pública)
- Las API keys solo en el servidor (route handlers / variables de entorno). Nunca en el cliente ni en el repo.
- Si el servidor consulta una URL del usuario: bloquear SSRF (IPs privadas, localhost, metadata cloud, redirecciones a internas), con timeout y límite de tamaño.
- Archivos/APK: validar tipo y tamaño, no ejecutar nada, no guardar sin necesidad.
- Poner rate limiting a cualquier endpoint que consulte servicios externos.
- Validar y sanitizar todo input; no renderizar HTML del usuario.

## Convenciones de código
- TypeScript estricto, sin `any` salvo justificación en comentario.
- Funciones pequeñas y con un solo propósito; un archivo por tipo de indicador cuando se divida `analyzer.ts`.
- Textos de UI y mensajes al usuario en español.
- Commits pequeños y en imperativo (`feat:`, `fix:`, `refactor:`, `docs:`).
- No añadir dependencias nuevas sin explicar por qué y qué alternativa gratis existe.

## Forma de trabajar (ahorra tokens)
- Una tarea por sesión. Leer solo los archivos necesarios, no el repo completo.
- Primero un plan corto; implementar solo cuando se apruebe.
- Cambios mínimos: no reformatear ni reescribir archivos que no se tocan.

<!-- BEGIN:nextjs-agent-rules -->

## This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` (resolved from this file's directory; in monorepos the `next` package may not be visible from the repo root) before writing any code. Heed deprecation notices.

This block is written and re-added by `next dev` — verify at `node_modules/next/dist/server/lib/generate-agent-files.js`. Removing it from a diff only re-creates the uncommitted change; committing it with your work keeps the tree clean.

<!-- END:nextjs-agent-rules -->

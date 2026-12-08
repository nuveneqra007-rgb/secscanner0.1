import { ScanResult } from "./types";

// Clave v3 aislada por navegador: todo usuario nuevo arranca con historial vacío (cero escaneos precargados).
const KEY = "secscanner_history_v3";
const MAX = 25;

export function loadHistory(): ScanResult[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = localStorage.getItem(KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed as ScanResult[];
  } catch {
    return [];
  }
}

export function saveHistory(items: ScanResult[]) {
  if (typeof window === "undefined") return;
  try {
    localStorage.setItem(KEY, JSON.stringify(items.slice(0, MAX)));
  } catch {
    // Ignorar errores de cuota del navegador
  }
}

export function addScan(result: ScanResult): ScanResult[] {
  const hist = loadHistory();
  const next = [
    result,
    ...hist.filter(
      (h) =>
        h.id !== result.id &&
        !(h.normalizedInput === result.normalizedInput && h.type === result.type)
    ),
  ].slice(0, MAX);
  saveHistory(next);
  return next;
}

export function removeScan(id: string): ScanResult[] {
  const hist = loadHistory();
  const next = hist.filter((h) => h.id !== id);
  saveHistory(next);
  return next;
}

export function clearHistory() {
  if (typeof window === "undefined") return;
  saveHistory([]);
}

/**
 * Session Store (IndexedDB) — CIR
 * ================================
 *
 * PROBLEMA RISOLTO
 * ----------------
 * `sessionStorage.ts` (l'implementazione originale) usa `localStorage`:
 *
 *   const sizeInMB = new Blob([serialized]).size / (1024 * 1024);
 *   if (sizeInMB > 4) {
 *     return null;          // ← FALLIMENTO SILENZIOSO
 *   }
 *
 * Due difetti gravi:
 *
 *  1. LIMITE A 4 MB. Un Security.evtx reale di un domain controller supera
 *     agevolmente i 100.000 eventi. La sessione NON viene salvata — e la
 *     funzione restituisce `null` senza dire perché: l'analista scopre di aver
 *     perso il lavoro solo quando prova a riaprire il caso.
 *
 *  2. API SINCRONA. `localStorage.setItem()` blocca il main thread: salvare una
 *     sessione grande freeza l'interfaccia.
 *
 * SOLUZIONE
 * ---------
 * IndexedDB: asincrono (nessun freeze) e con quota nell'ordine dei GB, legata
 * allo spazio disco e non a un tetto fisso di 5-10 MB.
 *
 * Design a due store, così l'elenco delle sessioni si carica istantaneamente
 * senza deserializzare i payload:
 *
 *   'meta'     → metadati leggeri (id, nome, data, conteggi, provenienza)
 *   'payload'  → eventi + detections, un record per sessione
 *
 * MIGRAZIONE
 * ----------
 * `migrateFromLocalStorage()` importa le sessioni già salvate e libera
 * localStorage. È idempotente e non distrugge nulla in caso di errore.
 *
 * Nessuna dipendenza esterna: IndexedDB nativo, wrappato in Promise.
 */

// ---------------------------------------------------------------------------
// Tipi
// ---------------------------------------------------------------------------

export interface SessionMeta {
  id: string;
  name: string;
  createdAt: Date;
  updatedAt: Date;
  filename: string;
  platform?: string;
  eventCount: number;
  matchCount: number;
  /** Byte occupati dal payload: utile per la gestione dello spazio */
  sizeBytes: number;

  // --- Metadati di caso (CIR) ---
  // Servono a trasformare una sessione in un pacchetto OpenCTI (vedi stixExporter).
  caseId?: string;        // es. "IR-2026-0012"
  clientId?: string;      // identificativo cliente (NON ragione sociale in chiaro)
  analyst?: string;
  tlp?: 'CLEAR' | 'GREEN' | 'AMBER' | 'AMBER+STRICT' | 'RED';

  // --- Riproducibilità forense ---
  // Senza questi, un'analisi non è ripetibile: due run a distanza di mesi
  // possono usare ruleset SIGMA diversi e produrre detection diverse.
  lumenVersion?: string;
  sigmaRulesetCommit?: string;
  sigmaRuleCount?: number;
}

export interface SessionPayload {
  id: string;
  /** Eventi parsati */
  entries: unknown[];
  /** Risultati SIGMA serializzati */
  detections?: unknown;
  /** IOC estratti */
  iocs?: unknown;
  /** Qualsiasi stato aggiuntivo della vista */
  viewState?: Record<string, unknown>;
}

export interface StorageEstimate {
  usageBytes: number;
  quotaBytes: number;
  percentUsed: number;
}

// ---------------------------------------------------------------------------
// Apertura del database
// ---------------------------------------------------------------------------

const DB_NAME = 'lumen-cir';
const DB_VERSION = 1;
const STORE_META = 'meta';
const STORE_PAYLOAD = 'payload';

let dbPromise: Promise<IDBDatabase> | null = null;

function openDB(): Promise<IDBDatabase> {
  if (dbPromise) return dbPromise;

  dbPromise = new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);

    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_META)) {
        const meta = db.createObjectStore(STORE_META, { keyPath: 'id' });
        meta.createIndex('createdAt', 'createdAt');
        meta.createIndex('caseId', 'caseId');
      }
      if (!db.objectStoreNames.contains(STORE_PAYLOAD)) {
        db.createObjectStore(STORE_PAYLOAD, { keyPath: 'id' });
      }
    };

    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB open failed'));
  });

  return dbPromise;
}

function tx<T>(
  storeNames: string | string[],
  mode: IDBTransactionMode,
  fn: (stores: IDBObjectStore[]) => IDBRequest<T> | void
): Promise<T | void> {
  return openDB().then(
    db =>
      new Promise<T | void>((resolve, reject) => {
        const names = Array.isArray(storeNames) ? storeNames : [storeNames];
        const transaction = db.transaction(names, mode);
        const stores = names.map(n => transaction.objectStore(n));

        let result: T | undefined;
        const req = fn(stores);
        if (req) {
          req.onsuccess = () => { result = req.result; };
        }

        transaction.oncomplete = () => resolve(result);
        transaction.onerror = () => reject(transaction.error);
        transaction.onabort = () => reject(transaction.error ?? new Error('Transaction aborted'));
      })
  );
}

// ---------------------------------------------------------------------------
// API pubblica
// ---------------------------------------------------------------------------

/**
 * Salva una sessione.
 *
 * A differenza dell'implementazione su localStorage, NON fallisce
 * silenziosamente: in caso di errore lancia un'eccezione con un messaggio
 * comprensibile, che il chiamante deve mostrare all'utente.
 */
export async function saveSession(
  meta: Omit<SessionMeta, 'sizeBytes' | 'updatedAt'>,
  payload: Omit<SessionPayload, 'id'>
): Promise<SessionMeta> {
  const sizeBytes = estimateSize(payload);

  const fullMeta: SessionMeta = {
    ...meta,
    updatedAt: new Date(),
    sizeBytes,
  };

  try {
    await tx([STORE_META, STORE_PAYLOAD], 'readwrite', ([metaStore, payloadStore]) => {
      metaStore.put(fullMeta);
      payloadStore.put({ id: meta.id, ...payload });
    });
    return fullMeta;
  } catch (err) {
    // QuotaExceededError è l'unico caso in cui IndexedDB può rifiutare per spazio.
    // Con quote nell'ordine dei GB è raro, ma va gestito ESPLICITAMENTE:
    // il fallimento silenzioso è ciò che stiamo eliminando.
    const e = err as DOMException;
    if (e?.name === 'QuotaExceededError') {
      const est = await getStorageEstimate();
      throw new Error(
        `Spazio insufficiente per salvare la sessione ` +
        `(${formatBytes(sizeBytes)} richiesti; ` +
        `${formatBytes(est.usageBytes)} / ${formatBytes(est.quotaBytes)} in uso). ` +
        `Elimina qualche sessione e riprova.`
      );
    }
    throw new Error(`Salvataggio sessione fallito: ${e?.message ?? String(err)}`);
  }
}

/** Elenco delle sessioni (solo metadati: veloce anche con payload da centinaia di MB). */
export async function listSessions(): Promise<SessionMeta[]> {
  const result = (await tx<SessionMeta[]>(STORE_META, 'readonly', ([store]) =>
    store.getAll() as IDBRequest<SessionMeta[]>
  )) as SessionMeta[] | undefined;

  return (result ?? []).sort(
    (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
  );
}

/** Carica una sessione completa. */
export async function loadSession(
  id: string
): Promise<{ meta: SessionMeta; payload: SessionPayload } | null> {
  const meta = (await tx<SessionMeta>(STORE_META, 'readonly', ([store]) =>
    store.get(id) as IDBRequest<SessionMeta>
  )) as SessionMeta | undefined;

  if (!meta) return null;

  const payload = (await tx<SessionPayload>(STORE_PAYLOAD, 'readonly', ([store]) =>
    store.get(id) as IDBRequest<SessionPayload>
  )) as SessionPayload | undefined;

  if (!payload) return null;
  return { meta, payload };
}

/** Elimina una sessione (metadati + payload). */
export async function deleteSession(id: string): Promise<void> {
  await tx([STORE_META, STORE_PAYLOAD], 'readwrite', ([metaStore, payloadStore]) => {
    metaStore.delete(id);
    payloadStore.delete(id);
  });
}

/**
 * Cancella TUTTE le sessioni.
 *
 * Da esporre in UI come "Chiudi caso e cancella dati": i dati derivati dai log
 * di un cliente non devono restare indefinitamente nel browser di una
 * postazione, tanto più se condivisa.
 */
export async function wipeAllSessions(): Promise<void> {
  await tx([STORE_META, STORE_PAYLOAD], 'readwrite', ([metaStore, payloadStore]) => {
    metaStore.clear();
    payloadStore.clear();
  });
}

/** Spazio occupato e disponibile. Da mostrare nel SessionManager. */
export async function getStorageEstimate(): Promise<StorageEstimate> {
  if (!navigator.storage?.estimate) {
    return { usageBytes: 0, quotaBytes: 0, percentUsed: 0 };
  }
  const { usage = 0, quota = 0 } = await navigator.storage.estimate();
  return {
    usageBytes: usage,
    quotaBytes: quota,
    percentUsed: quota > 0 ? (usage / quota) * 100 : 0,
  };
}

/**
 * Richiede storage persistente al browser.
 *
 * Senza questo, il browser può evict i dati sotto pressione di spazio — e
 * l'analista si ritrova le sessioni sparite senza preavviso. Da chiamare
 * all'avvio dell'app.
 */
export async function requestPersistentStorage(): Promise<boolean> {
  if (!navigator.storage?.persist) return false;
  if (await navigator.storage.persisted?.()) return true;
  return navigator.storage.persist();
}

// ---------------------------------------------------------------------------
// Migrazione da localStorage
// ---------------------------------------------------------------------------

const LEGACY_INDEX_KEY = 'lumen_sessions_index';
const LEGACY_PREFIX = 'lumen_session_';

/**
 * Importa le sessioni salvate con la vecchia implementazione su localStorage.
 *
 * Idempotente: le sessioni già migrate vengono saltate. In caso di errore su
 * una singola sessione, prosegue con le altre e la lascia in localStorage
 * (non distruggiamo dati che non siamo riusciti a leggere).
 */
export async function migrateFromLocalStorage(): Promise<{
  migrated: number;
  failed: number;
}> {
  let migrated = 0;
  let failed = 0;

  let legacyIndex: any[] = [];
  try {
    legacyIndex = JSON.parse(localStorage.getItem(LEGACY_INDEX_KEY) ?? '[]');
  } catch {
    return { migrated: 0, failed: 0 };
  }
  if (!Array.isArray(legacyIndex) || legacyIndex.length === 0) {
    return { migrated: 0, failed: 0 };
  }

  const existing = new Set((await listSessions()).map(s => s.id));

  for (const legacy of legacyIndex) {
    if (!legacy?.id || existing.has(legacy.id)) continue;

    try {
      const raw = localStorage.getItem(LEGACY_PREFIX + legacy.id);
      if (!raw) { failed++; continue; }

      const data = JSON.parse(raw, (_k, v) =>
        v && typeof v === 'object' && v.__date ? new Date(v.value) : v
      );

      await saveSession(
        {
          id: legacy.id,
          name: legacy.name ?? 'Sessione importata',
          createdAt: new Date(legacy.createdAt ?? Date.now()),
          filename: legacy.filename ?? '',
          platform: legacy.platform,
          eventCount: legacy.eventCount ?? 0,
          matchCount: legacy.matchCount ?? 0,
        },
        {
          entries: data?.entries ?? [],
          detections: data?.detections,
          iocs: data?.iocs,
        }
      );

      localStorage.removeItem(LEGACY_PREFIX + legacy.id);
      migrated++;
    } catch {
      failed++; // La sessione resta in localStorage: non la perdiamo
    }
  }

  if (failed === 0) localStorage.removeItem(LEGACY_INDEX_KEY);
  return { migrated, failed };
}

// ---------------------------------------------------------------------------
// Utility
// ---------------------------------------------------------------------------

function estimateSize(obj: unknown): number {
  try {
    return new Blob([JSON.stringify(obj)]).size;
  } catch {
    return 0;
  }
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
}

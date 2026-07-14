/**
 * Rule Index — CIR
 * ================
 *
 * PROBLEMA RISOLTO
 * ----------------
 * `matchAllEvents()` valuta OGNI regola contro OGNI evento:
 *
 *     for (const event of events) matchRules(event, rules)   // O(E × R)
 *
 * Con 2.403 regole e 100.000 eventi = 240.300.000 valutazioni, di cui la
 * stragrande maggioranza è priva di senso: una regola con
 * `logsource.category: process_creation` non ha alcuna possibilità di
 * matchare un evento 4624 (logon).
 *
 * SOLUZIONE (due livelli, entrambi conservativi)
 * ----------------------------------------------
 * 1. INDICE PER LOGSOURCE: le regole vengono raggruppate in bucket in base
 *    al logsource; per ogni evento si valutano solo le regole del bucket
 *    pertinente + un bucket "wildcard" (regole senza logsource discriminante).
 *
 * 2. PREFILTRO SUI LETTERALI: molte regole contengono stringhe obbligatorie
 *    (es. "mimikatz", "lsass.exe", "-enc"). Se il testo dell'evento non le
 *    contiene, la regola non può matchare: si scarta senza valutare l'AST.
 *
 * GARANZIA DI CORRETTEZZA
 * -----------------------
 * Entrambi i livelli sono progettati per NON introdurre falsi negativi:
 * in caso di dubbio la regola finisce nel bucket wildcard / supera il
 * prefiltro, quindi viene valutata normalmente. Il risultato del matching
 * indicizzato deve essere IDENTICO a quello del matching esaustivo — è
 * esattamente ciò che verifica `verifyIndexEquivalence()` in fondo al file.
 *
 * NON è un'euristica di rilevamento: è solo un modo per non sprecare CPU.
 */

import type { CompiledSigmaRule, SigmaRuleMatch } from '../types';
import { matchRule, preIndexEventFields } from './matcher';

// ---------------------------------------------------------------------------
// Tipi
// ---------------------------------------------------------------------------

export interface RuleIndex {
  /** Regole raggruppate per chiave di logsource (es. "windows|security|4624") */
  byLogsource: Map<string, IndexedRule[]>;
  /** Regole che non è possibile discriminare per logsource: valutate sempre */
  wildcard: IndexedRule[];
  /** Statistiche di costruzione, utili per il tuning */
  stats: {
    totalRules: number;
    bucketCount: number;
    wildcardRules: number;
    rulesWithLiterals: number;
    buildTimeMs: number;
  };
}

interface IndexedRule {
  compiled: CompiledSigmaRule;
  /**
   * Letterali obbligatori estratti dalla regola (lowercase).
   * Se valorizzato, l'evento DEVE contenere almeno uno di questi
   * per avere qualche possibilità di matchare.
   * Vuoto = nessun prefiltro possibile, si valuta sempre.
   */
  literals: string[];
}

export interface MatchStats {
  eventsProcessed: number;
  /** Valutazioni regola/evento effettivamente eseguite */
  evaluationsPerformed: number;
  /** Valutazioni evitate dall'indice + prefiltro */
  evaluationsSkipped: number;
  matchesFound: number;
  durationMs: number;
}

// ---------------------------------------------------------------------------
// Costruzione dell'indice
// ---------------------------------------------------------------------------

/**
 * Normalizza il logsource di una regola in un insieme di chiavi di bucket.
 * Una regola può finire in più bucket (es. se specifica solo `product`).
 */
function logsourceKeysForRule(rule: CompiledSigmaRule): string[] | null {
  const ls = rule.rule.logsource;
  if (!ls) return null;

  const product = ls.product?.toLowerCase();
  const service = ls.service?.toLowerCase();
  const category = ls.category?.toLowerCase();

  // Nessun criterio utile: la regola va nel wildcard
  if (!product && !service && !category) return null;

  // Chiave composita. Usiamo '*' come segnaposto per i campi non specificati:
  // in fase di lookup generiamo tutte le combinazioni possibili dell'evento
  // e cerchiamo ognuna, così una regola che specifica solo `category` viene
  // comunque trovata.
  return [`${product ?? '*'}|${service ?? '*'}|${category ?? '*'}`];
}

/**
 * Estrae i letterali obbligatori da una regola compilata.
 *
 * CONSERVATIVO: estraiamo solo da selezioni che sappiamo essere in AND con la
 * condizione principale. In caso di dubbio restituiamo [] (nessun prefiltro),
 * così la regola viene sempre valutata e non rischiamo falsi negativi.
 */
function extractLiterals(rule: CompiledSigmaRule): string[] {
  const literals = new Set<string>();

  try {
    // Se la condizione contiene un OR al livello più alto, il prefiltro su un
    // singolo letterale non è sicuro: meglio rinunciare.
    const conditionStr = JSON.stringify(rule.condition ?? {}).toLowerCase();
    const hasTopLevelOr = conditionStr.includes('"or"');
    if (hasTopLevelOr) return [];

    for (const selection of rule.selections.values()) {
      const raw = JSON.stringify(selection).toLowerCase();

      // Estrae stringhe alfanumeriche "significative" (>= 5 caratteri):
      // sotto quella soglia il prefiltro genera troppi falsi positivi
      // e il costo del test supera il beneficio.
      const candidates = raw.match(/[a-z0-9_.\\-]{5,}/g) ?? [];
      for (const c of candidates) {
        // Scarta i nomi di campo e le parole chiave strutturali
        if (STRUCTURAL_TOKENS.has(c)) continue;
        // Scarta i wildcard: non sono letterali
        if (c.includes('*') || c.includes('?')) continue;
        literals.add(c);
      }
    }
  } catch {
    return []; // In caso di dubbio: nessun prefiltro
  }

  // Se abbiamo troppi letterali, il prefiltro perde efficacia (basta che
  // l'evento ne contenga uno). Ne teniamo pochi e molto selettivi.
  const arr = [...literals].sort((a, b) => b.length - a.length);
  return arr.length > 0 && arr.length <= 12 ? arr : [];
}

const STRUCTURAL_TOKENS = new Set([
  'field', 'value', 'values', 'modifiers', 'contains', 'startswith',
  'endswith', 'selection', 'condition', 'filter', 'type', 'string',
  'number', 'boolean', 'null', 'true', 'false',
]);

/**
 * Costruisce l'indice. Da chiamare UNA VOLTA dopo il caricamento delle regole,
 * non a ogni analisi.
 */
export function buildRuleIndex(rules: CompiledSigmaRule[]): RuleIndex {
  const t0 = performance.now();

  const byLogsource = new Map<string, IndexedRule[]>();
  const wildcard: IndexedRule[] = [];
  let rulesWithLiterals = 0;

  for (const compiled of rules) {
    const literals = extractLiterals(compiled);
    if (literals.length > 0) rulesWithLiterals++;

    const indexed: IndexedRule = { compiled, literals };
    const keys = logsourceKeysForRule(compiled);

    if (!keys) {
      wildcard.push(indexed);
      continue;
    }

    for (const key of keys) {
      const bucket = byLogsource.get(key);
      if (bucket) bucket.push(indexed);
      else byLogsource.set(key, [indexed]);
    }
  }

  return {
    byLogsource,
    wildcard,
    stats: {
      totalRules: rules.length,
      bucketCount: byLogsource.size,
      wildcardRules: wildcard.length,
      rulesWithLiterals,
      buildTimeMs: performance.now() - t0,
    },
  };
}

// ---------------------------------------------------------------------------
// Lookup
// ---------------------------------------------------------------------------

/**
 * Deriva product/service/category da un evento EVTX.
 *
 * Nota: la category SIGMA (process_creation, network_connection, ...) non è un
 * campo dell'evento ma si deduce da Provider + EventID. La mappa copre i casi
 * ad alta frequenza; per tutto il resto si usa il carattere jolly, quindi al
 * più si valutano regole in eccesso — mai in difetto.
 */
function eventLogsourceKeys(event: any): string[] {
  const provider = String(event?.source ?? '').toLowerCase();
  const eventId = event?.eventId;

  const product = 'windows';
  let service = '';
  if (provider.includes('sysmon')) service = 'sysmon';
  else if (provider.includes('security')) service = 'security';
  else if (provider.includes('powershell')) service = 'powershell';
  else if (provider.includes('system')) service = 'system';
  else if (provider.includes('application')) service = 'application';

  const category = SYSMON_CATEGORY_BY_EVENTID.get(
    service === 'sysmon' ? eventId : undefined
  ) ?? SECURITY_CATEGORY_BY_EVENTID.get(
    service === 'security' ? eventId : undefined
  ) ?? '';

  // Generiamo tutte le combinazioni: una regola che specifica solo `category`
  // sta nel bucket "*|*|process_creation" e va comunque trovata.
  const keys: string[] = [];
  for (const p of [product, '*']) {
    for (const s of service ? [service, '*'] : ['*']) {
      for (const c of category ? [category, '*'] : ['*']) {
        keys.push(`${p}|${s}|${c}`);
      }
    }
  }
  return [...new Set(keys)];
}

const SYSMON_CATEGORY_BY_EVENTID = new Map<number | undefined, string>([
  [1, 'process_creation'],
  [2, 'file_change'],
  [3, 'network_connection'],
  [5, 'process_termination'],
  [6, 'driver_load'],
  [7, 'image_load'],
  [8, 'create_remote_thread'],
  [9, 'raw_access_thread'],
  [10, 'process_access'],
  [11, 'file_event'],
  [12, 'registry_add'],
  [13, 'registry_set'],
  [14, 'registry_rename'],
  [15, 'create_stream_hash'],
  [17, 'pipe_created'],
  [18, 'pipe_connected'],
  [19, 'wmi_event'],
  [20, 'wmi_event'],
  [21, 'wmi_event'],
  [22, 'dns_query'],
  [23, 'file_delete'],
  [25, 'process_tampering'],
]);

const SECURITY_CATEGORY_BY_EVENTID = new Map<number | undefined, string>([
  [4688, 'process_creation'],
  [4689, 'process_termination'],
  [4657, 'registry_set'],
  [4663, 'file_event'],
]);

/** Testo serializzato dell'evento, per il prefiltro. Cache per evento. */
const eventTextCache = new WeakMap<object, string>();

function eventText(event: any): string {
  if (typeof event !== 'object' || event === null) return String(event ?? '');
  const cached = eventTextCache.get(event);
  if (cached !== undefined) return cached;
  let text: string;
  try {
    text = JSON.stringify(event).toLowerCase();
  } catch {
    text = '';
  }
  eventTextCache.set(event, text);
  return text;
}

// ---------------------------------------------------------------------------
// Matching indicizzato — il sostituto di matchAllEventsOptimized()
// ---------------------------------------------------------------------------

export interface IndexedMatchResult {
  matches: Map<string, SigmaRuleMatch[]>;
  stats: MatchStats;
}

/**
 * Drop-in replacement di `matchAllEventsOptimized()`.
 *
 * Restituisce gli STESSI risultati, valutando solo le regole che hanno
 * qualche possibilità di matchare.
 */
export function matchAllEventsIndexed(
  events: any[],
  index: RuleIndex,
  onProgress?: (done: number, total: number) => void
): IndexedMatchResult {
  const t0 = performance.now();
  const matchesByRule = new Map<string, SigmaRuleMatch[]>();

  let evaluationsPerformed = 0;
  let evaluationsSkipped = 0;
  let matchesFound = 0;

  const totalRules = index.stats.totalRules;
  const PROGRESS_EVERY = 2000;

  for (let i = 0; i < events.length; i++) {
    const event = events[i];

    // Normalizzazione campi una volta sola (come faceva l'implementazione attuale)
    preIndexEventFields(event);

    // --- Livello 1: candidati per logsource ---
    const candidates: IndexedRule[] = [...index.wildcard];
    for (const key of eventLogsourceKeys(event)) {
      const bucket = index.byLogsource.get(key);
      if (bucket) candidates.push(...bucket);
    }

    evaluationsSkipped += totalRules - candidates.length;

    // --- Livello 2: prefiltro sui letterali ---
    const text = eventText(event);

    for (const cand of candidates) {
      if (cand.literals.length > 0) {
        let possible = false;
        for (const lit of cand.literals) {
          if (text.includes(lit)) { possible = true; break; }
        }
        if (!possible) {
          evaluationsSkipped++;
          continue;
        }
      }

      evaluationsPerformed++;
      const match = matchRule(event, cand.compiled);
      if (match) {
        const ruleId = cand.compiled.rule.id;
        const existing = matchesByRule.get(ruleId);
        if (existing) existing.push(match);
        else matchesByRule.set(ruleId, [match]);
        matchesFound++;
      }
    }

    if (onProgress && i % PROGRESS_EVERY === 0) {
      onProgress(i, events.length);
    }
  }

  onProgress?.(events.length, events.length);

  return {
    matches: matchesByRule,
    stats: {
      eventsProcessed: events.length,
      evaluationsPerformed,
      evaluationsSkipped,
      matchesFound,
      durationMs: performance.now() - t0,
    },
  };
}

// ---------------------------------------------------------------------------
// Verifica di equivalenza — DA ESEGUIRE PRIMA DI ANDARE IN PRODUZIONE
// ---------------------------------------------------------------------------

/**
 * Confronta il matching indicizzato con quello esaustivo sugli stessi dati.
 *
 * Un'ottimizzazione che perde una detection è molto peggio di un'ottimizzazione
 * assente: questa funzione è la rete di sicurezza. Eseguirla su tutti i sample
 * EVTX del repo prima di attivare l'indice, e ogni volta che si toccano le
 * euristiche di bucket/prefiltro.
 *
 * Restituisce le regole che il matching esaustivo trova e quello indicizzato no
 * (falsi negativi = BUG BLOCCANTE) e viceversa (falsi positivi = anch'essi bug).
 */
export function verifyIndexEquivalence(
  events: any[],
  rules: CompiledSigmaRule[],
  exhaustiveMatch: (events: any[], rules: CompiledSigmaRule[]) => Map<string, SigmaRuleMatch[]>
): {
  equivalent: boolean;
  missedByIndex: string[];
  extraFromIndex: string[];
  speedup: number;
} {
  const tExhaustive0 = performance.now();
  const exhaustive = exhaustiveMatch(events, rules);
  const exhaustiveMs = performance.now() - tExhaustive0;

  const index = buildRuleIndex(rules);
  const { matches: indexed, stats } = matchAllEventsIndexed(events, index);

  const exhaustiveKeys = new Set(exhaustive.keys());
  const indexedKeys = new Set(indexed.keys());

  const missedByIndex = [...exhaustiveKeys].filter(k => !indexedKeys.has(k));
  const extraFromIndex = [...indexedKeys].filter(k => !exhaustiveKeys.has(k));

  // Confronto anche il numero di match per regola: una regola può essere
  // presente in entrambi ma con conteggi diversi.
  for (const [ruleId, m] of exhaustive) {
    const other = indexed.get(ruleId);
    if (other && other.length !== m.length && !missedByIndex.includes(ruleId)) {
      missedByIndex.push(`${ruleId} (conteggio: ${m.length} vs ${other.length})`);
    }
  }

  return {
    equivalent: missedByIndex.length === 0 && extraFromIndex.length === 0,
    missedByIndex,
    extraFromIndex,
    speedup: exhaustiveMs / Math.max(stats.durationMs, 0.001),
  };
}

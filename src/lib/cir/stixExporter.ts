/**
 * STIX 2.1 Exporter — CIR
 * ========================
 *
 * PERCHÉ ESISTE
 * -------------
 * È la ragione d'essere del fork. Oggi il ciclo è:
 *
 *   LUMEN estrae IOC → l'analista li copia a mano in OpenCTI
 *
 * Doppio lavoro, errori di trascrizione, e in pratica: non si fa. L'intelligence
 * prodotta durante l'analisi muore in un report PDF.
 *
 * Questo modulo produce direttamente il "pacchetto" definito nel piano di
 * progettazione OpenCTI: un bundle STIX 2.1 autoconsistente, importabile via
 * workbench, contenente il caso, gli IOC, le detection e il cliente impattato.
 *
 * MAPPING (dal modello dati concordato)
 * -------------------------------------
 *   Report (report_type: "intel-package")  ← il pacchetto, contenitore di tutto
 *   Observable / SCO                        ← IOC estratti da LUMEN
 *   Indicator (pattern_type: "sigma")       ← ogni regola SIGMA che ha matchato
 *   Relationship (based-on)                 ← indicator → observable
 *   Identity (organization)                 ← cliente impattato
 *   Incident                                ← il caso IR
 *
 * SCELTE DI DESIGN
 * ----------------
 * - ID DETERMINISTICI (UUIDv5-like su namespace + valore): reimportare lo stesso
 *   bundle non duplica le entità, le aggiorna (upsert). Fondamentale, perché la
 *   stessa analisi verrà esportata più volte man mano che avanza.
 *
 * - TLP:RED di default sui contenuti che identificano il cliente. È il dato più
 *   sensibile che maneggiamo: meglio partire restrittivi e declassare
 *   consapevolmente che il contrario.
 *
 * - La regola SIGMA finisce INTERA nel campo `pattern` dell'Indicator. Così la
 *   detection è riusabile: da OpenCTI si può esportare verso il SIEM.
 *
 * Nessuna dipendenza esterna: STIX 2.1 è JSON, non serve una libreria.
 */

import type { SigmaRuleMatch } from '../sigma/types';
import type { IOCType } from '../iocSearchEngine';

// ---------------------------------------------------------------------------
// Tipi STIX (sottoinsieme minimo che ci serve)
// ---------------------------------------------------------------------------

interface StixObject {
  type: string;
  id: string;
  spec_version?: string;
  created?: string;
  modified?: string;
  [key: string]: unknown;
}

export interface StixBundle {
  type: 'bundle';
  id: string;
  objects: StixObject[];
}

/** Metadati di caso: senza questi il pacchetto è orfano e non si aggancia al grafo. */
export interface CaseMetadata {
  caseId: string;                 // es. "IR-2026-0012"
  caseName: string;
  clientName: string;             // identificativo cliente
  analyst?: string;
  incidentType?: string;
  severity?: 'low' | 'medium' | 'high' | 'critical';
  firstSeen?: Date;               // data del primo evento malevolo (NON di inserimento)
  lastSeen?: Date;
  tlp?: TlpLevel;
  description?: string;

  // Riproducibilità: quale versione ha prodotto questa intelligence
  lumenVersion?: string;
  sigmaRulesetCommit?: string;
}

export type TlpLevel = 'CLEAR' | 'GREEN' | 'AMBER' | 'AMBER+STRICT' | 'RED';

export interface ExtractedIOC {
  type: IOCType;
  value: string;
  /** Quante volte compare nei log: proxy grezzo di rilevanza */
  occurrences?: number;
}

export interface ExportInput {
  metadata: CaseMetadata;
  iocs: ExtractedIOC[];
  /** Le detection SIGMA che hanno matchato (una entry per regola) */
  detections: SigmaRuleMatch[];
}

// ---------------------------------------------------------------------------
// TLP marking definitions (ID ufficiali STIX 2.1 — NON inventarli)
// ---------------------------------------------------------------------------

const TLP_MARKINGS: Record<TlpLevel, string> = {
  CLEAR:          'marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9',
  GREEN:          'marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da',
  AMBER:          'marking-definition--f88d31f6-486f-44da-b317-01333bde0b82',
  // TLP 2.0: AMBER+STRICT e RED non hanno ID canonici nella spec 2.0 originale;
  // OpenCTI li gestisce come marking custom. Usiamo AMBER come fallback sicuro
  // e lasciamo che OpenCTI applichi il marking corretto in fase di import.
  'AMBER+STRICT': 'marking-definition--f88d31f6-486f-44da-b317-01333bde0b82',
  RED:            'marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed',
};

// ---------------------------------------------------------------------------
// ID deterministici
// ---------------------------------------------------------------------------

/**
 * UUID deterministico (v5-like) a partire da un namespace e un valore.
 *
 * Serve a garantire che riesportare la stessa analisi produca gli STESSI id:
 * OpenCTI fa upsert invece di creare duplicati. Senza questo, ogni riesportazione
 * inquinerebbe il grafo con copie della stessa entità.
 *
 * Implementazione: hash FNV-1a a 128 bit (deterministico, sufficiente allo scopo;
 * non è crittografico e non deve esserlo).
 */
function deterministicUuid(namespace: string, value: string): string {
  const input = `${namespace}:${value}`;
  // Quattro accumulatori FNV-1a con seed diversi → 128 bit
  const seeds = [0x811c9dc5, 0x01000193, 0x9e3779b9, 0x85ebca6b];
  const parts = seeds.map(seed => {
    let h = seed >>> 0;
    for (let i = 0; i < input.length; i++) {
      h ^= input.charCodeAt(i);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    return h.toString(16).padStart(8, '0');
  });

  const hex = parts.join('');
  // Formato UUID v5: xxxxxxxx-xxxx-5xxx-yxxx-xxxxxxxxxxxx
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    '5' + hex.slice(13, 16),
    ((parseInt(hex[16], 16) & 0x3) | 0x8).toString(16) + hex.slice(17, 20),
    hex.slice(20, 32),
  ].join('-');
}

const stixId = (type: string, value: string): string =>
  `${type}--${deterministicUuid(type, value)}`;

// ---------------------------------------------------------------------------
// Mapping IOC → Observable (SCO)
// ---------------------------------------------------------------------------

/**
 * Converte un IOC estratto da LUMEN nell'SCO STIX corrispondente.
 * Restituisce null per i tipi che non hanno un SCO sensato (es. base64).
 */
function iocToObservable(ioc: ExtractedIOC, markingRefs: string[]): StixObject | null {
  const v = ioc.value.trim();
  if (!v) return null;

  const base = (type: string, props: Record<string, unknown>): StixObject => ({
    type,
    id: stixId(type, v.toLowerCase()),
    spec_version: '2.1',
    object_marking_refs: markingRefs,
    ...props,
    ...(ioc.occurrences ? { x_opencti_score: scoreFromOccurrences(ioc.occurrences) } : {}),
  });

  switch (ioc.type) {
    case 'ip':
      return base(v.includes(':') ? 'ipv6-addr' : 'ipv4-addr', { value: v });

    case 'domain':
      return base('domain-name', { value: v });

    case 'url':
      return base('url', { value: v });

    case 'email':
      return base('email-addr', { value: v });

    case 'hash': {
      const algo = hashAlgorithm(v);
      if (!algo) return null;
      return base('file', { hashes: { [algo]: v } });
    }

    case 'filepath':
      return base('file', { name: fileNameFromPath(v), x_opencti_additional_names: [v] });

    case 'registry':
      return base('windows-registry-key', { key: v });

    case 'base64':
      // Nessun SCO STIX appropriato: il dato grezzo va nella descrizione del
      // report, non nel grafo (inquinerebbe la ricerca di observable).
      return null;

    default:
      return null;
  }
}

function hashAlgorithm(hash: string): string | null {
  const len = hash.replace(/[^a-fA-F0-9]/g, '').length;
  if (len === 32) return 'MD5';
  if (len === 40) return 'SHA-1';
  if (len === 64) return 'SHA-256';
  if (len === 128) return 'SHA-512';
  return null;
}

function fileNameFromPath(path: string): string {
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] || path;
}

/** Occorrenze → score OpenCTI (0-100). Euristica grezza, ma meglio di niente. */
function scoreFromOccurrences(n: number): number {
  if (n >= 100) return 80;
  if (n >= 20) return 65;
  if (n >= 5) return 50;
  return 40;
}

// ---------------------------------------------------------------------------
// Mapping detection SIGMA → Indicator
// ---------------------------------------------------------------------------

/** Livello SIGMA → confidence OpenCTI. */
function confidenceFromLevel(level?: string): number {
  switch ((level ?? '').toLowerCase()) {
    case 'critical': return 100;
    case 'high':     return 85;
    case 'medium':   return 65;
    case 'low':      return 45;
    default:         return 50;
  }
}

/**
 * Estrae i tag ATT&CK dalla regola e li traduce nella fase del Targeted Attack
 * Lifecycle (Mandiant), coerentemente con la scelta di progetto di NON usare
 * ATT&CK come layer di fasi in OpenCTI.
 *
 * La traduzione è per tattica, non per tecnica: è approssimativa per costruzione,
 * e l'analista può correggerla. Meglio una fase indicativa che nessuna fase.
 */
function talPhaseFromTags(tags: string[] = []): string | null {
  const tactics = tags
    .filter(t => t.toLowerCase().startsWith('attack.'))
    .map(t => t.toLowerCase().replace('attack.', ''));

  const MAP: Record<string, string> = {
    reconnaissance:         'initial-reconnaissance',
    resource_development:   'initial-reconnaissance',
    initial_access:         'initial-compromise',
    execution:              'establish-foothold',
    persistence:            'maintain-presence',
    privilege_escalation:   'escalate-privileges',
    defense_evasion:        'establish-foothold',
    credential_access:      'escalate-privileges',
    discovery:              'internal-reconnaissance',
    lateral_movement:       'move-laterally',
    collection:             'complete-mission',
    command_and_control:    'maintain-presence',
    exfiltration:           'complete-mission',
    impact:                 'complete-mission',
  };

  for (const t of tactics) {
    if (MAP[t]) return MAP[t];
  }
  return null;
}

function detectionToIndicator(
  match: SigmaRuleMatch,
  markingRefs: string[],
  authorRef: string
): StixObject {
  const rule = match.rule as any;
  const ruleId: string = rule.id ?? rule.title ?? 'unknown';
  const phase = talPhaseFromTags(rule.tags);

  return {
    type: 'indicator',
    id: stixId('indicator', `sigma:${ruleId}`),
    spec_version: '2.1',
    created_by_ref: authorRef,
    name: rule.title ?? ruleId,
    description: rule.description ?? '',
    // La regola SIGMA per intero: la detection resta riusabile a valle
    pattern: typeof rule.raw === 'string' ? rule.raw : JSON.stringify(rule, null, 2),
    pattern_type: 'sigma',
    valid_from: (match.timestamp instanceof Date ? match.timestamp : new Date()).toISOString(),
    confidence: confidenceFromLevel(rule.level),
    labels: [
      'detection:validated',
      ...(rule.level ? [`severity:${String(rule.level).toLowerCase()}`] : []),
    ],
    ...(phase
      ? {
          kill_chain_phases: [
            { kill_chain_name: 'targeted-attack-lifecycle', phase_name: phase },
          ],
        }
      : {}),
    object_marking_refs: markingRefs,
    x_opencti_detection: true,
    x_mitre_tags: rule.tags ?? [],
  };
}

// ---------------------------------------------------------------------------
// Export principale
// ---------------------------------------------------------------------------

/**
 * Costruisce il bundle STIX 2.1 completo — il "pacchetto" da importare in OpenCTI.
 */
export function buildStixBundle(input: ExportInput): StixBundle {
  const { metadata, iocs, detections } = input;
  const now = new Date().toISOString();

  const tlp: TlpLevel = metadata.tlp ?? 'RED';
  const markingRefs = [TLP_MARKINGS[tlp]];

  const objects: StixObject[] = [];

  // --- Author: il team CIR ---
  const authorId = stixId('identity', 'cir-team');
  objects.push({
    type: 'identity',
    id: authorId,
    spec_version: '2.1',
    created: now,
    name: 'CIR Team',
    identity_class: 'organization',
    description: 'Cyber Incident Response Team',
  });

  // --- Cliente impattato (vittimologia) ---
  const clientId = stixId('identity', `client:${metadata.clientName.toLowerCase()}`);
  objects.push({
    type: 'identity',
    id: clientId,
    spec_version: '2.1',
    created: now,
    created_by_ref: authorId,
    name: metadata.clientName,
    identity_class: 'organization',
    object_marking_refs: markingRefs, // TLP:RED — è il dato più sensibile
  });

  // --- Incident ---
  const incidentId = stixId('incident', metadata.caseId);
  objects.push({
    type: 'incident',
    id: incidentId,
    spec_version: '2.1',
    created: now,
    created_by_ref: authorId,
    name: `${metadata.caseId} — ${metadata.caseName}`,
    description: buildIncidentDescription(metadata, detections.length, iocs.length),
    ...(metadata.firstSeen ? { first_seen: metadata.firstSeen.toISOString() } : {}),
    ...(metadata.lastSeen ? { last_seen: metadata.lastSeen.toISOString() } : {}),
    ...(metadata.incidentType ? { incident_type: metadata.incidentType } : {}),
    ...(metadata.severity ? { severity: metadata.severity } : {}),
    confidence: 90, // Osservazione diretta del CIR: confidenza alta
    object_marking_refs: markingRefs,
  });

  // --- Relazione: incident targets cliente ---
  objects.push(relationship('targets', incidentId, clientId, authorId, now, markingRefs));

  // --- Observables (SCO) dagli IOC ---
  const observableIds: string[] = [];
  const seen = new Set<string>();

  for (const ioc of iocs) {
    const obs = iocToObservable(ioc, markingRefs);
    if (!obs || seen.has(obs.id)) continue;
    seen.add(obs.id);
    objects.push(obs);
    observableIds.push(obs.id);
    // Ogni observable è collegato all'incident: è ciò che rende possibile,
    // fra due anni, la domanda "questo IP l'abbiamo già visto?"
    objects.push(relationship('related-to', incidentId, obs.id, authorId, now, markingRefs));
  }

  // --- Indicators dalle detection SIGMA ---
  // Una regola può matchare N eventi: produciamo UN indicator per regola.
  const byRule = new Map<string, SigmaRuleMatch>();
  for (const d of detections) {
    const rid = (d.rule as any)?.id ?? (d.rule as any)?.title;
    if (rid && !byRule.has(rid)) byRule.set(rid, d);
  }

  const indicatorIds: string[] = [];
  for (const match of byRule.values()) {
    const ind = detectionToIndicator(match, markingRefs, authorId);
    objects.push(ind);
    indicatorIds.push(ind.id);
    objects.push(relationship('related-to', ind.id, incidentId, authorId, now, markingRefs));
  }

  // --- Report: il pacchetto vero e proprio ---
  const reportId = stixId('report', metadata.caseId);
  objects.push({
    type: 'report',
    id: reportId,
    spec_version: '2.1',
    created: now,
    modified: now,
    created_by_ref: authorId,
    name: `${metadata.caseId} — ${metadata.caseName}`,
    description: metadata.description ?? '',
    report_types: ['intel-package'],
    published: now,
    confidence: 90,
    object_refs: [
      incidentId,
      clientId,
      ...observableIds,
      ...indicatorIds,
    ],
    object_marking_refs: markingRefs,
    labels: [
      'source:lumen',
      ...(metadata.analyst ? [`analyst:${metadata.analyst}`] : []),
    ],
    // Riproducibilità forense: con quale versione e quale ruleset
    x_lumen_version: metadata.lumenVersion ?? 'unknown',
    x_sigma_ruleset_commit: metadata.sigmaRulesetCommit ?? 'unknown',
  });

  return {
    type: 'bundle',
    id: `bundle--${deterministicUuid('bundle', `${metadata.caseId}:${now}`)}`,
    objects,
  };
}

function relationship(
  relType: string,
  sourceRef: string,
  targetRef: string,
  authorRef: string,
  created: string,
  markingRefs: string[]
): StixObject {
  return {
    type: 'relationship',
    id: stixId('relationship', `${relType}:${sourceRef}:${targetRef}`),
    spec_version: '2.1',
    created,
    created_by_ref: authorRef,
    relationship_type: relType,
    source_ref: sourceRef,
    target_ref: targetRef,
    object_marking_refs: markingRefs,
  };
}

function buildIncidentDescription(
  meta: CaseMetadata,
  detectionCount: number,
  iocCount: number
): string {
  const lines = [
    meta.description ?? '',
    '',
    `Analisi EVTX condotta con LUMEN${meta.lumenVersion ? ` ${meta.lumenVersion}` : ''}.`,
    `Detection SIGMA: ${detectionCount} regole matchate.`,
    `IOC estratti: ${iocCount}.`,
    meta.sigmaRulesetCommit ? `Ruleset SIGMA: ${meta.sigmaRulesetCommit}` : '',
    meta.analyst ? `Analista: ${meta.analyst}` : '',
  ];
  return lines.filter(Boolean).join('\n');
}

// ---------------------------------------------------------------------------
// Download
// ---------------------------------------------------------------------------

/** Scarica il bundle come file .json, pronto per l'import in OpenCTI. */
export function downloadStixBundle(bundle: StixBundle, caseId: string): void {
  const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${caseId}_stix_bundle.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

/**
 * Validazione minima prima dell'export.
 *
 * Un pacchetto senza cliente o senza caseId è inutile in OpenCTI: non si aggancia
 * a nulla. Meglio bloccare qui che scoprirlo in fase di import.
 */
export function validateForExport(meta: Partial<CaseMetadata>): string[] {
  const errors: string[] = [];
  if (!meta.caseId?.trim()) errors.push('Case ID mancante (es. IR-2026-0012)');
  if (!meta.caseName?.trim()) errors.push('Nome del caso mancante');
  if (!meta.clientName?.trim()) errors.push('Cliente impattato mancante');
  return errors;
}

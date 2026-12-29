import type { projectDetail } from './detail';
import type { ModelCompareResult, Threat } from './engineClient';
import { reviewRegister, scopeKey, threatTargets } from './mapping';
import type { ModelOutline, WorkflowLedger } from './outline';
import type { DfdEdge, DfdKind, DfdNode, ThreatTriage } from './types';

export const LENSES = ['Architecture', 'Trust', 'Identity', 'Data', 'Protection', 'Evidence', 'Changes', 'Decisions'] as const;
export type Lens = typeof LENSES[number];

export const lensColors = {
  'One boundary': 'blue', 'Multiple boundaries': 'violet',
  Identity: 'violet', Classified: 'blue', Storage: 'teal', Recorded: 'teal',
  'Explicit absence': 'rose', Unknown: 'ochre', 'Not recorded': 'muted',
  Cited: 'teal', 'Assumption only': 'ochre', 'No citation': 'muted',
  Open: 'rose', 'Needs investigation': 'ochre', Accepted: 'violet', Mitigated: 'teal',
  Added: 'teal', Modified: 'blue', Removed: 'rose', Introduced: 'rose', Resolved: 'teal', Reclassified: 'violet',
  Mixed: 'indigo',
} as const;
export type LensStatus = keyof typeof lensColors;

export interface LensInput {
  nodes: DfdNode[];
  edges: DfdEdge[];
  outline: ModelOutline;
  projection?: ReturnType<typeof projectDetail> | null;
  citations?: WorkflowLedger['citations'];
  decisions?: ThreatTriage[];
  currentThreats?: Threat[];
  scopes?: ReadonlyMap<string, string>;
  comparison?: ModelCompareResult;
  pageId?: string;
  implicit?: boolean;
}

interface LensEntry {
  id: string;
  name: string;
  detail: string;
  status: LensStatus;
  targets: string[];
}

export interface LensMark {
  count: number;
  status: LensStatus;
  description: string;
}

const fields: Record<'Identity' | 'Data' | 'Protection', Partial<Record<DfdKind | 'flow', string[]>>> = {
  Identity: {
    process: ['RunningAs', 'AuthenticationScheme'], external: ['AuthenticatesItself', 'AuthenticationScheme'],
    datastore: ['AccessControl'], flow: ['Identity', 'TokenScope'],
  },
  Data: { flow: ['DataType', 'Cached'], datastore: ['DataType', 'StoresCredentials', 'StoresLogData'] },
  Protection: {
    process: ['Isolation', 'SanitizesInput', 'SanitizesOutput'], datastore: ['Encrypted', 'Algorithm', 'Signed', 'Backup', 'AccessControl'],
    external: ['AuthenticatesItself', 'AuthenticationScheme'], flow: ['Protocol', 'Channel', 'Algorithm'],
  },
};

const changeStatus = {
  added: 'Added', modified: 'Modified', removed: 'Removed', introduced: 'Introduced', resolved: 'Resolved', reclassified: 'Reclassified',
} as const;

function lensEntries(lens: Lens, { nodes, edges, outline, citations, decisions, currentThreats, scopes, comparison, pageId, implicit }: LensInput) {
  const entries: LensEntry[] = [];
  if (lens === 'Architecture') return entries;
  if (lens === 'Trust') {
    for (const flow of outline.flows) {
      if (flow.crossings.length) entries.push({ id: flow.id, name: flow.name, targets: [flow.id],
        status: flow.crossings.length === 1 ? 'One boundary' : 'Multiple boundaries',
        detail: `${flow.source} → ${flow.target} · Crosses ${flow.crossings.join(', ')}` });
    }
    return entries;
  }

  const names = new Map(nodes.map(node => [node.id, node.data.label]));
  for (const flow of outline.flows) names.set(flow.id, flow.name);
  if (lens === 'Decisions' || lens === 'Changes') {
    const subjects = new Map([...names.keys()].map(id => [scopeKey(id), id]));
    function resolve(ids: string[]) {
      const matches = ids.map(scopeKey).map(key => subjects.get(key) ?? scopes?.get(key));
      return [...new Set(matches.filter((id): id is string => !!id && names.has(id)))];
    }
    if (lens === 'Decisions') {
      const analyzed = new Set(currentThreats?.map(threat => threat.id));
      for (const decision of reviewRegister(decisions ?? [], currentThreats)) {
        const ids = threatTargets(decision);
        const targets = resolve(ids);
        if (ids.length && !targets.length) continue;
        const subject = targets.length ? targets.map(id => names.get(id)).join(', ') : 'Model-wide';
        entries.push({ id: decision.id, name: decision.title || decision.id, targets,
          status: decision.state === 'NeedsInvestigation' ? 'Needs investigation' : decision.state,
          detail: [currentThreats && !analyzed.has(decision.id) && 'Saved only', subject, decision.justification || decision.mitigation].filter(Boolean).join(' · ') });
      }
    } else if (comparison?.success) {
      for (const change of comparison.changes) {
        const sheet = change.proposedPageId ?? change.baselinePageId;
        const targets = resolve(change.proposedElementIds);
        if (!targets.length && (sheet ? !implicit && scopeKey(sheet) !== scopeKey(pageId ?? '') : change.proposedElementIds.length)) continue;
        entries.push({ id: change.id, name: change.title, status: changeStatus[change.kind], targets,
          detail: [change.section, change.properties.map(item => item.key).join(', '), !targets.length && (change.kind === 'removed' ? 'Baseline only' : 'No canvas target')].filter(Boolean).join(' · ') });
      }
    }
    return entries;
  }

  const inspect = (id: string, kind: DfdKind | 'flow', properties: Record<string, string> = {}) => {
    if (kind === 'boundary') return;
    const target = { id, name: names.get(id) || id, targets: [id] };
    if (lens === 'Evidence') {
      if (!citations) return;
      const refs = (kind === 'flow' ? citations.flows : citations.elements).get(properties.Alias || id) ?? [];
      const status = !refs.length ? 'No citation' : refs.every(ref => ref.type === 'assumption') ? 'Assumption only' : 'Cited';
      entries.push({ ...target, status, detail: refs.map(ref => `${ref.id}: ${ref.reference || ref.claim || ref.type}`).join(' · ') });
      return;
    }
    const keys = fields[lens][kind];
    if (!keys) return;
    const values = keys.map(key => ({ key, value: properties[key]?.trim() ?? '' })).filter(field => field.value);
    const detail = values.map(field => `${field.key}: ${field.value}`).join(' · ');
    let status: LensStatus;
    if (lens === 'Data') {
      const classification = properties.DataType?.trim();
      status = kind === 'datastore' ? 'Storage' : !classification ? 'Not recorded' : /^unknown$/i.test(classification) ? 'Unknown' : 'Classified';
    } else if (!values.length) status = 'Not recorded';
    else if (values.some(field => /^(no|none)$/i.test(field.value))) status = 'Explicit absence';
    else if (values.some(field => /^unknown$/i.test(field.value))) status = 'Unknown';
    else status = lens === 'Identity' ? 'Identity' : 'Recorded';
    entries.push({ ...target, status, detail });
  };
  for (const node of nodes) inspect(node.id, node.type ?? 'process', node.data.properties);
  for (const edge of edges) inspect(edge.id, 'flow', edge.data?.properties);
  return entries;
}

export function buildLens(lens: Lens, input: LensInput, filter?: LensStatus, search = '') {
  const { projection, edges } = input;
  const all = lensEntries(lens, input);
  const counts = new Map<LensStatus, number>();
  for (const item of all) counts.set(item.status, (counts.get(item.status) ?? 0) + 1);
  const active = filter && counts.has(filter) ? filter : undefined;
  const query = search.trim().toLowerCase();
  const entries = all.filter(item => (!active || item.status === active) && (!query ||
    [item.name, item.id, item.status, item.detail].some(text => text.toLowerCase().includes(query))));
  const nodeMarks = new Map<string, LensMark>();
  const edgeMarks = new Map<string, LensMark>();
  const result = { lens, entries, counts, active, nodes: nodeMarks, edges: edgeMarks };
  if (!entries.length) return result;
  const cards = new Map<string, string>();
  const visible = new Set(projection?.nodes.map(node => node.id));
  projection?.cards.forEach((card, id) => {
    for (const member of card.members) cards.set(member.id, id);
    if (card.service || visible.has(card.zone.id)) return;
    const folded = [card.zone];
    for (const zone of folded) {
      cards.set(zone.id, id);
      folded.push(...zone.children);
    }
  });
  const flows = new Map(edges.map(edge => [edge.id, edge]));
  for (const entry of entries) {
    const seen = new Set<string>();
    for (const id of entry.targets) {
      const flow = flows.get(id);
      const link = flow && (projection ? projection.directions.get(flow.id)?.id : flow.id);
      const key = link ?? cards.get(flow?.source ?? id) ?? id;
      if (seen.has(key)) continue;
      seen.add(key);
      const marks = link ? edgeMarks : nodeMarks;
      const prior = marks.get(key);
      const status = prior && prior.status !== entry.status ? 'Mixed' : entry.status;
      const count = (prior?.count ?? 0) + 1;
      marks.set(key, { count, status, description: prior ? `${count} matches · ${status}`
        : [entry.status, entry.name, entry.detail].filter(Boolean).join(' · ') });
    }
  }
  return result;
}

export function lensAttributes(mark?: LensMark) {
  if (!mark) return;
  return { 'data-lens-tone': lensColors[mark.status], 'data-lens-status': mark.status,
    'data-lens-count': mark.count > 1 ? mark.count : undefined, 'aria-description': mark.description };
}

import { boundaryParents, declaredBoundary, rectOf, resolveBoundary } from './autosize';
import type { DocumentDiagnostic } from './engineClient';
import type { PageGraph } from './mapping';
import type { DfdEdge, DfdNode, TmForgeModel } from './types';

/**
 * Builds the review outline: a flat, ordered index of a page's flows and of its objects grouped by
 * the trust boundary they sit in.
 *
 * A large model is hard to review from the canvas alone — the drawing places boundaries wherever
 * they fit, so neither the flows nor the boundaries appear in any order a reader can follow, and
 * working out which flow comes after which means hunting across the diagram. This turns the same
 * model into a list with an explicit position for every flow, so the reading order is stated rather
 * than inferred from geometry.
 *
 * Everything here is pure and deterministic so the same page always yields the same order.
 */

/** How the outline is ordered: as the model authored it, or by name with numbers compared as numbers. */
export type OutlineOrder = 'model' | 'name';

/** One object (process, data store, or external interactor) in the outline. */
export interface OutlineObject {
  id: string;
  name: string;
  service?: string;
  /** The node type: `process`, `datastore`, or `external`. */
  kind: string;
  /** How many flows touch this object, so an unconnected object stands out. */
  flowCount: number;
}

/** The objects sitting in one trust boundary, or outside every boundary. */
export interface OutlineGroup {
  /** The boundary node id, or the empty string for objects outside every boundary. */
  id: string;
  parentId?: string;
  color?: string;
  name: string;
  objects: OutlineObject[];
}

export interface Zone extends OutlineGroup {
  children: Zone[];
  count: number;
}

export function zoneTree(groups: OutlineGroup[]): Zone[] {
  const zones = new Map<string, Zone>(groups.map(group => [group.id, { ...group, children: [], count: group.objects.length }]));
  const roots: Zone[] = [];
  for (const zone of zones.values()) {
    const parent = zone.parentId ? zones.get(zone.parentId) : undefined;
    (parent?.children ?? roots).push(zone);
    for (let ancestor = parent; ancestor; ancestor = ancestor.parentId ? zones.get(ancestor.parentId) : undefined) {
      ancestor.count += zone.objects.length;
    }
  }
  return roots;
}

/** One flow in the outline, with its position in the review order and the boundaries it crosses. */
export interface OutlineFlow {
  id: string;
  /** The flow's 1-based position in the current review order. */
  position: number;
  name: string;
  /** The source object's name. */
  source: string;
  /** The target object's name. */
  target: string;
  /** Names of the trust boundaries this flow crosses (one endpoint in, the other out). */
  crossings: string[];
}

export interface ModelOutline {
  groups: OutlineGroup[];
  flows: OutlineFlow[];
}

export type ReachDirection = 'out' | 'in' | 'both';

export function componentConnections(groups: OutlineGroup[], edges: DfdEdge[], root: string, direction: ReachDirection, depth: number) {
  const components = new Map(groups.flatMap(group => group.objects.map(item => [item.id, { item, group }] as const)));
  const adjacent = new Map<string, DfdEdge[]>();
  const incoming: DfdEdge[] = [], outgoing: DfdEdge[] = [];
  function link(id: string, edge: DfdEdge) {
    const list = adjacent.get(id) ?? [];
    list.push(edge);
    adjacent.set(id, list);
  }
  for (const edge of edges) {
    if (!components.has(edge.source) || !components.has(edge.target)) continue;
    if (edge.source === root) outgoing.push(edge);
    if (edge.target === root) incoming.push(edge);
    if (direction !== 'in') link(edge.source, edge);
    if (direction !== 'out') link(edge.target, edge);
  }
  const distance = new Map([[root, 0]]);
  const traversed = new Set<string>();
  const predecessors = new Map<string, { from: string; edge: string }[]>();
  for (const [id, hops] of distance) {
    if (hops === depth) break;
    for (const edge of adjacent.get(id) ?? []) {
      const peer = edge.source === id ? edge.target : edge.source;
      traversed.add(edge.id);
      if (!distance.has(peer)) distance.set(peer, hops + 1);
      if (distance.get(peer) === hops + 1) {
        const links = predecessors.get(peer) ?? [];
        links.push({ from: id, edge: edge.id });
        predecessors.set(peer, links);
      }
    }
  }
  function traceTo(peer: string) {
    const hops = distance.get(peer);
    if (!hops) return undefined;
    const trail = new Map([[peer, hops]]);
    const links = new Set<string>();
    for (const [target, level] of trail) {
      for (const { from, edge } of predecessors.get(target) ?? []) {
        trail.set(from, level - 1);
        links.add(edge);
      }
    }
    return { distance: trail, traversed: links };
  }
  return { components, distance, traversed, incoming, outgoing, traceTo };
}

/** The label shown for a flow with no name, matching the canvas search index. */
const UNNAMED_FLOW = 'data flow';
/** The label shown for an object with no name. */
const UNNAMED_OBJECT = '(unnamed)';
/** The group heading for objects that sit outside every trust boundary. */
export const NO_BOUNDARY_GROUP = 'Outside any trust boundary';

export const BOUNDARY_COLORS = ['blue', 'teal', 'violet', 'ochre', 'rose', 'cyan', 'green', 'indigo'];

function boundaryColors(boundaries: DfdNode[]) {
  const colors = new Map<string, string>();
  for (const boundary of boundaries) {
    const color = boundary.data.properties?.BoundaryColor;
    if (color && BOUNDARY_COLORS.includes(color)) colors.set(boundary.id, color);
  }
  const used = new Set(colors.values());
  const ids = boundaries.map(boundary => boundary.id).sort();
  ids.forEach((id, index) => {
    const preferred = BOUNDARY_COLORS[index];
    if (preferred && !colors.has(id) && !used.has(preferred)) {
      colors.set(id, preferred);
      used.add(preferred);
    }
  });
  const available = BOUNDARY_COLORS.filter(color => !used.has(color));
  let repeated = 0;
  for (const id of ids) {
    if (!colors.has(id)) colors.set(id, available.shift() ?? BOUNDARY_COLORS[repeated++ % BOUNDARY_COLORS.length]);
  }
  return colors;
}

export function styleBoundaries(nodes: DfdNode[], groups: OutlineGroup[]): DfdNode[] {
  const colors = new Map(groups.map(group => [group.id, group.color]));
  const outer = new Set(groups.map(group => group.parentId));
  return nodes.map(node => node.type !== 'boundary' ? node : {
    ...node,
    className: outer.has(node.id) ? `${node.className ?? ''} outer-boundary` : node.className,
    style: { ...node.style, '--boundary': `var(--zone-${colors.get(node.id)})` },
  });
}

/**
 * Compares two names the way a reader does, so `F2` sorts before `F10` instead of after it. Digit
 * runs compare as numbers and everything else compares case-insensitively as text.
 */
export function compareNatural(a: string, b: string): number {
  const left = a.toLowerCase().match(/\d+|\D+/g) ?? [];
  const right = b.toLowerCase().match(/\d+|\D+/g) ?? [];
  for (let i = 0; i < Math.min(left.length, right.length); i++) {
    const l = left[i];
    const r = right[i];
    const ln = Number.parseInt(l, 10);
    const rn = Number.parseInt(r, 10);
    if (!Number.isNaN(ln) && !Number.isNaN(rn)) {
      if (ln !== rn) {
        return ln - rn;
      }
      continue;
    }
    if (l !== r) {
      return l < r ? -1 : 1;
    }
  }
  return left.length - right.length;
}

/** The display name of a node. */
function nodeName(node: DfdNode): string {
  const label = node.data.label;
  return (typeof label === 'string' && label.trim()) || UNNAMED_OBJECT;
}

/** The display name of a flow. */
function edgeName(edge: DfdEdge): string {
  return (typeof edge.label === 'string' && edge.label.trim()) || UNNAMED_FLOW;
}

export interface SearchItem {
  id: string;
  name: string;
  kind: string;
  pageId: string;
  pageName: string;
  alias?: string;
  endpoints?: string;
}

export interface ReviewFlow extends SearchItem {
  kind: 'flow';
  sourceRef: string;
  targetRef: string;
  endpoints: string;
}

export function buildReviewIndex(pages: PageGraph[]) {
  const items: SearchItem[] = [];
  const flows: ReviewFlow[] = [];
  for (const page of pages) {
    const sheet = { pageId: page.id, pageName: page.name };
    const nodes = new Map(page.nodes.map(node => [node.id, node]));
    for (const node of page.nodes) {
      items.push({ ...sheet, id: node.id, name: nodeName(node), kind: node.type ?? 'process' });
    }
    for (const edge of page.edges) {
      const source = nodes.get(edge.source), target = nodes.get(edge.target);
      const alias = edge.data?.properties?.Alias || (/^F\d+$/i.test(edge.id) ? edge.id : undefined);
      const flow: ReviewFlow = { ...sheet, id: edge.id, name: edgeName(edge), kind: 'flow', alias,
        sourceRef: source?.data.properties?.Alias || edge.source, targetRef: target?.data.properties?.Alias || edge.target,
        endpoints: `${source ? nodeName(source) : edge.source} → ${target ? nodeName(target) : edge.target}` };
      items.push(flow);
      flows.push(flow);
    }
  }
  return { items, flows };
}

export type WorkflowLink = { kind: 'continues-on' | 'related-view'; path: string };
interface LedgerFlow { id: string; name: string; display: string; source: string; target: string; sheet?: string }
export interface LedgerCitation { id: string; type: string; reference?: string; locator?: string; claim?: string }
export interface WorkflowLedger {
  flows: LedgerFlow[];
  paths: { name: string; ids: string[]; links: WorkflowLink[] }[];
  citations: {
    elements: Map<string, LedgerCitation[]>;
    flows: Map<string, LedgerCitation[]>;
    paths: LedgerCitation[][];
  };
}
export interface ReviewPath { name: string; steps: ReviewFlow[]; links: WorkflowLink[] }

export function nextWorkflowFlows(nodes: DfdNode[], edges: DfdEdge[], lastId?: string) {
  const participants = new Set(nodes.filter(node => node.type !== 'boundary').map(node => node.id));
  const next = lastId === undefined ? undefined : edges.find(edge => edge.id === lastId)?.target;
  return edges.filter(edge => (lastId === undefined || edge.source === next)
    && participants.has(edge.source) && participants.has(edge.target));
}

export type WorkflowEdit = { remove: number } | {
  index?: number;
  name: string;
  flowIds: string[];
  links: WorkflowLink[];
  relatedFrom?: number;
};

export function updateWorkflowGuide(paths: ReviewPath[], flows: ReviewFlow[], edit: WorkflowEdit) {
  const index = 'remove' in edit ? edit.remove : edit.index;
  const original = index === undefined ? undefined : paths[index];
  if (index !== undefined && !original) throw new Error('The workflow no longer exists.');
  const name = 'remove' in edit ? undefined : edit.name.trim();
  if (name !== undefined && !name) throw new Error('Enter a workflow name.');
  if (name && paths.some((path, position) => position !== index && path.name.trim().toLowerCase() === name.toLowerCase())) {
    throw new Error('A workflow with this name already exists.');
  }
  const updated = paths.map(path => ({ name: path.name, flowIds: path.steps.map(step => step.id),
    links: path.links.flatMap(link => link.path !== original?.name ? [link] : name ? [{ ...link, path: name }] : []) }));
  if ('remove' in edit) {
    updated.splice(edit.remove, 1);
  } else {
    updated[edit.index ?? updated.length] = { name: edit.name.trim(), flowIds: edit.flowIds, links: edit.links };
    if (edit.relatedFrom !== undefined) updated[edit.relatedFrom].links.push({ kind: 'related-view', path: edit.name.trim() });
  }
  return bindWorkflowPaths(updated, flows);
}

function rows(value: unknown, field: string): Record<string, unknown>[] {
  if (!Array.isArray(value) || !value.every(entry => entry && typeof entry === 'object' && !Array.isArray(entry))) {
    throw new Error(`Invalid workflow ledger: ${field} must be a list of records.`);
  }
  return value;
}

function requiredText(value: unknown, field: string): string {
  if (typeof value !== 'string' || !value.trim()) throw new Error(`Invalid workflow ledger: missing ${field}.`);
  return value;
}

export function readWorkflowLedger(value: unknown): WorkflowLedger {
  if (!value || typeof value !== 'object' || !('schemaVersion' in value) || value.schemaVersion !== 1) {
    throw new Error('Expected a version 1 Strider analysis ledger.');
  }
  const document = value as Record<string, unknown>;
  const pageRows = rows(document.pages ?? [], 'pages'), elementRows = rows(document.elements, 'elements');
  const pages = new Map(pageRows.map(page => [requiredText(page.id, 'page ID'), requiredText(page.name, 'sheet name')]));
  const elements = new Map(elementRows.map(element => [requiredText(element.id, 'element ID'),
    pages.size ? requiredText(element.pageId, 'element page') : undefined]));
  if (pages.size !== pageRows.length || elements.size !== elementRows.length) throw new Error('Duplicate sheet or element ID in workflow ledger.');
  const evidence = new Map<string, LedgerCitation>();
  for (const entry of rows(document.evidence ?? [], 'evidence')) {
    const id = requiredText(entry.id, 'evidence ID');
    if (evidence.has(id)) throw new Error(`Duplicate evidence ID in workflow ledger: ${id}.`);
    evidence.set(id, { id, type: requiredText(entry.type, 'evidence type'),
      reference: typeof entry.reference === 'string' ? entry.reference : undefined,
      locator: typeof entry.locator === 'string' ? entry.locator : undefined,
      claim: typeof entry.claim === 'string' ? entry.claim : undefined });
  }
  function citations(entry: Record<string, unknown>) {
    const refs = [entry.evidenceIds, entry.placementEvidenceIds].flatMap(ids => Array.isArray(ids) ? ids : []);
    return [...new Set(refs)].flatMap(id => evidence.get(id) ?? []);
  }
  function checkEvidence(refs: unknown, owner: string) {
    if (!Array.isArray(refs) || !refs.length || refs.some(ref => typeof ref !== 'string' || !evidence.has(ref))
      || new Set(refs).size !== refs.length || refs.every(ref => evidence.get(ref)?.type === 'assumption')) throw new Error(`Missing or unsupported workflow evidence for ${owner}.`);
  }
  const flowRows = rows(document.flows, 'flows'), pathRows = rows(document.workflowPaths ?? [], 'workflowPaths');
  const flows = flowRows.map(flow => {
    const id = requiredText(flow.id, 'flow ID'), source = requiredText(flow.sourceId, 'source'), target = requiredText(flow.targetId, 'target');
    const page = elements.get(source);
    if (!elements.has(source) || !elements.has(target) || page !== elements.get(target) || (page && !pages.has(page))) {
      throw new Error(`Invalid endpoints or sheet for ${id}.`);
    }
    const display = requiredText(flow.displayId ?? id, 'display ID');
    return { id, source, target, name: requiredText(flow.name, 'flow name'), display, sheet: page && pages.get(page) };
  });
  return { flows, paths: readPaths(pathRows, checkEvidence), citations: {
    elements: new Map(elementRows.map(element => [requiredText(element.id, 'element ID'), citations(element)])),
    flows: new Map(flows.map((flow, index) => [flow.id, citations(flowRows[index])])),
    paths: pathRows.map(citations),
  } };
}

function readPaths(value: unknown, checkEvidence?: (refs: unknown, name: string) => void): WorkflowLedger['paths'] {
  return rows(value, 'workflowPaths').map(path => {
    const name = requiredText(path.name, 'workflow name');
    checkEvidence?.(path.evidenceIds, name);
    if (!Array.isArray(path.flowIds) || !path.flowIds.length) throw new Error(`No declared steps for ${name}.`);
    const links = rows(path.links ?? [], 'workflow links').map((link): WorkflowLink => {
      if (link.kind !== 'continues-on' && link.kind !== 'related-view') throw new Error(`Unknown link kind in ${name}.`);
      checkEvidence?.(link.evidenceIds, name);
      return { kind: link.kind, path: requiredText(link.path, 'linked path') };
    });
    if (new Set(links.map(link => link.path)).size !== links.length) throw new Error(`Duplicate workflow destination in ${name}.`);
    return { name, ids: path.flowIds.map(id => requiredText(id, 'step ID')), links };
  });
}

export function resolveReviewPaths(ledger: WorkflowLedger, flows: ReviewFlow[]): ReviewPath[] {
  const byAlias = new Map(flows.map(flow => [flow.alias || flow.id, flow]));
  if (byAlias.size !== flows.length || ledger.flows.length !== flows.length || new Set(ledger.flows.map(flow => flow.id)).size !== flows.length) {
    throw new Error('The ledger and model have different flow inventories or ambiguous aliases.');
  }
  if (new Set(flows.map(flow => flow.pageId)).size > 1 && ledger.flows.some(entry => !entry.sheet)) {
    throw new Error('The ledger must identify the sheets of this multi-sheet model.');
  }
  for (const entry of ledger.flows) {
    const flow = byAlias.get(entry.id);
    if (!flow || flow.sourceRef !== entry.source || flow.targetRef !== entry.target || (entry.sheet && entry.sheet !== flow.pageName)
      || (flow.name !== entry.name && flow.name !== `${entry.display}: ${entry.name}`)) {
      throw new Error(`${entry.id} does not match the open model. Check the ledger revision, sheet, label and endpoints.`);
    }
  }
  return resolveSteps(ledger.paths, byAlias);
}

export function compactWorkflowGuide(paths: ReviewPath[]): NonNullable<TmForgeModel['workflowGuide']> {
  const bindings = new Map<string, { source: string; target: string; sheet: string }>();
  const ordered = paths.map(path => ({ name: path.name, flowIds: path.steps.map(step => {
    const id = step.alias || step.id;
    bindings.set(id, { source: step.sourceRef, target: step.targetRef, sheet: step.pageName });
    return id;
  }), ...(path.links.length ? { links: path.links } : {}) }));
  return { version: 1, paths: ordered, bindings: Object.fromEntries(bindings) };
}

export function bindWorkflowPaths(value: unknown, flows: ReviewFlow[]) {
  const paths = readPaths(value);
  const byId = new Map<string, ReviewFlow>();
  const ambiguous = new Set<string>();
  for (const flow of flows) {
    for (const key of new Set([flow.id, flow.alias || flow.id])) {
      if (byId.has(key)) ambiguous.add(key);
      byId.set(key, flow);
    }
  }
  for (const path of paths) {
    for (const id of path.ids) {
      if (ambiguous.has(id)) throw new Error(`Ambiguous workflow step: ${id}.`);
    }
  }
  const guide = compactWorkflowGuide(resolveSteps(paths, byId));
  resolveEmbeddedPaths(guide, flows);
  return guide;
}

export function isWorkflowGuideWarning(item: DocumentDiagnostic) {
  return item.code === 'input.unknown-field' && item.path === '$.workflowGuide' && item.severity === 'warning';
}

export function workflowDiagnostics(diagnostics: DocumentDiagnostic[], guide: TmForgeModel['workflowGuide'], pages: PageGraph[]) {
  if (!guide || !diagnostics.some(isWorkflowGuideWarning)) return diagnostics;
  try {
    resolveEmbeddedPaths(guide, buildReviewIndex(pages).flows);
    return diagnostics.filter(item => !isWorkflowGuideWarning(item));
  } catch {
    return diagnostics.map(item => isWorkflowGuideWarning(item) ? { ...item, code: 'workflow.unresolved-guide',
      message: 'Studio could not resolve the embedded workflow guide. Open Workflows to see what needs refreshing.' } : item);
  }
}

export function resolveEmbeddedPaths(guide: NonNullable<TmForgeModel['workflowGuide']>, flows: ReviewFlow[]): ReviewPath[] {
  if (guide.version !== 1) throw new Error('Unsupported embedded workflow guide version.');
  if (guide.stale) throw new Error('Embedded workflows are stale: the native model changed outside Studio. Import a matching ledger to refresh them.');
  if (!guide.bindings || typeof guide.bindings !== 'object' || Array.isArray(guide.bindings)) throw new Error('Invalid embedded workflow bindings.');
  const paths = readPaths(guide.paths);
  const referenced = new Set(paths.flatMap(path => path.ids));
  const byAlias = new Map<string, ReviewFlow>();
  for (const flow of flows) {
    const id = flow.alias || flow.id;
    if (!referenced.has(id)) continue;
    if (byAlias.has(id)) throw new Error(`Ambiguous embedded workflow reference: ${id}.`);
    byAlias.set(id, flow);
  }
  const multiSheet = new Set(flows.map(flow => flow.pageId)).size > 1;
  for (const id of referenced) {
    const binding = Object.hasOwn(guide.bindings, id) ? guide.bindings[id] : undefined, flow = byAlias.get(id);
    if (!flow || !binding || binding.source !== flow.sourceRef || binding.target !== flow.targetRef
      || ((multiSheet || binding.sheet != null) && binding.sheet !== flow.pageName)) throw new Error(`Embedded workflow step ${id} is stale or no longer on its declared sheet.`);
  }
  return resolveSteps(paths, byAlias);
}

function resolveSteps(paths: WorkflowLedger['paths'], byAlias: Map<string, ReviewFlow>): ReviewPath[] {
  const nameCounts = new Map<string, number>();
  for (const path of paths) nameCounts.set(path.name, (nameCounts.get(path.name) ?? 0) + 1);
  return paths.map(path => {
    const steps = path.ids.map(id => {
      const flow = byAlias.get(id);
      if (!flow) throw new Error(`${path.name} references missing flow ${id}.`);
      return flow;
    });
    if (steps.some((step, index) => index > 0 && (steps[index - 1].targetRef !== step.sourceRef || steps[index - 1].pageId !== step.pageId))) {
      throw new Error(`Disconnected steps in ${path.name}.`);
    }
    for (const link of path.links) {
      if (link.path === path.name || nameCounts.get(link.path) !== 1) {
        throw new Error(`Unknown, ambiguous or self-referencing workflow link: ${link.path}.`);
      }
    }
    return { name: path.name, steps, links: path.links };
  });
}

/**
 * The trust boundaries an object sits in. Containment is read from the authored `Boundary` property
 * when present, plus every boundary whose region holds the object's centre — the same two signals
 * Tidy uses to decide which boundary an object belongs to.
 */
function boundariesHolding(node: DfdNode, boundaries: DfdNode[]): Set<string> {
  const inside = new Set<string>();
  const rect = rectOf(node);
  const cx = rect.x + rect.w / 2;
  const cy = rect.y + rect.h / 2;
  for (const boundary of boundaries) {
    const r = rectOf(boundary);
    if (cx >= r.x && cx <= r.x + r.w && cy >= r.y && cy <= r.y + r.h) {
      inside.add(boundary.id);
    }
  }
  const declared = resolveBoundary(boundaries, declaredBoundary(node));
  if (declared) inside.add(declared.id);
  return inside;
}

/**
 * The boundary an object is listed under: the one it declares, else the smallest region holding it,
 * so an object in a nested boundary is listed under the inner one.
 */
function owningBoundary(node: DfdNode, boundaries: DfdNode[], inside: Set<string>): string {
  const declared = resolveBoundary(boundaries, declaredBoundary(node));
  if (declared) {
    return declared.id;
  }
  let owner = '';
  let smallest = Infinity;
  for (const boundary of boundaries) {
    if (!inside.has(boundary.id)) {
      continue;
    }
    const r = rectOf(boundary);
    const area = r.w * r.h;
    if (area < smallest) {
      smallest = area;
      owner = boundary.id;
    }
  }
  return owner;
}

/** Orders a list either as the model authored it (stable, no-op) or naturally by name. */
function ordered<T>(items: T[], order: OutlineOrder, name: (item: T) => string): T[] {
  return order === 'name' ? [...items].sort((a, b) => compareNatural(name(a), name(b))) : items;
}

/**
 * Indexes one page into the review outline. Boundaries with no objects are still listed, so a
 * reviewer sees every region that exists rather than only the populated ones.
 */
export function buildOutline(nodes: DfdNode[], edges: DfdEdge[], order: OutlineOrder = 'model'): ModelOutline {
  const boundaries = nodes.filter((n) => n.type === 'boundary');
  const parents = boundaryParents(boundaries);
  const colors = boundaryColors(boundaries);
  const objects = nodes.filter((n) => n.type !== 'boundary');

  const flowCounts = new Map<string, number>();
  for (const edge of edges) {
    for (const end of [edge.source, edge.target]) {
      flowCounts.set(end, (flowCounts.get(end) ?? 0) + 1);
    }
  }

  const inside = new Map<string, Set<string>>();
  const members = new Map<string, OutlineObject[]>();
  for (const node of objects) {
    const holding = boundariesHolding(node, boundaries);
    const owner = owningBoundary(node, boundaries, holding);
    for (const id of holding) {
      const parent = parents.get(id);
      if (parent) holding.add(parent);
    }
    inside.set(node.id, holding);
    const service = node.data.properties?.ServiceGroup;
    const entry: OutlineObject = {
      id: node.id,
      name: nodeName(node),
      service: typeof service === 'string' ? service.trim() || undefined : undefined,
      kind: (node.type as string) ?? 'process',
      flowCount: flowCounts.get(node.id) ?? 0,
    };
    const bucket = members.get(owner);
    if (bucket) {
      bucket.push(entry);
    } else {
      members.set(owner, [entry]);
    }
  }

  const groups: OutlineGroup[] = ordered(boundaries, order, nodeName).map((boundary) => ({
    id: boundary.id,
    parentId: parents.get(boundary.id),
    color: colors.get(boundary.id),
    name: nodeName(boundary),
    objects: ordered(members.get(boundary.id) ?? [], order, (o) => o.name),
  }));
  const loose = members.get('');
  if (loose && loose.length > 0) {
    groups.push({ id: '', name: NO_BOUNDARY_GROUP, objects: ordered(loose, order, (o) => o.name) });
  }

  const names = new Map(nodes.map((node) => [node.id, nodeName(node)]));
  const flows: OutlineFlow[] = ordered(edges, order, edgeName).map((edge, index) => {
    const from = inside.get(edge.source);
    const to = inside.get(edge.target);
    const crossings = from && to
      ? boundaries.filter((b) => from.has(b.id) !== to.has(b.id)).map(nodeName)
      : [];
    return {
      id: edge.id,
      position: index + 1,
      name: edgeName(edge),
      source: names.get(edge.source) ?? edge.source,
      target: names.get(edge.target) ?? edge.target,
      crossings,
    };
  });

  return { groups, flows };
}

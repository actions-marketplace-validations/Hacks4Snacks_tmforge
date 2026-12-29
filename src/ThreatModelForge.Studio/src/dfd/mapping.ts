import { MarkerType } from '@xyflow/react';
import type { Threat } from './engineClient';
import type { DfdEdge, DfdKind, DfdNode, ThreatTriage, TmForgeElement, TmForgeFlow, TmForgeModel, TmForgeAnalysis } from './types';

function num(value: unknown, fallback: number): number {
  const n = typeof value === 'string' ? parseFloat(value) : typeof value === 'number' ? value : NaN;
  return Number.isFinite(n) ? n : fallback;
}

/**
 * Default on-canvas size (px) per node kind — used when creating a node and when a loaded model has
 * no explicit size. The shape values match each stencil's rendered footprint so existing diagrams
 * look unchanged; every kind is resizable from this starting point.
 */
export const DEFAULT_NODE_SIZE: Record<DfdKind, { width: number; height: number }> = {
  process: { width: 140, height: 132 },
  datastore: { width: 194, height: 81 },
  external: { width: 186, height: 86 },
  boundary: { width: 260, height: 180 },
};

/** Page-local display geometry only; never store the routing lanes in the model or edit history. */
export function flowLaneOffsets(edges: DfdEdge[]): Map<string, number> {
  const pairs = new Map<string, DfdEdge[]>();
  for (const edge of edges) {
    if (edge.source === edge.target) continue;
    const key = JSON.stringify(edge.source <= edge.target ? [edge.source, edge.target] : [edge.target, edge.source]);
    const group = pairs.get(key);
    if (group) group.push(edge); else pairs.set(key, [edge]);
  }
  const lanes = new Map<string, number>();
  for (const group of pairs.values()) {
    if (group.length < 2) continue;
    group.sort((left, right) => left.id < right.id ? -1 : left.id > right.id ? 1 : 0);
    const middle = (group.length - 1) / 2;
    const spacing = Math.min(36, 108 / middle);
    group.forEach((edge, index) => lanes.set(edge.id, (index - middle) * spacing * (edge.source <= edge.target ? 1 : -1)));
  }
  return lanes;
}

export function laneMidpoint(sourceX: number, sourceY: number, targetX: number, targetY: number, offset = 0) {
  const deltaX = targetX - sourceX, deltaY = targetY - sourceY;
  const length = Math.hypot(deltaX, deltaY);
  return { x: (sourceX + targetX) / 2 - (length ? deltaY / length : 0) * offset,
    y: (sourceY + targetY) / 2 + (length ? deltaX / length : 1) * offset };
}

type RoutePoint = { x: number; y: number };
export const MAX_WAYPOINTS = 64;

export function polylineMidpoint(vertices: RoutePoint[]): RoutePoint {
  const lengths = vertices.slice(1).map((point, index) => Math.hypot(point.x - vertices[index].x, point.y - vertices[index].y));
  let remaining = lengths.reduce((total, length) => total + length, 0) / 2;
  for (const [index, length] of lengths.entries()) {
    if (remaining <= length) {
      const from = vertices[index], to = vertices[index + 1], fraction = length ? remaining / length : 0;
      return { x: from.x + fraction * (to.x - from.x), y: from.y + fraction * (to.y - from.y) };
    }
    remaining -= length;
  }
  return vertices[0];
}

export function insertWaypoint(source: RoutePoint, target: RoutePoint, points: RoutePoint[], at?: RoutePoint): RoutePoint[] {
  if (points.length >= MAX_WAYPOINTS) return points;
  const vertices = [source, ...points, target];
  let best = Infinity, segment = 0;
  for (let index = 0; index < vertices.length - 1; index++) {
    const from = vertices[index], to = vertices[index + 1], dx = to.x - from.x, dy = to.y - from.y;
    const squared = dx * dx + dy * dy;
    const fraction = at && squared ? Math.max(0, Math.min(1, ((at.x - from.x) * dx + (at.y - from.y) * dy) / squared)) : 0;
    const score = at ? (at.x - from.x - dx * fraction) ** 2 + (at.y - from.y - dy * fraction) ** 2 : -squared;
    if (score < best) { best = score; segment = index; }
  }
  const from = vertices[segment], to = vertices[segment + 1];
  const point = { x: Math.round(at?.x ?? (from.x + to.x) / 2), y: Math.round(at?.y ?? (from.y + to.y) / 2) };
  if ([from, to].some(end => Math.hypot(end.x - point.x, end.y - point.y) < 1)) return points;
  return [...points.slice(0, segment), point, ...points.slice(segment)];
}

/** React Flow graph -> canonical tmforge-json. */
export function toModel(nodes: DfdNode[], edges: DfdEdge[]): TmForgeModel {
  return {
    schema: 'tmforge-json',
    version: '0.1',
    elements: nodes.map((n) => {
      const kind = (n.type ?? 'process') as DfdKind;
      const size = DEFAULT_NODE_SIZE[kind];
      const el: TmForgeElement = {
        id: n.id,
        kind,
        name: n.data.label,
        x: Math.round(n.position.x),
        y: Math.round(n.position.y),
        width: Math.round(num(n.width ?? n.style?.width, size.width)),
        height: Math.round(num(n.height ?? n.style?.height, size.height)),
      };
      // Carry the stencil identity into the model as a custom property so the engine (and any
      // stencil-aware rule or report) sees it, and it round-trips through tmforge-json.
      const properties = { ...(n.data.properties ?? {}) };
      if (n.data.stencilType) {
        properties.StencilType = n.data.stencilType;
      }
      if (Object.keys(properties).length > 0) {
        el.properties = properties;
      }
      return el;
    }),
    flows: edges.map((e) => {
      const flow: TmForgeFlow = {
        id: e.id,
        source: e.source,
        target: e.target,
        name: typeof e.label === 'string' ? e.label : 'data flow',
      };
      const props = e.data?.properties;
      if (props && Object.keys(props).length > 0) {
        flow.properties = props;
      }
      const offset = e.data?.labelOffset;
      if (e.data?.labelOffsetOrigin !== 'preview' && offset && (offset.x !== 0 || offset.y !== 0)) {
        flow.labelOffset = { x: Math.round(offset.x), y: Math.round(offset.y) };
        if (e.data?.labelOffsetOrigin === 'tidy') flow.autoLabelOffset = true;
      }
      if (e.data?.labelAnchor !== undefined) flow.labelAnchor = e.data.labelAnchor;
      if (e.data?.bendOffset) flow.bendOffset = { ...e.data.bendOffset };
      if (e.data?.waypoints?.length) flow.waypoints = e.data.waypoints.map(point => ({ ...point }));
      // Persist the ports Tidy routed the flow through so the routing survives a reload.
      if (typeof e.sourceHandle === 'string') {
        flow.sourceHandle = e.sourceHandle;
      }
      if (typeof e.targetHandle === 'string') {
        flow.targetHandle = e.targetHandle;
      }
      return flow;
    }),
  };
}

export function scopeKey(id: string) {
  const unwrapped = (id.startsWith('{') && id.endsWith('}')) || (id.startsWith('(') && id.endsWith(')')) ? id.slice(1, -1) : id;
  return /^(?:[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i.test(unwrapped)
    ? unwrapped.replaceAll('-', '').toLowerCase() : id;
}

export async function analysisScope(objectIds: readonly string[], pageId?: string) {
  const scopes = new Map(objectIds.map(id => [scopeKey(id), id]));
  const inputs = objectIds.map(id => ({ id, namespace: 'tmforge-alias:' }));
  if (pageId) {
    scopes.set(scopeKey(pageId), pageId);
    inputs.push({ id: pageId, namespace: 'tmforge-page:' });
  }
  await Promise.all(inputs.map(async ({ id, namespace }) => {
    if (/^[0-9a-f]{32}$/.test(scopeKey(id))) return;
    const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(namespace + id)));
    bytes[7] = (bytes[7] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const guidByteOrder = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
    scopes.set(guidByteOrder.map(index => bytes[index].toString(16).padStart(2, '0')).join(''), id);
  }));
  return scopes;
}

export function reviewRegister(triage: ThreatTriage[], current: Threat[] = []) {
  const register = new Map<string, ThreatTriage & Partial<Threat>>(triage.map(entry => [entry.id, entry]));
  for (const entry of current) register.set(entry.id, { ...register.get(entry.id), ...entry });
  return [...register.values()];
}

export function threatTargets(threat: Pick<ThreatTriage, 'id' | 'manual' | 'elementIds'>) {
  const ids = threat.elementIds ?? [];
  const separator = threat.id.indexOf(':');
  return !threat.manual && !threat.id.toLowerCase().startsWith('manual:') && separator > 0
    ? [...ids, threat.id.slice(0, separator)] : ids;
}

export function analysisModelJson(model: TmForgeModel, documentJson: string): string {
  const hasLayout = (flow: TmForgeFlow) => flow.labelAnchor != null || flow.labelOffset || flow.bendOffset || flow.waypoints || flow.sourceHandle || flow.targetHandle;
  if (!model.flows.some(hasLayout) && !model.diagrams?.some(page => page.flows.some(hasLayout))) return documentJson;
  const withoutLayout = ({ labelOffset, autoLabelOffset, labelAnchor, bendOffset, waypoints, sourceHandle, targetHandle, ...semantic }: TmForgeFlow) => semantic;
  return JSON.stringify({ ...model, flows: model.flows.map(withoutLayout),
    diagrams: model.diagrams?.map(page => ({ ...page, flows: page.flows.map(withoutLayout) })) });
}

/** Canonical tmforge-json -> React Flow graph. */
export function fromModel(model: TmForgeModel): { nodes: DfdNode[]; edges: DfdEdge[] } {
  const nodes: DfdNode[] = model.elements.map((el) => {
    // StencilType is surfaced separately as node.data.stencilType; keep it out of the editable
    // custom-property list the Inspector shows (it is re-added on export by toModel).
    const properties = { ...(el.properties ?? {}) };
    const stencilType = properties.StencilType;
    delete properties.StencilType;
    const size = DEFAULT_NODE_SIZE[el.kind];
    const width = el.width ?? size.width;
    const height = el.height ?? size.height;
    return {
      id: el.id,
      type: el.kind,
      position: { x: el.x, y: el.y },
      data: { label: el.name, stencilType, properties },
      // Set the size top-level as well as in style so React Flow knows each node's dimensions on the
      // first render (before it measures the DOM); without this an edge can't resolve its handle
      // positions and stays unrendered until an interaction re-measures — e.g. on a reload restore.
      width,
      height,
      style: { width, height },
      zIndex: el.kind === 'boundary' ? 0 : 1,
    };
  });

  const edges: DfdEdge[] = model.flows.map((f) => {
    const edge: DfdEdge = {
      id: f.id,
      source: f.source,
      target: f.target,
      label: f.name,
      type: 'flow',
      markerEnd: { type: MarkerType.ArrowClosed },
      data: { properties: f.properties ?? {}, labelOffset: f.labelOffset, labelAnchor: f.labelAnchor ?? undefined,
        labelOffsetOrigin: f.labelOffset && f.autoLabelOffset === true ? 'tidy' : undefined,
        bendOffset: f.bendOffset ?? undefined, waypoints: f.waypoints?.length ? f.waypoints.map(point => ({ ...point })) : undefined },
    };
    // Only set the ports when the flow carries them (a Tidy-routed model); leaving the keys off an
    // unrouted flow lets React Flow place the line on its default port.
    if (f.sourceHandle) {
      edge.sourceHandle = f.sourceHandle;
    }
    if (f.targetHandle) {
      edge.targetHandle = f.targetHandle;
    }
    return edge;
  });

  return { nodes, edges };
}

/** A single editor page (diagram): a named React Flow graph. */
export interface PageGraph {
  id: string;
  name: string;
  preserveIdentity?: boolean;
  source?: Record<string, string>;
  nodes: DfdNode[];
  edges: DfdEdge[];
}

const DEFAULT_PAGE_NAME = 'Page 1';

/** Use the engine's TmForgeJsonFormat.DefaultPageId (N format) to keep finding IDs stable on rename. */
export function implicitPage(graph: Pick<PageGraph, 'nodes' | 'edges'> = { nodes: [], edges: [] }): PageGraph {
  return { ...graph, id: '7e3f1d52000040008000000000000001', name: DEFAULT_PAGE_NAME };
}

/**
 * Canonical model -> editor pages. A multi-page model (`diagrams`) yields one page per diagram,
 * preserving ids and names; a single-page model yields one page named "Page 1".
 */
export function pagesFromModel(model: TmForgeModel): PageGraph[] {
  if (model.diagrams && model.diagrams.length > 0) {
    return model.diagrams.map((d, i) => {
      const { nodes, edges } = fromModel({
        schema: 'tmforge-json',
        version: '0.1',
        elements: d.elements ?? [],
        flows: d.flows ?? [],
      });
      return { id: d.id || crypto.randomUUID(), name: d.name || `Page ${i + 1}`, preserveIdentity: true, source: d.source, nodes, edges };
    });
  }
  return [implicitPage(fromModel(model))];
}

/**
 * Editor pages -> canonical model. Mirrors the engine's `TmForgeJsonFormat`: the top-level
 * `elements`/`flows` carry the first page for single-page readers, and `diagrams` is emitted only
 * when there is more than one page or a lone page has an explicit identity or name. Author-owned
 * metadata, threats and the analysis selection are attached when present.
 */
export function modelFromPages(
  pages: PageGraph[],
  analysis?: TmForgeAnalysis,
  threats?: TmForgeModel['threats'],
  metadata?: TmForgeModel['metadata'],
  notes?: TmForgeModel['notes'],
  workflowGuide?: TmForgeModel['workflowGuide'],
): TmForgeModel {
  const perPage = pages.map((p) => ({ page: p, graph: toModel(p.nodes, p.edges) }));
  const first = perPage[0]?.graph;
  const model: TmForgeModel = {
    schema: 'tmforge-json',
    version: '0.1',
    elements: first?.elements ?? [],
    flows: first?.flows ?? [],
  };
  const firstPage = pages[0];
  if (firstPage && (pages.length > 1 || firstPage.preserveIdentity || firstPage.name !== DEFAULT_PAGE_NAME)) {
    model.diagrams = perPage.map(({ page, graph }) => ({
      id: page.id,
      name: page.name,
      ...(page.source ? { source: page.source } : {}),
      elements: graph.elements,
      flows: graph.flows,
    }));
  }
  if (analysis) {
    model.analysis = analysis;
  }
  if (threats?.length) {
    model.threats = threats;
  }
  if (metadata) {
    model.metadata = metadata;
  }
  if (notes) {
    model.notes = notes;
  }
  if (workflowGuide) model.workflowGuide = workflowGuide;
  return model;
}

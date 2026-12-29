import { describe, it, expect } from 'vitest';
import { bindWorkflowPaths, buildOutline, buildReviewIndex, compactWorkflowGuide, compareNatural, componentConnections, nextWorkflowFlows, NO_BOUNDARY_GROUP, readWorkflowLedger, resolveEmbeddedPaths, resolveReviewPaths, updateWorkflowGuide, zoneTree } from './outline';
import { atLevel, projectDetail, setZoneLevel } from './detail';
import { buildLens } from './lens';
import { routeBounds, routeScene } from './Walkthrough';
import type { DfdEdge, DfdKind, DfdNode } from './types';

function node(id: string, type: DfdKind, label: string, x: number, y: number, w: number, h: number, properties?: Record<string, string>): DfdNode {
  return {
    id,
    type,
    position: { x, y },
    width: w,
    height: h,
    data: properties ? { label, properties } : { label },
  };
}

function edge(id: string, source: string, target: string, label: string): DfdEdge {
  return { id, source, target, label, type: 'flow', data: {} };
}

/**
 * Two stacked boundaries with one component each, plus one component outside both — the shape of an
 * imported model where the boundaries carry the review order and the geometry does not.
 */
function sampleNodes(): DfdNode[] {
  return [
    node('tb2', 'boundary', 'TB2: Cluster', 0, 300, 400, 200),
    node('tb1', 'boundary', 'TB1: Azure control plane', 0, 0, 400, 200),
    node('p1', 'process', 'P1: API server', 40, 340, 100, 60),
    node('x1', 'external', 'X1: Resource Manager', 40, 40, 100, 60),
    node('ds1', 'datastore', 'DS1: Secret', 600, 40, 100, 60),
  ];
}

describe('diagram detail', () => {
  const nodes = [...sampleNodes(), node('parent', 'boundary', 'Platform', -30, -70, 500, 610),
    node('p2', 'process', 'Worker', 190, 340, 100, 60, { ServiceGroup: 'Work' })];
  nodes[2].data.properties = { ServiceGroup: 'Work' };
  nodes[3].data.properties = { ServiceGroup: 'Work' };
  const edges = [edge('send', 'x1', 'p1', 'Send'), edge('reply', 'p2', 'x1', 'Reply'),
    edge('invoke', 'p1', 'p2', 'Invoke'), edge('save', 'p2', 'ds1', 'Save')];
  const { groups } = buildOutline(nodes, edges);

  it('keeps trust crossings tied to the authored flows when services bundle both directions', () => {
    const before = JSON.stringify({ nodes, edges });
    const outline = buildOutline(nodes, edges);
    const projection = projectDetail(nodes, edges, groups, atLevel('Services'));
    const trust = buildLens('Trust', { nodes, edges, outline, projection });
    expect(trust.entries.map(item => item.id)).toEqual(['send', 'reply', 'save']);
    expect(trust.entries[0].detail).toContain('TB2: Cluster');
    expect(trust.entries[0].detail).not.toContain('Platform');
    expect(trust.entries[2].detail).toContain('Platform');
    expect(trust.edges.get('send')?.count).toBe(2);
    expect(trust.edges.has('invoke')).toBe(false);
    expect(JSON.stringify({ nodes, edges })).toBe(before);
  });

  it('filters original property values before grouping and never treats missing values as explicit negatives', () => {
    const input = structuredClone({ nodes, edges });
    Object.assign(input.nodes[2].data.properties!, { RunningAs: 'Service Account', Isolation: 'None' });
    Object.assign(input.nodes[6].data.properties!, { AuthenticationScheme: ' Unknown ', SanitizesInput: 'Yes' });
    input.edges[0].data = { properties: { Identity: 'Gateway', TokenScope: 'orders', DataType: 'Account Data', Cached: 'Unknown', Protocol: 'HTTPS' } };
    input.edges[1].data = { properties: { DataType: 'Unknown', Algorithm: 'Unknown' } };
    input.edges[2].data = { properties: { Cached: 'No' } };
    const graph = { ...input, outline: buildOutline(input.nodes, input.edges), projection: projectDetail(input.nodes, input.edges, groups, atLevel('Services')) };
    const card = [...graph.projection.cards.keys()][0];
    expect(buildLens('Architecture', graph).entries).toEqual([]);
    const identity = buildLens('Identity', graph);
    expect(identity.nodes.get(card)).toMatchObject({ status: 'Mixed', count: 3 });
    expect(identity.entries.find(item => item.id === 'send')?.detail).toContain('TokenScope: orders');
    const data = buildLens('Data', graph);
    expect(data.edges.get('send')).toMatchObject({ status: 'Mixed', count: 2 });
    expect(data.nodes.get('ds1')?.status).toBe('Storage');
    expect(data.nodes.get(card)?.status).toBe('Not recorded');
    expect(buildLens('Data', graph, 'Classified').edges.get('send')).toMatchObject({ count: 1, status: 'Classified' });
    const protection = buildLens('Protection', graph, 'Explicit absence');
    expect(protection.entries.map(item => item.id)).toEqual(['p1']);
    expect(protection.counts.get('Unknown')).toBe(1);
    expect(protection.nodes.get(card)?.description).toContain('Isolation: None');
    expect(protection.edges.size).toBe(0);
  });

  it('uses direct ledger citations, not workflow membership or review text, for evidence', () => {
    const input = structuredClone({ nodes, edges });
    input.nodes[2].data.properties = { Alias: 'P1' };
    input.edges[0].data = { properties: { Alias: 'F1' } };
    input.edges[1].data = { properties: { ReviewContext: 'Reviewed' } };
    const graph = { ...input, outline: buildOutline(input.nodes, input.edges) };
    const source = { id: 'E2', type: 'source', reference: 'orders.ts' };
    const citations = { elements: new Map([['P1', [{ id: 'E1', type: 'assumption' }]]]), flows: new Map([['F1', [source]]]), paths: [[source]] };
    expect(buildLens('Evidence', graph).entries).toHaveLength(0);
    const evidence = buildLens('Evidence', { ...graph, citations });
    expect(evidence.nodes.get('p1')?.status).toBe('Assumption only');
    expect(evidence.edges.get('send')?.description).toContain('E2: orders.ts');
    expect(evidence.edges.get('reply')?.status).toBe('No citation');
    expect(evidence.nodes.has('tb2')).toBe(false);
  });

  it('maps saved scopes without double counting one decision on a single folded card', () => {
    const graph = { nodes, edges, outline: buildOutline(nodes, edges), projection: projectDetail(nodes, edges, groups, atLevel('Services')) };
    const view = buildLens('Decisions', { ...graph, scopes: new Map([['scope', 'p1']]), decisions: [
      { id: 'scope:TM1001', state: 'Accepted', elementIds: ['p1', 'p2', 'invoke'], justification: 'Reviewed' },
      { id: 'manual:other', state: 'Open', elementIds: ['other-page'] },
      { id: 'manual:model', state: 'NeedsInvestigation' },
    ] });
    expect(view.entries.map(entry => entry.targets)).toEqual([['p1', 'p2', 'invoke'], []]);
    expect([...view.nodes.values()]).toMatchObject([{ count: 1, status: 'Accepted' }]);
    expect(view.entries[1].detail).toBe('Model-wide');
  });

  it('shows baseline-only removals without lighting up unrelated objects or other pages', () => {
    const graph = { nodes, edges, outline: buildOutline(nodes, edges), pageId: 'one' };
    const removed = { id: 'old', kind: 'removed' as const, section: 'structure' as const, title: 'Old flow',
      baselinePageId: 'one', baselineElementIds: ['p2'], proposedElementIds: [], properties: [] };
    const comparison = { success: true, findingsAvailable: false, unchangedFindings: 0, warnings: [], diagnostics: [], changes: [
      removed, { ...removed, id: 'other', baselinePageId: 'two' },
      { ...removed, id: 'new', title: 'Added Send', kind: 'added' as const, proposedElementIds: ['send'] },
    ] };
    const changes = buildLens('Changes', { ...graph, comparison });
    expect(changes.entries.map(item => item.id)).toEqual(['old', 'new']);
    expect(changes.nodes.size).toBe(0);
    expect(changes.edges.get('send')?.status).toBe('Added');
    expect(buildLens('Changes', { ...graph, comparison: { ...comparison, success: false } }).entries).toHaveLength(0);
  });

  it('explores shortest directed hops without conflating neighbors and individual incident flows', () => {
    const links = [...edges, edge('retry', 'p1', 'p2', 'Retry'), edge('missing', 'p1', 'unknown', 'Missing')];
    const direct = componentConnections(groups, links, 'p1', 'out', 1);
    expect([...direct.distance]).toEqual([['p1', 0], ['p2', 1]]);
    expect([...direct.traversed]).toEqual(['invoke', 'retry']);
    expect(direct.incoming).toEqual([edges[0]]);
    expect(direct.outgoing).toEqual([edges[2], links[4]]);
    const upstream = componentConnections(groups, links, 'p1', 'in', Infinity);
    expect([...upstream.distance]).toEqual([['p1', 0], ['x1', 1], ['p2', 2]]);
    const both = componentConnections(groups, links, 'p1', 'both', 2);
    expect([...both.distance]).toEqual([['p1', 0], ['x1', 1], ['p2', 1], ['ds1', 2]]);
    expect(both.incoming).toEqual(direct.incoming);
    expect(both.outgoing).toEqual(direct.outgoing);
    expect(both.components.get('ds1')?.group.id).toBe('');
    expect(both.components.get('x1')?.group.parentId).toBe('parent');
  });

  it('lights every equally short connection to a peer without lighting a cycle or changing the neighborhood', () => {
    const links = [...edges, edge('alternate', 'x1', 'ds1', 'Alternate'), edge('retry', 'p1', 'p2', 'Retry')];
    const reach = componentConnections(groups, links, 'p1', 'both', Infinity);
    const trail = reach.traceTo('ds1')!;
    expect(trail.traversed).toEqual(new Set(['send', 'alternate', 'invoke', 'retry', 'save']));
    expect(trail.distance.get('ds1')).toBe(2);
    expect(trail.distance.get('p1')).toBe(0);
    expect(reach.traceTo('p2')?.traversed).toEqual(new Set(['invoke', 'retry']));
    expect(reach.traceTo('p1')).toBeUndefined();
    expect(reach.traceTo('other')).toBeUndefined();
    expect(reach.traversed.size).toBe(links.length);
    expect(componentConnections(groups, links, 'p1', 'in', 2).traceTo('p2')?.traversed).toEqual(new Set(['send', 'reply']));
  });

  it('uses stable distinct colors independent of the outline order and honors palette overrides', () => {
    const sorted = buildOutline([...nodes].reverse(), [], 'name').groups;
    expect(groups.map(group => group.color)).toEqual(groups.map(group => sorted.find(other => other.id === group.id)?.color));
    expect(new Set(groups.filter(group => group.id).map(group => group.color)).size).toBe(3);
    const custom = nodes.map(item => item.id === 'tb2' ? { ...item, data: { ...item.data, properties: { BoundaryColor: 'teal' } } } : item);
    expect(buildOutline(custom, []).groups[0].color).toBe('teal');
    const tinted = nodes.map(item => item.id === 'parent' ? { ...item, data: { ...item.data, properties: { BoundaryColor: 'rose' } } } : item);
    expect(buildOutline(tinted, edges).groups.slice(0, 2)).toEqual(groups.slice(0, 2));
  });

  it('summarizes only within a zone, keeps both directions and reveals the selected step without mutating the graph', () => {
    const before = JSON.stringify({ nodes, edges });
    const detail = atLevel('Services');
    const view = projectDetail(nodes, edges, groups, detail);
    expect([...view.cards.values()].map(summary => summary.members.map(member => member.id))).toEqual([['p1', 'p2']]);
    expect(view.members.get('send')?.map(flow => flow.id)).toEqual(['send', 'reply']);
    expect(view.directions.get('send')).toEqual({ id: 'send', reverse: false });
    expect(view.directions.get('reply')).toEqual({ id: 'send', reverse: true });
    expect(view.directions.has('invoke')).toBe(false);
    expect(view.edges.find(flow => flow.id === 'send')?.markerStart).toBeDefined();
    expect(view.edges.map(flow => flow.id)).toEqual(['send', 'save']);
    const step = projectDetail(nodes, edges, groups, detail, new Set(['p1']));
    expect(step.cards.size).toBe(0);
    expect(step.edges.map(flow => flow.id)).toContain('invoke');
    expect(JSON.stringify({ nodes, edges })).toEqual(before);
  });

  it('frames authored bends and route corners outside the endpoints without including unrelated shapes', () => {
    const handoff = { ...edges[0], data: { waypoints: [{ x: -120, y: 250 }] } };
    const reply = { ...edges[1], data: { bendOffset: { x: 50, y: -200 } } };
    expect(routeBounds(nodes, [handoff, reply], [handoff, reply])).toEqual({ x: -120, y: -160, width: 460, height: 560 });
    expect(routeBounds(nodes, [handoff, reply], [handoff])).toEqual({ x: -120, y: 40, width: 260, height: 360 });
  });

  it('focuses on declared edges, including only their participants and enclosing trust zones', () => {
    const graph = buildOutline(nodes, edges);
    const scene = routeScene(nodes, edges, graph, new Set(['p1', 'p2']), [edges[2], edges[2]]);
    expect(scene.nodes.map(item => item.id).sort()).toEqual(['p1', 'p2', 'parent', 'tb2']);
    expect(scene.edges).toEqual([edges[2]]);
    expect(zoneTree(scene.outline.groups)[0].count).toBe(2);
    expect(graph.groups).toHaveLength(4);
  });

  it.each([false, true])('routes a revealed handoff outside an intervening card (portrait: %s)', portrait => {
    const components = ['sender', 'unrelated', 'receiver'].map((id, index) => node(id, 'process', id, 250 * index, 0, 130, 100));
    const link = edge('skip', 'sender', 'receiver', 'Direct call');
    const view = projectDetail(components, [link], buildOutline(components, [link]).groups, atLevel('Services'),
      new Set(['sender', 'receiver']), portrait);
    const middle = view.nodes.find(item => item.id === 'unrelated')!;
    const points = view.edges[0].data?.waypoints;
    expect(points).toHaveLength(2);
    for (const point of points!) expect(portrait ? point.x : point.y).toBeLessThan(portrait ? middle.position.x : middle.position.y);
    expect(link.data?.waypoints).toBeUndefined();
  });

  it('keeps child zones separate until a parent is explicitly reduced to one card', () => {
    const parent = zoneTree(groups).find(group => group.id === 'parent')!;
    expect(parent.count).toBe(3);
    const zones = projectDetail(nodes, edges, groups, atLevel('Zones'));
    expect(zones.nodes.find(item => item.id === 'parent')?.className).toContain('outer-boundary');
    expect([...zones.cards.values()].map(summary => summary.name)).toEqual(['TB2: Cluster']);
    const collapsed = setZoneLevel(atLevel('Components'), parent, 'One card');
    const view = projectDetail(nodes, edges, groups, collapsed);
    expect([...view.cards.values()].map(summary => summary.members.length)).toEqual([3]);
    expect(view.nodes).toHaveLength(2);
    expect(view.edges.map(flow => flow.id)).toEqual(['save']);
    const decision = buildLens('Decisions', { nodes, edges, outline: buildOutline(nodes, edges), projection: view,
      decisions: [{ id: 'manual:child', state: 'Accepted', elementIds: ['tb2'] }] });
    expect(decision.nodes.get([...view.cards.keys()][0])?.status).toBe('Accepted');
    const focused = projectDetail(nodes, edges, groups, collapsed, new Set(['tb2']));
    expect(focused.nodes.map(item => item.id)).toEqual(expect.arrayContaining(['parent', 'tb2']));
    expect(projectDetail(nodes, edges, groups, collapsed).nodes).toHaveLength(2);
    expect(setZoneLevel(collapsed, parent, 'Components')).toEqual(atLevel('Components'));
  });
});

describe('workflow navigation', () => {
  it('offers connected original flows, including parallel and repeated steps, for visual authoring', () => {
    const nodes = sampleNodes();
    const edges = [edge('submit', 'x1', 'p1', 'Submit'), edge('reply', 'p1', 'x1', 'Reply'),
      edge('store', 'p1', 'ds1', 'Record'), edge('retry', 'p1', 'ds1', 'Retry')];
    const page = [...edges, edge('missing', 'p1', 'unknown', 'Missing'), edge('zone', 'tb1', 'p1', 'Zone')];
    expect(nextWorkflowFlows(nodes, page)).toEqual(edges);
    expect(nextWorkflowFlows(nodes, page, 'submit')).toEqual(edges.slice(1));
    expect(nextWorkflowFlows(nodes, page, 'reply')).toEqual([edges[0]]);
    expect(nextWorkflowFlows(nodes, page, 'removed')).toEqual([]);
    const { flows } = buildReviewIndex([{ id: 'one', name: 'Site', nodes, edges }]);
    const ids = ['submit', 'reply', 'submit', 'store'];
    const guide = bindWorkflowPaths([{ name: 'Order', flowIds: ids }], flows);
    expect(resolveEmbeddedPaths(guide, flows)[0].steps.map(step => step.id)).toEqual(ids);
  });

  it('saves named alternatives by alias and retargets or removes links without changing the original paths', () => {
    const send = edge('submit', 'x1', 'p1', 'Submit');
    send.data = { properties: { Alias: 'F17' } };
    const { flows } = buildReviewIndex([{ id: 'one', name: 'Site', nodes: sampleNodes(),
      edges: [send, edge('record', 'p1', 'ds1', 'Record'), edge('reply', 'p1', 'x1', 'Reply')] }]);
    const first = updateWorkflowGuide([], flows, { name: ' Main ', flowIds: ['submit', 'record'], links: [] });
    expect(first.paths?.[0]).toEqual({ name: 'Main', flowIds: ['F17', 'record'] });
    const base = resolveEmbeddedPaths(first, flows);
    const branch = { name: 'Retry', flowIds: ['submit', 'reply'], relatedFrom: 0, links: [] };
    const guide = updateWorkflowGuide(base, flows, branch);
    expect(base[0].links).toEqual([]);
    const paths = resolveEmbeddedPaths(guide, flows);
    expect(paths[0].links).toEqual([{ kind: 'related-view', path: 'Retry' }]);
    const renamed = updateWorkflowGuide(paths, flows, { index: 1, name: 'Repeat', flowIds: ['submit', 'reply'],
      links: [{ kind: 'continues-on', path: 'Main' }] });
    expect(renamed.paths?.[0].links?.[0].path).toBe('Repeat');
    expect(renamed.paths?.[1].links?.[0].path).toBe('Main');
    expect(updateWorkflowGuide(paths, flows, { remove: 1 })).toEqual(first);
    expect(updateWorkflowGuide(base, flows, { remove: 0 })).toEqual({ version: 1, paths: [], bindings: {} });
    expect(() => updateWorkflowGuide(base, flows, { ...branch, name: ' main ' })).toThrow(/already exists/);
    expect(() => updateWorkflowGuide(base, flows, { ...branch, name: '  ' })).toThrow(/name/);
    expect(() => updateWorkflowGuide(base, flows, { ...branch, flowIds: ['reply', 'record'] })).toThrow(/Disconnected/);
    expect(() => updateWorkflowGuide(base, [...flows, { ...flows[0], id: 'other' }], branch)).toThrow(/Ambiguous/);
  });

  it('binds only declared steps by stable identity and refuses a stale or disconnected ledger', () => {
    const nodes = sampleNodes();
    const edges = [edge('F96', 'p1', 'ds1', 'F3: Route'), edge('F2', 'x1', 'p1', 'F1: Submit')];
    const index = buildReviewIndex([{ id: 'one', name: 'Site', nodes, edges }]);
    const declared = { name: 'Create', flowIds: ['F2', 'F96'], evidenceIds: ['E001'] };
    const document = { schemaVersion: 1, evidence: [{ id: 'E001', type: 'source' }], pages: [{ id: 'PG1', name: 'Site' }], elements: nodes.map(item => ({ id: item.id, pageId: 'PG1' })),
      flows: [{ id: 'F96', name: 'Route', displayId: 'F3', sourceId: 'p1', targetId: 'ds1' }, { id: 'F2', name: 'Submit', displayId: 'F1', sourceId: 'x1', targetId: 'p1' }],
      workflowPaths: [declared] };
    const resolve = (data: unknown) => resolveReviewPaths(readWorkflowLedger(data), index.flows);
    expect(resolve(document)[0].steps.map(step => step.id)).toEqual(['F2', 'F96']);
    const embedded = compactWorkflowGuide(resolve(document));
    expect(resolveEmbeddedPaths(embedded, [...index.flows].reverse())).toEqual(resolve(document));
    expect(embedded.paths?.[0].flowIds).toEqual(['F2', 'F96']);
    expect(JSON.stringify(embedded)).not.toContain('evidence');
    expect(() => resolveEmbeddedPaths(embedded, index.flows.slice(1))).toThrow(/stale/);
    expect(() => resolveEmbeddedPaths(embedded, index.flows.map(flow => ({ ...flow, sourceRef: 'different' })))).toThrow(/stale/);
    expect(() => resolveEmbeddedPaths({ ...embedded, version: 2 }, index.flows)).toThrow(/version/);
    expect(resolve({ ...document, workflowPaths: [] })).toEqual([]);
    expect(() => resolve({ ...document, pages: [{ id: 'PG1', name: 'Other' }] })).toThrow(/does not match/);
    expect(() => resolve({ ...document, flows: [document.flows[0], document.flows[0]] })).toThrow(/inventories/);
    expect(() => resolve({ ...document, flows: [{ ...document.flows[0], targetId: 'x1' }, document.flows[1]] })).toThrow(/does not match/);
    expect(() => resolve({ ...document, workflowPaths: [{ ...declared, flowIds: ['F96', 'F2'] }] })).toThrow(/Disconnected/);
    expect(() => resolve({ ...document, workflowPaths: [{ ...declared, flowIds: ['F80'] }] })).toThrow(/missing flow/);
    expect(() => resolve({ ...document, workflowPaths: [{ ...declared, links: [{ kind: 'related-view', path: 'Unknown', evidenceIds: ['E001'] }] }] })).toThrow(/workflow link/);
    expect(() => resolve({ ...document, evidence: [{ id: 'E001', type: 'assumption' }] })).toThrow(/evidence/);
  });
  });

  describe('compareNatural', () => {
  it('compares digit runs as numbers, so F2 sorts before F10', () => {
    expect(compareNatural('F2: send', 'F10: send')).toBeLessThan(0);
    expect(['F10', 'F2', 'F1'].sort(compareNatural)).toEqual(['F1', 'F2', 'F10']);
  });

  it('compares text case-insensitively and treats a prefix as smaller', () => {
    expect(compareNatural('alpha', 'Beta')).toBeLessThan(0);
    expect(compareNatural('flow', 'flow 2')).toBeLessThan(0);
    expect(compareNatural('same', 'same')).toBe(0);
  });
});

describe('buildOutline — flows', () => {
  it('indexes native flow and endpoint aliases independently of display names and page order', () => {
    const nodes = sampleNodes();
    nodes[2].data.properties = { Alias: 'P4' };
    const flow = { ...edge('native-flow', 'p1', 'ds1', 'F1: Store'), data: { properties: { Alias: 'F96' } } };
    const index = buildReviewIndex([{ id: 'one', name: 'Intake', nodes: [], edges: [] }, { id: 'two', name: 'Delivery', nodes, edges: [flow] }]);
    expect(index.flows).toEqual([{ id: 'native-flow', name: 'F1: Store', alias: 'F96', pageId: 'two', pageName: 'Delivery',
      kind: 'flow', sourceRef: 'P4', targetRef: 'ds1', endpoints: 'P1: API server → DS1: Secret' }]);
    expect(index.items).toContain(index.flows[0]);
  });

  it('numbers every flow in the model order by default', () => {
    const flows = buildOutline(sampleNodes(), [edge('f2', 'p1', 'ds1', 'F2: read'), edge('f1', 'x1', 'p1', 'F1: create')]).flows;

    expect(flows.map((f) => [f.position, f.name])).toEqual([
      [1, 'F2: read'],
      [2, 'F1: create'],
    ]);
  });

  it('renumbers by name when asked, so a scattered diagram reads in order', () => {
    const edges = [edge('f10', 'p1', 'ds1', 'F10: read'), edge('f2', 'x1', 'p1', 'F2: create'), edge('f1', 'x1', 'p1', 'F1: open')];

    const flows = buildOutline(sampleNodes(), edges, 'name').flows;

    expect(flows.map((f) => f.name)).toEqual(['F1: open', 'F2: create', 'F10: read']);
    expect(flows.map((f) => f.position)).toEqual([1, 2, 3]);
  });

  it('names each flow\u2019s endpoints', () => {
    const [flow] = buildOutline(sampleNodes(), [edge('f1', 'x1', 'p1', 'F1: create')]).flows;

    expect(flow.source).toBe('X1: Resource Manager');
    expect(flow.target).toBe('P1: API server');
  });

  it('reports the trust boundaries a flow crosses, and none for a flow that stays inside one', () => {
    const nodes = [...sampleNodes(), node('p2', 'process', 'P2: controller', 200, 340, 100, 60)];
    const outline = buildOutline(nodes, [edge('f1', 'x1', 'p1', 'F1: create'), edge('f2', 'p1', 'p2', 'F2: reconcile')]);

    expect(outline.flows[0].crossings).toEqual(['TB2: Cluster', 'TB1: Azure control plane']);
    expect(outline.flows[1].crossings).toEqual([]);
  });

  it('falls back to a readable name for an unnamed flow', () => {
    const [flow] = buildOutline(sampleNodes(), [{ id: 'f1', source: 'x1', target: 'p1', type: 'flow', data: {} }]).flows;

    expect(flow.name).toBe('data flow');
  });
});

describe('buildOutline — objects', () => {
  it('nests strictly contained zones and excludes a shared ancestor from sibling crossings', () => {
    const nodes = [...sampleNodes(), node('parent', 'boundary', 'RP', -40, -40, 500, 600),
      node('declared', 'process', 'Worker', 800, 50, 100, 60, { Boundary: 'TB2: Cluster' })];
    const outline = buildOutline(nodes, [edge('call', 'x1', 'p1', 'Call'), edge('write', 'declared', 'ds1', 'Write')]);
    expect(outline.groups.map(group => group.parentId)).toEqual(['parent', 'parent', undefined, undefined]);
    expect(outline.flows[0].crossings).toEqual(['TB2: Cluster', 'TB1: Azure control plane']);
    expect(outline.flows[1].crossings).toEqual(['TB2: Cluster', 'RP']);
  });

  it('uses declared parents across multiple levels and ignores circular parent links', () => {
    const nodes = sampleNodes();
    nodes[0].data.properties = { Boundary: 'tb1' };
    nodes[1].data.properties = { Boundary: 'root' };
    nodes.push(node('root', 'boundary', 'Parent', 900, 0, 300, 200));
    const flows = [edge('write', 'p1', 'ds1', 'Write')];
    expect(buildOutline(nodes, flows).flows[0].crossings).toEqual(['TB2: Cluster', 'TB1: Azure control plane', 'Parent']);
    nodes[1].data.properties.Boundary = 'tb2';
    expect(buildOutline(nodes, flows).groups.every(group => !group.parentId)).toBe(true);
  });

  it('groups each object under the boundary it sits in, and the rest outside', () => {
    const outline = buildOutline(sampleNodes(), []);

    expect(outline.groups.map((g) => [g.name, g.objects.map((o) => o.id)])).toEqual([
      ['TB2: Cluster', ['p1']],
      ['TB1: Azure control plane', ['x1']],
      [NO_BOUNDARY_GROUP, ['ds1']],
    ]);
  });

  it('orders the boundaries and their objects by name when asked', () => {
    const nodes = [...sampleNodes(), node('a1', 'external', 'A1: operator', 200, 40, 100, 60)];

    const outline = buildOutline(nodes, [], 'name');

    expect(outline.groups.map((g) => g.name)).toEqual(['TB1: Azure control plane', 'TB2: Cluster', NO_BOUNDARY_GROUP]);
    expect(outline.groups[0].objects.map((o) => o.id)).toEqual(['a1', 'x1']);
  });

  it('honours an authored Boundary property over the geometry', () => {
    const nodes = sampleNodes();
    nodes.push(node('p9', 'process', 'P9: agent', 600, 600, 100, 60, { Boundary: 'TB1: Azure control plane' }));

    const outline = buildOutline(nodes, []);

    expect(outline.groups.find((g) => g.id === 'tb1')?.objects.map((o) => o.id)).toEqual(['x1', 'p9']);
  });

  it('lists a boundary that holds nothing, so no region is missing from the review', () => {
    const nodes = [...sampleNodes(), node('tb3', 'boundary', 'TB3: Tenant', 0, 900, 400, 200)];

    expect(buildOutline(nodes, []).groups.map((g) => g.id)).toContain('tb3');
  });

  it('counts the flows touching each object so an unconnected one stands out', () => {
    const outline = buildOutline(sampleNodes(), [edge('f1', 'x1', 'p1', 'F1: create'), edge('f2', 'p1', 'x1', 'F2: reply')]);
    const objects = outline.groups.flatMap((g) => g.objects);

    expect(objects.find((o) => o.id === 'p1')?.flowCount).toBe(2);
    expect(objects.find((o) => o.id === 'ds1')?.flowCount).toBe(0);
  });
});

import { describe, it, expect } from 'vitest';
import { tidyLabels } from './autosize';
import { analysisModelJson, toModel, fromModel, pagesFromModel, modelFromPages } from './mapping';
import type { DfdEdge, DfdNode } from './types';

const nodes: DfdNode[] = [
  { id: 'n1', type: 'process', position: { x: 10, y: 20 }, data: { label: 'API', properties: { AuthenticationScheme: 'OAuth' } } },
  { id: 'n2', type: 'external', position: { x: 200, y: 20 }, data: { label: 'User', properties: {} } },
];

const edges: DfdEdge[] = [
  { id: 'f1', source: 'n1', target: 'n2', label: 'request', data: { properties: { Protocol: 'HTTPS', Port: '443', Algorithm: 'AES-GCM' } } },
];

describe('mapping — property round-trip (inspector edits reach the engine)', () => {
  it('toModel carries every flow property into the canonical model', () => {
    const model = toModel(nodes, edges);
    expect(model.flows[0].properties).toEqual({ Protocol: 'HTTPS', Port: '443', Algorithm: 'AES-GCM' });
    expect(model.elements[0].properties).toMatchObject({ AuthenticationScheme: 'OAuth' });
  });

  it('fromModel restores flow and element properties onto the graph', () => {
    const { nodes: rn, edges: re } = fromModel(toModel(nodes, edges));
    expect(re[0].data?.properties).toEqual({ Protocol: 'HTTPS', Port: '443', Algorithm: 'AES-GCM' });
    expect(rn[0].data.properties).toMatchObject({ AuthenticationScheme: 'OAuth' });
  });

  it('survives a full pages round-trip', () => {
    const page = { id: 'p1', name: 'Page 1', nodes, edges };
    const model = modelFromPages([page]);
    const pages = pagesFromModel(model);
    expect(pages).toHaveLength(1);
    expect(pages[0].edges[0].data?.properties).toEqual({ Protocol: 'HTTPS', Port: '443', Algorithm: 'AES-GCM' });
  });

  it('preserves an explicitly identified single page and its imported evidence', () => {
    const graph = toModel(nodes, edges);
    const model = {
      ...graph,
      metadata: { owner: 'Reviewer', threatModelName: 'Imported model' },
      diagrams: [{ id: 'imported-page', name: 'Requests', source: { format: 'threat-dragon', id: '3', modelType: 'STRIDE' }, elements: graph.elements, flows: graph.flows }],
      threats: [{ id: 'manual:threat-dragon.original', state: 'Accepted' as const, source: { format: 'threat-dragon', id: 'original' } }],
    };

    const restored = modelFromPages(pagesFromModel(model), undefined, model.threats, model.metadata);

    expect(restored.diagrams?.[0]).toMatchObject({ id: 'imported-page', name: 'Requests' });
    expect(restored.diagrams?.[0].source).toEqual(model.diagrams[0].source);
    expect(restored.threats).toEqual(model.threats);
    expect(restored.metadata).toEqual(model.metadata);
    expect(modelFromPages(pagesFromModel(graph)).diagrams).toBeUndefined();
  });

  it('preserves model-wide notes and distinguishes clearing notes from an older model', () => {
    const pages = [{ id: 'p1', name: 'Context', nodes, edges }, { id: 'p2', name: 'Detail', nodes: [], edges: [] }];
    const notes = [{ id: 7, message: 'Scope\nEvidence', date: '2026-09-30T12:00:00.1234567Z', addedBy: 'Reviewer' }];
    const model = modelFromPages(pages, undefined, undefined, undefined, notes);

    expect(model.notes).toEqual(notes);
    expect(model.diagrams).toHaveLength(2);
    expect(modelFromPages(pages, undefined, undefined, undefined, []).notes).toEqual([]);
    expect(modelFromPages(pages)).not.toHaveProperty('notes');
  });

  it('omits the properties key entirely for an element with no custom properties', () => {
    const model = toModel(nodes, edges);
    // n2 (User) had an empty properties bag — it should not serialize a properties object.
    expect(model.elements[1].properties).toBeUndefined();
  });

  it('does not serialize a transient import label offset', () => {
    const automatic: DfdEdge = {
      ...edges[0],
      data: { ...edges[0].data, labelOffset: { x: 0, y: 24 }, labelOffsetOrigin: 'preview' },
    };

    expect(toModel(nodes, [automatic]).flows[0].labelOffset).toBeUndefined();
  });

  it('retains explicit Tidy label placement on reopen and can tidy it again after an obstacle moves', () => {
    const row = ['n1', 'obstacle', 'n2'].map((id, index) => ({ ...nodes[0], id, position: { x: index * 200, y: 0 }, width: 100, height: 60 }));
    const preview = tidyLabels(row, edges, 'preview');
    expect(toModel(row, preview.edges).flows[0]).not.toHaveProperty('labelOffset');
    const tidied = tidyLabels(row, preview.edges);
    const offset = tidied.edges[0].data?.labelOffset;
    expect(offset).toBeDefined();
    expect(offset).not.toEqual({ x: 0, y: 0 });

    expect(offset).toEqual(preview.edges[0].data?.labelOffset);
    const saved = toModel(tidied.nodes, tidied.edges);
    expect(saved.flows[0].autoLabelOffset).toBe(true);
    expect(analysisModelJson(saved, JSON.stringify(saved))).toBe(JSON.stringify(toModel(row, edges)));
    const reopened = fromModel(JSON.parse(JSON.stringify(saved)));
    expect(reopened.edges[0].data?.labelOffset).toEqual(offset);
    const clear = reopened.nodes.filter(node => node.id !== 'obstacle');
    expect(tidyLabels(clear, reopened.edges, 'preview').edges[0].data?.labelOffset).toEqual(offset);
    expect(tidyLabels(clear, reopened.edges).edges[0].data?.labelOffset).toBeUndefined();
  });

  it.each([0, 0.275, 1])('round-trips an independent leader attachment at %s', labelAnchor => {
    const original = toModel(nodes, edges);
    expect(original.flows[0]).not.toHaveProperty('labelAnchor');
    const flow = { ...original.flows[0], labelOffset: { x: 14, y: -38 }, labelAnchor };
    const restored = fromModel({ ...original, flows: [flow] });
    expect(restored.edges[0].data?.labelAnchor).toBe(labelAnchor);
    expect(toModel(restored.nodes, restored.edges).flows[0]).toEqual(flow);
  });

  it('treats a null wire attachment as automatic, not the source endpoint', () => {
    const model = toModel(nodes, edges);
    model.flows[0].labelAnchor = null;
    const graph = fromModel(model);
    expect(graph.edges[0].data?.labelAnchor).toBeUndefined();
    expect(toModel(graph.nodes, graph.edges).flows[0]).not.toHaveProperty('labelAnchor');
  });

  it.each([{ x: -25, y: 84 }, { x: 0, y: 0 }])('keeps the authored bend separate from labels, endpoints and analysis', bendOffset => {
    const model = toModel(nodes, edges);
    const semantic = JSON.stringify(model);
    const flow = { ...model.flows[0], bendOffset, labelOffset: { x: 7, y: -19 }, labelAnchor: 0.2 };
    const graph = fromModel({ ...model, flows: [flow] });
    const saved = toModel(graph.nodes, graph.edges);
    expect(saved.flows[0]).toEqual(flow);
    expect(analysisModelJson(saved, JSON.stringify(saved))).toBe(semantic);
    delete graph.edges[0].data!.bendOffset;
    expect(toModel(graph.nodes, graph.edges).flows[0]).not.toHaveProperty('bendOffset');
  });

  it('ignores only flow layout when deciding if analysis is current, including on another page', () => {
    const model = modelFromPages([{ id: 'overview', name: 'Overview', nodes: [], edges: [] }, { id: 'detail', name: 'Detail', nodes, edges }]);
    const baseline = JSON.stringify(model);
    const flow = model.diagrams![1].flows[0];
    Object.assign(flow, { labelAnchor: 0, labelOffset: { x: 14, y: -38 }, sourceHandle: 'r', waypoints: [{ x: 17, y: -12 }, { x: 80, y: 45 }] });
    expect(modelFromPages(pagesFromModel(model)).diagrams![1].flows[0].waypoints).toEqual(flow.waypoints);
    expect(analysisModelJson(model, JSON.stringify(model))).toBe(baseline);
    flow.properties!.labelAnchor = 'custom evidence';
    expect(analysisModelJson(model, JSON.stringify(model))).not.toBe(baseline);
    delete flow.properties!.labelAnchor;
    model.diagrams![1].elements[0].x += 10;
    expect(analysisModelJson(model, JSON.stringify(model))).not.toBe(baseline);
  });
});

describe('mapping — routed ports round-trip (Tidy layout survives a reload)', () => {
  const routed: DfdEdge[] = [
    { id: 'f1', source: 'n1', target: 'n2', label: 'request', sourceHandle: 'r', targetHandle: 'l', data: { properties: {} } },
  ];

  it('toModel persists the source/target ports on the flow', () => {
    const model = toModel(nodes, routed);
    expect(model.flows[0].sourceHandle).toBe('r');
    expect(model.flows[0].targetHandle).toBe('l');
  });

  it('fromModel restores the ports onto the edge', () => {
    const { edges: re } = fromModel(toModel(nodes, routed));
    expect(re[0].sourceHandle).toBe('r');
    expect(re[0].targetHandle).toBe('l');
  });

  it('omits the port keys for an unrouted flow', () => {
    const model = toModel(nodes, edges);
    expect(model.flows[0].sourceHandle).toBeUndefined();
    expect(model.flows[0].targetHandle).toBeUndefined();
  });
});

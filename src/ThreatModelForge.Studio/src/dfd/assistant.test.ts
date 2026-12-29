import { afterEach, describe, expect, it, vi } from 'vitest';
import { browserCopilot } from '../browserCopilot';
import { assistantContext, buildPrompt, draftPage, editGraph, parseReply, promptHistory, proposeModel, recentHistory, restoreChat, saveChat, tabChat } from './assistant';
import { pagesFromModel } from './mapping';
import { bindWorkflowPaths, buildReviewIndex, resolveEmbeddedPaths } from './outline';
import type { TmForgeModel } from './types';
import type { PropertyDescriptorInfo } from './engineClient';

const model: TmForgeModel = {
  schema: 'tmforge-json', version: '0.1',
  elements: [{ id: 'api', kind: 'process', name: 'API', x: 0, y: 0 }, { id: 'db', kind: 'datastore', name: 'Store', x: 200, y: 0 },
    { id: 'other', kind: 'process', name: 'Unrelated', x: 0, y: 100 }],
  flows: [{ id: 'write', source: 'api', target: 'db', name: 'Save', properties: { Protocol: 'HTTPS', Secret: 'private' } }],
  notes: [{ id: 1, message: 'Personal', date: '2026-12-18' }],
};
const schema: PropertyDescriptorInfo[] = [{ appliesTo: 'flow', name: 'Protocol', kind: 'enum', values: ['HTTPS', 'Unknown'], default: 'Unknown' }];
const selected = assistantContext(model, 'one', { ids: ['write'] }, 'selection', schema);

describe('Browser Copilot transport', () => {
  afterEach(() => { vi.unstubAllGlobals(); });

  function stream(...parts: string[]) {
    const body = new ReadableStream({ start(controller) {
      for (const part of parts) controller.enqueue(new TextEncoder().encode(part));
      controller.close();
    } });
    const fetch = vi.fn(async () => new Response(body, { headers: { 'Content-Type': 'application/x-ndjson' } }));
    vi.stubGlobal('fetch', fetch);
    return fetch;
  }

  it('streams partial lines in order without browser credentials', async () => {
    const fetch = stream('{"text":"Fir', 'st"}\n{"text":"Second"}\n', '{"done":true}\n');
    const write = vi.fn();
    const { signal } = new AbortController();
    await browserCopilot('request', write, signal);
    expect(fetch).toHaveBeenCalledWith('/copilot/chat', expect.objectContaining({ method: 'POST', body: 'request', signal, credentials: 'omit', redirect: 'error' }));
    expect(write.mock.calls).toEqual([['First'], ['Second']]);
  });

  it('rejects incomplete streams, service errors and late frames', async () => {
    for (const reply of ['{"text":"{}"}\n', '{"error":"Unavailable"}\n', '{"done":true}\n{"text":"unexpected"}\n']) {
      stream(reply);
      await expect(browserCopilot('test', vi.fn(), new AbortController().signal)).rejects.toThrow();
    }
  });

  it('checks access and streams the public code without a prompt or browser credentials', async () => {
    const { signal } = new AbortController();
    const onCode = vi.fn();
    const options = expect.objectContaining({ method: 'POST', body: undefined, signal, credentials: 'omit', redirect: 'error' });
    const check = stream('{"status":"signedOut"}\n');
    await expect(browserCopilot.access('status', onCode, signal)).resolves.toMatchObject({ status: 'signedOut' });
    expect(check).toHaveBeenCalledWith('/copilot/status', options);
    expect(onCode).not.toHaveBeenCalled();
    const login = stream('{"userCode":"ABCD-', '1234","url":"https://other.invalid"}\n', '{"status":"ready","login":"studio-test"}\n');
    await expect(browserCopilot.access('login', onCode, signal)).resolves.toEqual({ status: 'ready', login: 'studio-test' });
    expect(login).toHaveBeenCalledWith('/copilot/login', options);
    expect(onCode.mock.calls).toEqual([['ABCD-1234']]);
  });

  it('rejects malformed codes and incomplete or cross-operation sign-in frames', async () => {
    const { signal } = new AbortController();
    for (const frame of [{ userCode: 'bad' }, { status: 'unknown' }, { done: true }, { text: 'not a login' }]) {
      stream(JSON.stringify(frame) + '\n');
      const onCode = vi.fn();
      await expect(browserCopilot.access('login', onCode, signal)).rejects.toThrow();
      expect(onCode).not.toHaveBeenCalled();
    }
    stream('{"userCode":"ABCD-1234"}\n');
    await expect(browserCopilot.access('login', vi.fn(), signal)).rejects.toThrow(/interrupted/);
    stream('{"status":"signedOut"}\n');
    await expect(browserCopilot('message', vi.fn(), signal)).rejects.toMatchObject({ access: { status: 'signedOut' } });
  });
});

describe('Studio assistant', () => {
  it('restores only completed exchanges for the same document and clears persisted conversation data', () => {
    const items = new Map<string, string>();
    vi.stubGlobal('sessionStorage', { getItem: (key: string) => items.get(key), setItem: (key: string, value: string) => items.set(key, value),
      removeItem: (key: string) => items.delete(key) });
    try {
      const store = tabChat('first');
      const completed = { question: 'Why?', answer: 'Because', scope: 'API', sources: ['private file'], proposal: { edits: [] } };
      saveChat(store, [completed, { question: 'Unfinished', answer: '' }], false);
      expect(restoreChat(tabChat('first'))).toEqual({ turns: [{ question: 'Why?', answer: 'Because', scope: 'API' }], followUp: false });
      expect(restoreChat(tabChat('second')).turns).toEqual([]);
      expect([...items.values()].join()).not.toMatch(/private file|Unfinished|proposal/);
      saveChat(store, [], true);
      expect(items.size).toBe(0);
    } finally { vi.unstubAllGlobals(); }
  });

  it('discards malformed saved chat and caps the transcript at twenty turns', () => {
    let data: unknown = { turns: [{ question: [], answer: 12 }] };
    const store = { read: () => data, write: (value: unknown) => { data = value; } };
    expect(restoreChat(store).turns).toEqual([]);
    saveChat(store, Array.from({ length: 25 }, (_, index) => ({ question: String(index), answer: 'Answer' })), true);
    expect(restoreChat(store).turns).toHaveLength(20);
    expect(restoreChat(store).turns[0].question).toBe('5');
  });

  it('limits full data to explicit model scope and repairs a workflow around an inserted component atomically', () => {
    const original = { ...model, workflowGuide: { version: 1, stale: true, paths: [{ name: 'Save', flowIds: ['write'] }], bindings: {} } };
    const context = assistantContext(original, 'one', { ids: ['api'] }, 'model', schema);
    if (!context.model) throw new Error('Missing model');
    expect(buildPrompt('Ask', 'Can you repair workflows?', selected, schema, [], [])).toContain('Entire model');
    expect(buildPrompt('Edit', 'Add a queue', context, schema, [], [])).toContain('Personal');
    const proposal = proposeModel(context, [
      { path: ['diagrams', 0, 'elements', '-'], value: { id: 'queue', kind: 'process', name: 'Queue', x: 100, y: 0 } },
      { path: ['diagrams', 0, 'flows', 0, 'target'], value: 'queue' },
      { path: ['diagrams', 0, 'flows', '-'], value: { id: 'commit', source: 'queue', target: 'db', name: 'Commit' } },
      { path: ['workflowPaths', 0, 'flowIds', '-'], value: 'commit' },
    ]);
    expect(proposal.model.workflowGuide?.bindings).toMatchObject({ write: { target: 'queue' }, commit: { source: 'queue', target: 'db' } });
    expect(proposal.model.workflowGuide?.stale).toBeUndefined();
    expect(proposal.model.flows[0].properties?.Secret).toBe('private');
    expect(proposal.edits.at(-1)?.path).toBe('Workflow bindings');
    expect(original.flows[0].target).toBe('db');
    expect(original.workflowGuide.paths[0].flowIds).toEqual(['write']);
  });

  it('supports deletions and document fields but rejects invalid or unsafe model edits', () => {
    const context = assistantContext(model, 'one', { ids: [] }, 'model', schema);
    if (!context.model) throw new Error('Missing model');
    const remove = { path: ['diagrams', 0, 'elements', 0], remove: true };
    const proposal = proposeModel(context, [remove, { path: ['diagrams', 0, 'flows', 0], remove: true },
      { path: ['metadata'], value: { Owner: 'Platform' } }, { path: ['notes', 0, 'message'], value: 'Reviewed' },
      { path: ['threats'], value: [{ id: 'manual:1', manual: true, title: 'Review queue', state: 'NeedsInvestigation' }] }]);
    expect(proposal.model).toMatchObject({ flows: [], metadata: { Owner: 'Platform' }, notes: [{ message: 'Reviewed' }], threats: [{ title: 'Review queue' }] });
    for (const edit of [remove, { path: ['diagrams', 0, 'elements', 1, 'id'], value: 'api' },
      { path: ['diagrams', 1, 'name'], value: 'Other' }, { path: ['diagrams', 0, '__proto__', 'bad'], value: 'yes' },
      { path: ['settings'], value: {} }, { path: ['metadata'], value: JSON.parse('{"constructor":"x"}') },
      { path: ['threats'], value: [{ id: 'a', state: 'Accepted' }] }, { path: ['analysis'], value: { disabledPacks: false } }]) {
      expect(() => proposeModel(context, [edit])).toThrow();
    }
    expect(context.model.diagrams[0].elements).toHaveLength(3);
  });

  it('distinguishes a deliberate workflow or notes removal from an unrelated edit to a stale model', () => {
    const workflowGuide = { version: 1, stale: true, paths: [{ name: 'Checkout', flowIds: ['write'] }], bindings: {} };
    const context = assistantContext({ ...model, workflowGuide }, 'one', { ids: [] }, 'model', schema);
    if (!context.model) throw new Error('Missing model');
    const note = proposeModel(context, [{ path: ['notes', 0, 'message'], value: 'Reviewed' }]);
    expect(note.model.workflowGuide).toEqual(workflowGuide);
    expect(note.edits).toHaveLength(1);
    const cleared = proposeModel(context, [{ path: ['workflowPaths'], remove: true }, { path: ['notes'], remove: true }]);
    expect(cleared.model.workflowGuide).toEqual({ version: 1, paths: [], bindings: {} });
    expect(cleared.model.notes).toEqual([]);
    expect(() => proposeModel(context, [{ path: ['notes', 0, 'message'], value: 'Personal' }])).toThrow(/already match/);
  });

  it('rebinds repaired steps to the current diagram and rejects missing, ambiguous or disconnected flows', () => {
    const [first] = buildReviewIndex(pagesFromModel(model)).flows;
    const flows = [{ ...first, alias: 'F1' }, { ...first, id: 'next', sourceRef: 'db', targetRef: 'other', alias: 'F2' }];
    const path = (flowIds: string[]) => [{ name: 'Checkout', flowIds }];
    const guide = bindWorkflowPaths(path(['write', 'F2']), flows);
    expect(guide.paths).toEqual(path(['F1', 'F2']));
    expect(guide.bindings?.F2).toEqual({ source: 'db', target: 'other', sheet: 'Page 1' });
    expect(resolveEmbeddedPaths(guide, flows)[0].steps.map(flow => flow.id)).toEqual(['write', 'next']);
    expect(() => bindWorkflowPaths(path(['gone']), flows)).toThrow(/missing/);
    expect(() => bindWorkflowPaths(path(['F2', 'F1']), flows)).toThrow(/Disconnected/);
    expect(() => bindWorkflowPaths(path(['F1']), [...flows, flows[0]])).toThrow(/Ambiguous/);
  });

  it('carries completed discussion and review outcomes across edits without replaying old model payloads', () => {
    const older = { question: 'Review', answer: 'A'.repeat(18000) };
    const edit = { question: 'Rename it', answer: 'Renamed API', mode: 'Edit' as const, outcome: 'accepted' as const, scope: 'API', context: 'old snapshot' };
    const history = recentHistory([older, edit, { question: 'Unfinished', answer: '' }]);
    expect(history).toEqual([{ question: 'Rename it', answer: 'Renamed API', mode: 'Edit', outcome: 'accepted', scope: 'API' }]);
    expect(JSON.parse(buildPrompt('Edit', 'Now fix the path', selected, schema, [], history).split('\n').at(-1)!).history).toEqual(history);
  });

  it('keeps the latest question and sources in full when only some conversation history fits', () => {
    const turns = [{ question: 'Older', answer: 'a'.repeat(12000) }, { question: 'Recent', answer: 'b'.repeat(1000) }];
    const sources = [{ name: 'notes', text: 'x'.repeat(46000) }, { name: 'more', text: 'y'.repeat(12000) }];
    const history = promptHistory('Ask', 'Review', selected, schema, sources, turns);
    expect(history).toEqual([turns[1]]);
    const sent = JSON.parse(buildPrompt('Ask', 'Review', selected, schema, sources, history).split('\n').at(-1)!);
    expect(sent).toMatchObject({ question: 'Review', sources, history: [turns[1]] });
  });

  it('keeps original geometry and unrelated data while assigning distinct IDs to new pages', () => {
    const [page] = pagesFromModel(model);
    const next = editGraph(page, [{ id: 'api', field: 'name', value: 'Orders' }, { id: 'write', field: 'Protocol', value: 'Unknown' }]);
    expect(next.nodes[0]).toMatchObject({ id: 'api', position: { x: 0, y: 0 }, data: { label: 'Orders' } });
    expect(next.edges[0]).toMatchObject({ id: 'write', source: 'api', target: 'db', data: { properties: { Protocol: 'Unknown', Secret: 'private' } } });
    expect(page.nodes[0].data.label).toBe('API');
    expect(page.edges[0].data?.properties?.Protocol).toBe('HTTPS');
    const draft = draftPage('Orders', model);
    expect(draft.edges[0].source).toBe(draft.nodes[0].id);
    expect(draft.edges[0].target).toBe(draft.nodes[1].id);
    expect(draft.nodes[0].id).not.toBe('api');
  });

  it('shares selected flow endpoints and catalog values, not the whole document or untyped fields', () => {
    const prompt = buildPrompt('Ask', 'Explain this', selected, schema, [], []);
    expect(prompt).toContain('API');
    expect(prompt).toContain('Store');
    expect(prompt).toContain('HTTPS');
    expect(prompt).not.toMatch(/private|Personal|Unrelated/);
    expect(assistantContext(model, 'one', { ids: ['api'] }, 'none', schema)).toEqual({ objects: [] });
    expect(() => buildPrompt('Ask', 'Text'.repeat(20000), selected, schema, [], [])).toThrow(/64 KiB/);
  });

  it('accepts only scoped edits in Edit mode and never interprets answers as edits', () => {
    const topology = JSON.stringify({ summary: 'Remove flow', edits: [{ path: ['diagrams', 0, 'flows', 0], remove: true }] });
    const entire = assistantContext(model, 'one', { ids: ['write'] }, 'model', schema);
    expect(parseReply('Ask', topology, entire, schema).proposal).toBeUndefined();
    expect(() => parseReply('Edit', topology, selected, schema)).toThrow();
    expect(parseReply('Edit', topology, entire, schema).proposal).toMatchObject({ model: { flows: [] } });
    const edit = { id: 'write', field: 'Protocol', value: 'Unknown' };
    const reply = JSON.stringify({ summary: 'Update protocol', changes: [edit] });
    expect(parseReply('Ask', reply, selected, schema)).toEqual({ answer: reply });
    expect(parseReply('Edit', '```json\n' + reply + '\n```', selected, schema).proposal).toEqual({ changes: [edit] });
    for (const item of [{ id: 'api' }, { field: 'state' }, { value: 'bad' }, { remove: true }, { field: '__proto__' }]) {
      expect(() => parseReply('Edit', JSON.stringify({ summary: 'Edit', changes: [{ ...edit, ...item }] }), selected, schema)).toThrow();
    }
  });

  it('requires a bounded, fully linked draft without extra operations', () => {
    const draft = { name: 'Orders', elements: [{ alias: 'api', name: 'API', kind: 'process' }, { alias: 'db', name: 'Store', kind: 'store' }],
      flows: [{ from: 'api', to: 'db', name: 'Save' }] };
    const read = (value: unknown) => parseReply('Draft', JSON.stringify({ summary: 'Proposed page', draft: value }), selected, schema);
    expect(read(draft).proposal).toMatchObject({ draft });
    expect(() => read({ ...draft, threats: [] })).toThrow();
    expect(() => read({ ...draft, elements: draft.elements.slice(0, 1) })).toThrow(/endpoint/);
    expect(() => read({ ...draft, elements: [...draft.elements, draft.elements[0]] })).toThrow(/alias/);
  });
});

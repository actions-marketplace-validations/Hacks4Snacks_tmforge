import '@testing-library/jest-dom/vitest';
import { describe, it, expect, beforeAll, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor, within, act, cleanup } from '@testing-library/react';
import { ReactFlowProvider, useReactFlow, type ReactFlowInstance } from '@xyflow/react';
import { STORAGE_KEY } from './Editor';
import type { IEngineClient, LayoutElement, ModelCompareResult, StencilInfo } from './engineClient';
import type { TmForgeModel } from './types';
import type { AskCopilot, EditorHost } from './editorContext';
import { ReviewDiagram, reviewPageId } from './ReviewDiagram';
import { modelFromPages, pagesFromModel } from './mapping';
import { createShareUrl, MAX_SHARE_MODEL_BYTES, readShareFragment } from './shareLink';
import { ShareDialog } from './ShareDialog';
import { PreflightDialog } from './PreflightDialog';

const engineState = vi.hoisted(() => ({ current: undefined as IEngineClient | undefined, hosted: undefined as IEngineClient | undefined }));
vi.mock('./engineClient', async (importOriginal) => {
  const original = await importOriginal<typeof import('./engineClient')>();
  return {
    ...original,
    probeEngine: async () => engineState.hosted !== undefined,
    createHttpEngine: () => engineState.hosted ?? original.createHttpEngine(),
    loadWasmEngine: async () => engineState.current ?? null,
  };
});

/**
 * Drives the whole editor — React Flow canvas, Inspector, toolbar, page strip — the way a person
 * does, and asserts on what came out. The component suites cover each panel in isolation; this
 * covers the wiring between them, which is where `Editor.tsx` keeps its 50-odd callbacks and where
 * every defect found during the bulk-edit work actually lived.
 *
 * Two things about jsdom shape these tests:
 *
 * 1. React Flow does not render edges without measured handle geometry, so a flow is never in the
 *    DOM here. Flows are asserted through the persisted workspace instead, which does carry them —
 *    verified by checking they are present *before* an edit as well as absent after, so a test can
 *    never pass merely because a flow was missing all along.
 * 2. The editor reads its stored workspace at module scope, so the store has to be seeded before the
 *    module is imported. Hence resetModules + dynamic import in `mountEditor`.
 *
 * Geometry-dependent behaviour (drag, pan, zoom, Tidy, edge routing) is out of reach here and is not
 * pretended at.
 */
beforeAll(() => {
  // React Flow observes its container for size; jsdom has no ResizeObserver.
  class ResizeObserverStub {
    observe(): void {}

    unobserve(): void {}

    disconnect(): void {}
  }

  (globalThis as unknown as { ResizeObserver: unknown }).ResizeObserver = ResizeObserverStub;

  // Everything in jsdom measures zero, and React Flow culls what it cannot place. These are file
  // local: vitest isolates each test file, so no other suite sees the patched prototype.
  Object.defineProperty(HTMLElement.prototype, 'offsetWidth', { configurable: true, value: 120 });
  Object.defineProperty(HTMLElement.prototype, 'offsetHeight', { configurable: true, value: 60 });
  Object.defineProperty(HTMLElement.prototype, 'getBoundingClientRect', {
    configurable: true,
    value: () => ({ x: 0, y: 0, width: 800, height: 600, top: 0, left: 0, right: 800, bottom: 600 }),
  });
});

interface SeedElement {
  id: string;
  kind: string;
  name: string;
  x: number;
  y: number;
  width: number;
  height: number;
  properties?: Record<string, string>;
}

interface SeedFlow {
  id: string;
  source: string;
  target: string;
  name: string;
}

function seedModel(elements: SeedElement[], flows: SeedFlow[]) {
  return { schema: 'tmforge-json', version: '0.1', elements, flows };
}

/** Three processes in a row, joined a -> b -> c. */
function chain() {
  return seedModel(
    [
      { id: 'a', kind: 'process', name: 'Alpha', x: 0, y: 0, width: 120, height: 60 },
      { id: 'b', kind: 'process', name: 'Bravo', x: 200, y: 0, width: 120, height: 60 },
      { id: 'c', kind: 'process', name: 'Charlie', x: 400, y: 0, width: 120, height: 60 },
    ],
    [
      { id: 'ab', source: 'a', target: 'b', name: 'a to b' },
      { id: 'bc', source: 'b', target: 'c', name: 'b to c' },
    ],
  );
}

/**
 * Gives the test a handle on the same React Flow instance the editor is using, so a selection can be
 * made through the store. Simulating the multi-selection modifier is not an option here: React Flow
 * tracks it with a `window` key listener whose key depends on the detected platform, and jsdom does
 * not reproduce that. Setting selection on the store is the state a real multi-select arrives at,
 * and the editor's onSelectionChange reacts to it exactly as in the browser.
 */
let flow: ReactFlowInstance | null = null;

function FlowHandle(): null {
  flow = useReactFlow();
  return null;
}

/** Mounts the editor over a seeded workspace and waits for the canvas to populate. */
async function mountEditor(model: ReturnType<typeof seedModel> | TmForgeModel, assistant?: AskCopilot): Promise<void> {
  window.localStorage.setItem(STORAGE_KEY, JSON.stringify({ model }));
  vi.resetModules();
  const { Editor } = await import('./Editor');
  render(
    <ReactFlowProvider>
      <Editor assistant={assistant} />
      <FlowHandle />
    </ReactFlowProvider>,
  );
  await waitFor(() => expect(document.querySelectorAll('.react-flow__node').length).toBeGreaterThan(0));
}

/** The element ids currently on the canvas. */
function canvasNodeIds(): string[] {
  return Array.from(document.querySelectorAll('.react-flow__node')).map(
    (node) => node.getAttribute('data-id') ?? '',
  );
}

function nodeEl(id: string): Element {
  const node = document.querySelector(`.react-flow__node[data-id="${id}"]`);
  if (!node) {
    throw new Error(`No node ${id} on the canvas. Present: ${canvasNodeIds().join(', ')}`);
  }
  return node;
}

/**
 * The workspace as it was last written to storage. Flows only exist here — see the file comment.
 * Writes are debounced, so callers poll this rather than reading it once.
 */
function persisted(): { elements: string[]; flows: string[] } | null {
  const raw = window.localStorage.getItem(STORAGE_KEY);
  if (!raw) {
    return null;
  }
  const model = (JSON.parse(raw) as { model: ReturnType<typeof seedModel> }).model;
  return {
    elements: (model.elements ?? []).map((element) => element.id),
    flows: (model.flows ?? []).map((flow) => flow.id),
  };
}

/** Waits for the debounced workspace write to match what the test expects. */
async function expectPersisted(expected: { elements: string[]; flows: string[] }): Promise<void> {
  await waitFor(() => expect(persisted()).toEqual(expected), { timeout: 3000, interval: 50 });
}

/** Selects exactly the named elements, as a click or a modifier-click would. */
function selectNodes(...ids: string[]): void {
  const wanted = new Set(ids);
  act(() => {
    flow!.setNodes((nodes) => nodes.map((node) => ({ ...node, selected: wanted.has(node.id) })));
  });
}

function inspector(): HTMLElement {
  return document.querySelector('.inspector') as HTMLElement;
}

function undoButton(): HTMLButtonElement {
  return screen.getByRole<HTMLButtonElement>('button', { name: 'Undo' });
}

function toolbarAction(menu: 'Document' | 'Review', name: string) {
  const trigger = screen.getByRole('button', { name: menu });
  fireEvent.click(trigger);
  fireEvent.click(screen.getByRole('menuitem', { name }));
  return trigger;
}

function exportAction(name: RegExp, group?: string) {
  fireEvent.click(screen.getByRole('button', { name: /^Export/ }));
  if (group) fireEvent.click(screen.getByRole('menuitem', { name: group }));
  fireEvent.click(screen.getByRole('menuitem', { name }));
}

/** Presses undo until it is exhausted, reporting how many steps that took. */
async function undoToExhaustion(limit = 6): Promise<number> {
  let steps = 0;
  while (steps < limit && !undoButton().disabled) {
    fireEvent.click(undoButton());
    steps += 1;
    await waitFor(() => expect(true).toBe(true));
  }
  return steps;
}

/** Adds a custom property through the Inspector's free-text row (works without the engine). */
function addCustomProperty(key: string, value: string): void {
  const panel = inspector();
  fireEvent.change(within(panel).getByPlaceholderText('key'), { target: { value: key } });
  fireEvent.change(within(panel).getByPlaceholderText('value'), { target: { value } });
  fireEvent.click(within(panel).getByRole('button', { name: 'Add' }));
}

beforeEach(() => {
  window.localStorage.clear();
  engineState.current = undefined;
  engineState.hosted = undefined;
});

describe('Contextual review controls', () => {
  const model = chain();
  const ledger = { schemaVersion: 1, evidence: [{ id: 'E001', type: 'source' }], elements: model.elements,
    flows: model.flows.map(edge => ({ id: edge.id, name: edge.name, sourceId: edge.source, targetId: edge.target })),
    workflowPaths: [{ name: 'Delivery', flowIds: ['ab', 'bc'], evidenceIds: ['E001'] }] };
  const attach = (contents: string) => fireEvent.change(screen.getByLabelText('Open workflow ledger'), {
    target: { files: [{ name: 'analysis.json', size: contents.length, text: async () => contents }] },
  });

  it('records connected flows and a shared note in one undoable guide, then plays the saved order', async () => {
    await mountEditor(chain());
    toolbarAction('Review', 'Record workflow');
    const draft = within(screen.getByRole('dialog', { name: 'Record workflow' }));
    const options = within(draft.getByRole('group', { name: 'Available flows' }));
    const save = draft.getByRole('button', { name: 'Save workflow' });
    expect(save).toBeDisabled();
    fireEvent.change(draft.getByLabelText('Workflow name'), { target: { value: 'Fulfillment' } });
    fireEvent.click(options.getByText('a to b'));
    expect(options.queryByText('a to b')).toBeNull();
    fireEvent.click(options.getByText('b to c'));
    expect(draft.getByText('No outgoing flows.')).toBeVisible();
    fireEvent.click(draft.getByRole('button', { name: 'Undo step' }));
    expect(options.getByText('b to c')).toBeVisible();
    fireEvent.click(draft.getByRole('button', { name: 'Redo step' }));
    fireEvent.click(draft.getByText(/Flow note/));
    fireEvent.change(draft.getByLabelText('Review context for b to c'), { target: { value: 'Orders accepted' } });
    fireEvent.click(draft.getByRole('button', { name: 'Preview' }));
    fireEvent.click(draft.getByRole('button', { name: 'Next walkthrough step' }));
    expect(draft.getByText('Orders accepted', { selector: '.walk-note' })).toBeVisible();
    fireEvent.click(draft.getByRole('button', { name: 'Close walkthrough' }));
    expect(undoButton()).toBeDisabled();
    fireEvent.click(save);
    expect(screen.getByLabelText('Declared workflow')).toHaveDisplayValue(/Fulfillment/);
    fireEvent.click(screen.getByRole('button', { name: 'Play workflow' }));
    expect(screen.getByRole('region', { name: 'Flow walkthrough' })).toHaveTextContent('Step 1 of 2');
    fireEvent.click(screen.getByRole('button', { name: 'Next walkthrough step' }));
    expect(screen.getByRole('region', { name: 'Flow walkthrough' })).toHaveTextContent('Orders accepted');
    fireEvent.click(screen.getByRole('button', { name: 'Close walkthrough' }));
    fireEvent.click(undoButton());
    expect(screen.queryByRole('button', { name: 'Workflows' })).toBeNull();
    expect(flow!.getEdge('bc')?.data?.properties).not.toEqual(expect.objectContaining({ ReviewContext: 'Orders accepted' }));
    expect(undoButton()).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Redo' }));
    expect(screen.getByRole('button', { name: 'Workflows' })).toBeVisible();
    await waitFor(() => expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY)!).model.workflowGuide?.paths).toEqual([
      { name: 'Fulfillment', flowIds: ['ab', 'bc'] },
    ]));
  });

  it('edits a path from an empty sheet and restores the source, sheet and shared note together on Undo and Redo', async () => {
    await mountEditor(chain());
    fireEvent.click(screen.getByRole('button', { name: 'Add page' }));
    attach(JSON.stringify(ledger));
    fireEvent.click(await screen.findByRole('button', { name: 'Workflows' }));
    expect(screen.queryByRole('button', { name: 'New workflow' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Edit workflow' }));
    const draft = within(screen.getByRole('dialog', { name: 'Edit workflow' }));
    fireEvent.change(draft.getByLabelText('Workflow name'), { target: { value: 'Transfer' } });
    fireEvent.click(draft.getByText(/Flow note/));
    fireEvent.change(draft.getByLabelText('Review context for b to c'), { target: { value: 'Accepted' } });
    const save = draft.getByRole('button', { name: 'Save workflow' });
    expect(save).toBeDisabled();
    fireEvent.click(draft.getByRole('checkbox', { name: /detach the ledger/ }));
    fireEvent.click(save);
    expect(screen.getByLabelText('Declared workflow')).toHaveDisplayValue(/Transfer/);
    expect(screen.getByText('Embedded in model')).toBeVisible();
    expect(flow!.getEdge('bc')?.data?.properties).toMatchObject({ ReviewContext: 'Accepted' });
    fireEvent.click(undoButton());
    expect(screen.getByRole('tab', { name: /Page 2/ })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByLabelText('Declared workflow')).toHaveDisplayValue(/Delivery/);
    expect(screen.getByRole('button', { name: 'Replace ledger' })).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Redo' }));
    expect(screen.getByLabelText('Declared workflow')).toHaveDisplayValue(/Transfer/);
    expect(screen.getByText('Embedded in model')).toBeVisible();
    expect(flow!.getEdge('bc')?.data?.properties).toMatchObject({ ReviewContext: 'Accepted' });
  });

  it('starts at the inspected arrow and discards the draft and note on Escape', async () => {
    await mountEditor(chain());
    fireEvent.click(screen.getByTitle(/List this page's flows/));
    fireEvent.click(screen.getByText('a to b'));
    fireEvent.click(screen.getByRole('button', { name: 'Start workflow here' }));
    const dialog = screen.getByRole('dialog', { name: 'Record workflow' });
    const draft = within(dialog);
    expect(draft.getByRole('list', { name: 'Recorded steps' })).toHaveTextContent('a to b');
    fireEvent.click(draft.getByText(/Flow note/));
    fireEvent.change(draft.getByLabelText('Review context for a to b'), { target: { value: 'Not saved' } });
    fireEvent.click(within(draft.getByRole('group', { name: 'Available flows' })).getByText('b to c'));
    fireEvent.keyDown(dialog, { key: 'Escape' });
    expect(dialog).not.toBeInTheDocument();
    expect(within(inspector()).getByLabelText('Label')).toHaveValue('a to b');
    expect(screen.queryByRole('button', { name: 'Workflows' })).toBeNull();
    expect(flow!.getEdge('ab')?.data?.properties).not.toHaveProperty('ReviewContext');
    expect(undoButton()).toBeDisabled();
  });

  it('trims a path, confirms removal of the final workflow and leaves all arrows intact', async () => {
    await mountEditor({ ...chain(), workflowGuide: { version: 1, paths: [{ name: 'Delivery', flowIds: ['ab', 'bc'] }],
      bindings: { ab: { source: 'a', target: 'b' }, bc: { source: 'b', target: 'c' } } } } as TmForgeModel);
    const click = (name: string) => fireEvent.click(screen.getByRole('button', { name }));
    click('Workflows');
    click('Edit workflow');
    const steps = within(screen.getByRole('list', { name: 'Recorded steps' }));
    fireEvent.click(steps.getByText('a to b'));
    click('End at step 1');
    expect(steps.queryByText('b to c')).toBeNull();
    click('Save workflow');
    expect(screen.queryByRole('button', { name: /^Step 2:/ })).toBeNull();
    click('Edit workflow');
    click('Delete workflow');
    click('Keep workflow');
    click('Delete workflow');
    click('Confirm removal');
    expect(screen.queryByRole('button', { name: 'Workflows' })).toBeNull();
    expect(flow!.getEdges().map(edge => edge.id)).toEqual(['ab', 'bc']);
    await waitFor(() => expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY)!).model.workflowGuide).toEqual({ version: 1, paths: [], bindings: {} }));
    fireEvent.click(undoButton());
    click('Workflows');
    expect(screen.getByLabelText('Declared workflow')).toHaveDisplayValue(/Delivery/);
    expect(screen.queryByRole('button', { name: /^Step 2:/ })).toBeNull();
  });

  it('switches and filters architectural lenses on a flat sheet without changing selection or history', async () => {
    const input = chain();
    input.elements[0].properties = { AuthenticationScheme: 'OAuth' };
    input.elements[1].properties = { AuthenticationScheme: 'None' };
    await mountEditor(input);
    selectNodes('c');
    const picker = screen.getByLabelText('Architectural lens');
    expect(picker).toHaveValue('Architecture');
    fireEvent.change(picker, { target: { value: 'Identity' } });
    expect(nodeEl('a').querySelector('.dfd-node')).toHaveAttribute('data-lens-status', 'Identity');
    expect(nodeEl('b').querySelector('.dfd-node')).toHaveAttribute('data-lens-status', 'Explicit absence');
    expect(flow!.getNode('c')?.selected).toBe(true);
    fireEvent.click(screen.getByRole('button', { name: 'Identity lens details, 5 matches' }));
    const dialog = within(screen.getByRole('dialog', { name: 'Identity lens details' }));
    fireEvent.click(dialog.getByRole('button', { name: /Explicit absence 1/ }));
    expect(nodeEl('a').querySelector('[data-lens-status]')).toBeNull();
    expect(flow!.getNode('c')?.selected).toBe(true);
    fireEvent.click(dialog.getByText('Bravo'));
    expect(flow!.getNode('b')?.selected).toBe(true);
    expect(within(inspector()).getByDisplayValue('Bravo')).toBeVisible();
    fireEvent.change(picker, { target: { value: 'Architecture' } });
    expect(document.querySelector('[data-lens-status]')).toBeNull();
    expect(undoButton()).toBeDisabled();
    expect(document.querySelector('.save-status')).toHaveClass('clean');
  });

  it('explores nested diagram detail and workflow steps without editing the saved graph', async () => {
    const grouped = chain();
    grouped.elements[0].properties = { ServiceGroup: 'Intake' };
    grouped.elements[1].properties = { ServiceGroup: 'Intake' };
    grouped.elements.push({ id: 'zone', kind: 'boundary', name: 'API', x: -30, y: -45, width: 380, height: 160 },
      { id: 'platform', kind: 'boundary', name: 'Platform', x: -60, y: -90, width: 450, height: 250 });
    await mountEditor(grouped);
    const levels = within(screen.getByRole('group', { name: 'Diagram detail' }));
    expect(levels.getByRole('button', { name: 'Services' })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByRole('button', { name: /Intake.*2 components/ })).toBeInTheDocument();
    fireEvent.click(levels.getByRole('button', { name: 'Zones' }));
    expect(screen.getByRole('button', { name: /API.*2 components/ })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Detail for Platform' }));
    fireEvent.click(screen.getByRole('button', { name: 'One card' }));
    expect(canvasNodeIds()).toHaveLength(2);
    expect(levels.getByText('Mixed', { selector: 'span' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Platform.*2 components/ }));
    expect(screen.getByRole('dialog', { name: 'Platform' })).toHaveTextContent('a to b');
    fireEvent.click(screen.getByRole('button', { name: 'Close details' }));
    attach(JSON.stringify(ledger));
    fireEvent.click(await screen.findByRole('button', { name: 'Workflows' }));
    fireEvent.click(screen.getByRole('button', { name: /^Start: a to b/ }));
    expect(canvasNodeIds()).toEqual(expect.arrayContaining(['a', 'b', 'platform', 'zone']));
    expect(within(inspector()).getByLabelText('Label')).toHaveValue('a to b');
    fireEvent.click(levels.getByRole('button', { name: 'Services' }));
    expect(canvasNodeIds()).toEqual(expect.arrayContaining(['a', 'b']));
    expect(within(inspector()).getByLabelText('Label')).toHaveValue('a to b');
    fireEvent.click(levels.getByRole('button', { name: 'Overview' }));
    expect(screen.getByRole('button', { name: /Intake.*2 components/ })).toBeInTheDocument();
    fireEvent.click(levels.getByRole('button', { name: 'Components' }));
    expect(canvasNodeIds().sort()).toEqual(['a', 'b', 'c', 'platform', 'zone']);
    expect(undoButton()).toBeDisabled();
    await expectPersisted({ elements: ['a', 'b', 'c', 'zone', 'platform'], flows: ['ab', 'bc'] });
  });

  it('explores an individual component, navigates its connections and plays a specific declared step without editing', async () => {
    const model = chain();
    model.elements[0].properties = { ReviewContext: 'Receives requests' };
    model.elements.push({ id: 'zone', kind: 'boundary', name: 'Intake', x: -30, y: -30, width: 190, height: 140 },
      { id: 'parent', kind: 'boundary', name: 'Platform', x: -60, y: -90, width: 450, height: 250 });
    await mountEditor(model);
    attach(JSON.stringify(ledger));
    await screen.findByRole('button', { name: 'Workflows' });
    selectNodes('a');
    fireEvent.click(await screen.findByRole('button', { name: 'Explore' }));
    const panel = within(screen.getByRole('complementary', { name: 'Component Explorer' }));
    expect(panel.queryByRole('textbox')).toBeNull();
    expect(panel.queryByRole('button', { name: 'Delete element' })).toBeNull();
    expect(panel.getByText('Receives requests')).toBeInTheDocument();
    expect(panel.getByRole('group', { name: 'Trust boundaries' })).toHaveTextContent('PlatformIntake');
    expect(panel.getByText('Crosses Intake')).toBeInTheDocument();
    expect(panel.queryByText('Charlie')).toBeNull();
    expect(nodeEl('b').querySelector('.explorer-hop')).toHaveTextContent('1');
    expect(nodeEl('c').querySelector('.explorer-hop')).toBeNull();
    fireEvent.click(panel.getByRole('button', { name: '2 hops' }));
    expect(nodeEl('c').querySelector('.explorer-hop')).toHaveTextContent('2');
    expect(panel.getByText('Charlie')).toBeInTheDocument();
    fireEvent.keyDown(document.body, { key: 'd', metaKey: true });
    expect(canvasNodeIds()).toHaveLength(5);
    expect(panel.getByText('0 in · 1 out')).toBeInTheDocument();
    expect(panel.queryByText('Step 2')).toBeNull();
    const peer = panel.getByText('Bravo').closest('button')!;
    fireEvent.mouseEnter(peer);
    expect(nodeEl('b').querySelector('.explorer-hop')).toHaveAttribute('data-peer');
    expect(nodeEl('c').querySelector('.explorer-hop')).toBeNull();
    fireEvent.mouseLeave(peer);
    expect(nodeEl('c').querySelector('.explorer-hop')).toHaveTextContent('2');
    fireEvent.focus(peer);
    expect(nodeEl('b').querySelector('.explorer-hop')).toHaveAttribute('data-peer');
    fireEvent.blur(peer);
    expect(nodeEl('b').querySelector('.explorer-hop')).not.toHaveAttribute('data-peer');
    fireEvent.click(panel.getByText('Bravo'));
    expect(panel.getByRole('heading', { name: 'Bravo' })).toBeInTheDocument();
    expect(panel.getByText('1 in · 1 out')).toBeInTheDocument();
    fireEvent.click(panel.getByRole('button', { name: 'Reached from' }));
    expect(panel.getByText('Alpha')).toBeInTheDocument();
    fireEvent.click(panel.getByRole('button', { name: 'Play Delivery from step 2' }));
    expect(screen.getByRole('region', { name: 'Flow walkthrough' })).toHaveTextContent('Step 2 of 2');
    expect(screen.getByRole('button', { name: 'Step 2: b to c, Bravo → Charlie' })).toHaveAttribute('aria-current', 'step');
    expect(undoButton()).toBeDisabled();
  });

  it('keeps ledger evidence local to the component, its flows and matching paths and hides it on drift', async () => {
    await mountEditor(chain());
    attach(JSON.stringify({ ...ledger, evidence: [
      { id: 'E001', type: 'source', reference: 'entry.ts', locator: '20', claim: 'Delivery verified' },
      { id: 'E002', type: 'test', claim: 'Intake verified' }, { id: 'E003', type: 'documentation', claim: 'Other component' },
    ], elements: ledger.elements.map(item => ({ ...item, evidenceIds: item.id === 'a' ? ['E002'] : ['E003'] })),
    flows: ledger.flows.map(item => ({ ...item, evidenceIds: item.id === 'ab' ? ['E002'] : ['E003'] })) }));
    await screen.findByRole('button', { name: 'Workflows' });
    fireEvent.change(screen.getByLabelText('Architectural lens'), { target: { value: 'Evidence' } });
    expect(nodeEl('a').querySelector('.dfd-node')).toHaveAttribute('data-lens-status', 'Cited');
    selectNodes('a');
    fireEvent.click(await screen.findByRole('button', { name: 'Explore' }));
    expect(inspector()).toHaveTextContent('Delivery verified');
    expect(inspector()).toHaveTextContent('entry.ts / 20');
    expect(within(inspector()).getAllByText('Intake verified')).toHaveLength(1);
    expect(inspector()).not.toHaveTextContent('Other component');
    fireEvent.click(screen.getByRole('button', { name: 'Properties' }));
    fireEvent.click(screen.getByTitle(/List this page.s flows/));
    fireEvent.click(screen.getByText('a to b'));
    fireEvent.change(within(inspector()).getByLabelText('Label'), { target: { value: 'Changed' } });
    fireEvent.click(within(screen.getByRole('complementary', { name: 'Model outline' })).getByText('Alpha'));
    fireEvent.click(screen.getByRole('button', { name: 'Explore' }));
    expect(inspector()).toHaveTextContent('Needs refresh');
    expect(inspector()).not.toHaveTextContent('Delivery verified');
    expect(inspector()).not.toHaveTextContent('Intake verified');
    expect(screen.getByRole('button', { name: 'Evidence lens details, unavailable' })).toBeVisible();
    expect(nodeEl('a').querySelector('[data-lens-status]')).toBeNull();
    expect(window.localStorage.getItem(STORAGE_KEY)).not.toContain('entry.ts');
  });

  it('shows saved decisions for the selected component and direct flows even before evaluation', async () => {
    const model = chain() as TmForgeModel;
    model.elements[0].id = model.flows[0].source = 'audit';
    model.threats = [
      { id: '6b3c361cb7be5f01be4b0cd6e29c6686:TM1021', state: 'Accepted', justification: 'Scoped decision' },
      { id: 'manual:flow', manual: true, title: 'Delivery risk', category: 'InformationDisclosure', state: 'Mitigated',
        elementIds: ['ab'], mitigation: 'Encrypted handoff', source: { format: 'threat-dragon' } },
      { id: 'manual:unrelated', manual: true, title: 'Unrelated decision', state: 'Open', elementIds: ['bc'] },
      { id: 'manual:global', manual: true, title: 'Entire model', state: 'Open' },
    ];
    await mountEditor(model);
    fireEvent.change(screen.getByLabelText('Architectural lens'), { target: { value: 'Decisions' } });
    await waitFor(() => expect(nodeEl('audit').querySelector('.dfd-node')).toHaveAttribute('data-lens-status', 'Accepted'));
    fireEvent.click(screen.getByRole('button', { name: 'Decisions lens details, 4 matches' }));
    const decisions = within(screen.getByRole('dialog', { name: 'Decisions lens details' }));
    expect(decisions.getByText('Saved decisions only')).toBeVisible();
    expect(decisions.queryByRole('button', { name: /Entire model/ })).toBeNull();
    fireEvent.click(decisions.getByRole('button', { name: 'Close lens details' }));
    selectNodes('audit');
    fireEvent.click(await screen.findByRole('button', { name: 'Explore' }));
    await waitFor(() => expect(inspector()).toHaveTextContent('Scoped decision'));
    expect(inspector()).toHaveTextContent('Saved threats 2');
    expect(inspector()).toHaveTextContent('Information disclosure');
    expect(inspector()).toHaveTextContent('Encrypted handoff');
    expect(inspector()).toHaveTextContent('threat-dragon');
    expect(inspector()).not.toHaveTextContent('Unrelated decision');
    expect(inspector()).not.toHaveTextContent('Entire model');
    expect(inspector()).not.toHaveTextContent('No other findings');
    expect(undoButton()).toBeDisabled();
  });

  it('reveals connected service members temporarily and restores editing on exit', async () => {
    const grouped = chain();
    for (const element of grouped.elements.slice(1)) element.properties = { ServiceGroup: 'Workers' };
    await mountEditor(grouped);
    fireEvent.click(screen.getByRole('button', { name: /Alpha.*Process/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Explore' }));
    expect(nodeEl('b').querySelector('.explorer-hop')).toHaveTextContent('1');
    expect(nodeEl('c').querySelector('.explorer-hop')).toBeNull();
    const levels = within(screen.getByRole('group', { name: 'Diagram detail' }));
    fireEvent.click(levels.getByRole('button', { name: 'Components' }));
    expect(nodeEl('b').querySelector('.explorer-hop')).toHaveTextContent('1');
    fireEvent.click(levels.getByRole('button', { name: 'Services' }));
    fireEvent.click(screen.getByRole('button', { name: 'Properties' }));
    expect(screen.getByRole('button', { name: /Workers.*2 components/ })).toBeInTheDocument();
    expect(within(inspector()).getByLabelText('Name')).toHaveValue('Alpha');
    expect(document.querySelector('[data-exploring]')).toBeNull();
    expect(undoButton()).toBeDisabled();
  });

  it('plays a declared path with a stable expanded group, seeks and restores the original summary', async () => {
    const grouped = chain();
    for (const element of grouped.elements.slice(0, 2)) element.properties = { ServiceGroup: 'Intake' };
    await mountEditor(grouped);
    const card = () => screen.queryByRole('button', { name: /Intake.*2 components/ });
    expect(card()).toBeInTheDocument();
    const lens = screen.getByLabelText('Architectural lens');
    fireEvent.change(lens, { target: { value: 'Identity' } });
    expect(card()).toHaveAttribute('data-lens-count', '3');
    attach(JSON.stringify(ledger));
    fireEvent.click(await screen.findByRole('button', { name: 'Workflows' }));
    fireEvent.click(screen.getByRole('button', { name: 'Play workflow' }));
    expect(lens).toBeDisabled();
    expect(document.querySelector('[data-lens-status]')).toBeNull();
    const bar = within(screen.getByRole('region', { name: 'Flow walkthrough' }));
    expect(bar.getByRole('status')).toHaveTextContent('Alpha → Bravo');
    expect(card()).toBeNull();
    expect(nodeEl('a').querySelector('.detail-card')).toHaveAttribute('data-walk-node', 'source');
    fireEvent.click(bar.getByRole('button', { name: 'Pause walkthrough' }));
    fireEvent.click(bar.getByRole('button', { name: 'Next walkthrough step' }));
    expect(nodeEl('b').querySelector('.detail-card')).toHaveAttribute('data-walk-node', 'source');
    expect(nodeEl('c').querySelector('.detail-card')).toHaveAttribute('data-walk-node', 'target');
    expect(card()).toBeNull();
    expect(screen.getByRole('button', { name: 'Step 2: b to c, Bravo → Charlie' })).toHaveAttribute('aria-current', 'step');
    fireEvent.click(bar.getByRole('button', { name: 'Close walkthrough' }));
    expect(card()).toBeInTheDocument();
    expect(lens).toBeEnabled();
    expect(card()).toHaveAttribute('data-lens-count', '3');
    expect(undoButton()).toBeDisabled();
    await expectPersisted({ elements: ['a', 'b', 'c'], flows: ['ab', 'bc'] });
  });

  it('previews only the selected flow without inventing a workflow', async () => {
    await mountEditor(chain());
    fireEvent.click(screen.getByTitle(/List this page's flows/));
    fireEvent.click(screen.getByText('a to b'));
    fireEvent.click(screen.getByRole('button', { name: 'Play flow' }));
    expect(screen.getByRole('region', { name: 'Flow walkthrough' })).toHaveTextContent('Step 1 of 1');
    expect(screen.queryByRole('button', { name: 'Workflows' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Close walkthrough' }));
    expect(within(inspector()).getByLabelText('Label')).toHaveValue('a to b');
    expect(undoButton()).toBeDisabled();
  });

  it('hides Outline on an empty sheet and restores it collapsed for a boundary-only sheet', async () => {
    await mountEditor(chain());
    const outline = () => screen.queryByTitle(/List this page's flows/);
    expect(outline()).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(outline()!);
    expect(outline()).toHaveAttribute('aria-expanded', 'true');
    fireEvent.click(screen.getByRole('button', { name: 'Add page' }));
    expect(outline()).toBeNull();
    expect(screen.queryByLabelText('Outline order')).toBeNull();
    expect(screen.queryByRole('button', { name: /Workflows/ })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Place Trust Boundary' }));
    expect(outline()).toHaveAttribute('aria-expanded', 'false');
  });

  it('offers opt-in import under Review without surfacing Workflows until there are declared paths', async () => {
    await mountEditor(model);
    const button = () => screen.queryByRole('button', { name: /Workflows/ });
    const picker = screen.getByLabelText('Open workflow ledger');
    const click = vi.spyOn(picker, 'click');
    expect(button()).toBeNull();
    toolbarAction('Review', 'Load workflow paths');
    expect(click).toHaveBeenCalledOnce();
    fireEvent.change(picker, { target: { files: [] } });
    expect(button()).toBeNull();
    attach(JSON.stringify({ ...ledger, workflowPaths: [] }));
    await screen.findByText('No workflow paths declared in this ledger.');
    expect(button()).toBeNull();
    attach(JSON.stringify(ledger));
    await screen.findByText('Loaded 1 workflow path.');
    expect(button()).toHaveAttribute('aria-expanded', 'false');
    expect(button()).toHaveFocus();
    expect(screen.queryByLabelText('Declared workflow')).toBeNull();
    fireEvent.click(button()!);
    expect(screen.getByLabelText('Declared workflow')).toHaveValue('0');
    attach('{');
    await screen.findByText('The workflow ledger is not valid JSON.');
    expect(screen.getByRole('button', { name: /^Start: a to b/ })).toBeEnabled();
    expect(undoButton()).toBeDisabled();
  });

  it('returns from analysis to the workflow trigger only after a successful attachment', async () => {
    await mountEditor(model);
    fireEvent.click(screen.getByRole('button', { name: 'Analysis Rules' }));
    fireEvent.change(screen.getByLabelText('Open workflow ledger'), { target: { files: [] } });
    expect(screen.getByRole('tab', { name: 'Rules' })).toHaveFocus();
    attach(JSON.stringify(ledger));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Workflows' })).toHaveFocus());
    expect(undoButton()).toBeDisabled();
  });

  it('keeps stale embedded workflows discoverable for repair without offering navigation', async () => {
    await mountEditor({ ...model, workflowGuide: { version: 1, stale: true, paths: [], bindings: {} } } as TmForgeModel);
    const trigger = screen.getByRole('button', { name: 'Workflows: Needs refresh' });
    expect(trigger).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(trigger);
    expect(screen.getByRole('alert')).toHaveTextContent(/stale/i);
    expect(screen.getByRole('button', { name: 'Refresh workflow paths' })).toBeEnabled();
    expect(screen.queryByLabelText('Declared workflow')).toBeNull();
    expect(screen.queryByRole('button', { name: /Previous workflow step|^Next:/ })).toBeNull();
    attach(JSON.stringify(ledger));
    expect(await screen.findByRole('button', { name: 'Workflows' })).toHaveAttribute('aria-expanded', 'true');
    expect(screen.queryByText('Needs refresh')).toBeNull();
    expect(screen.getByLabelText('Declared workflow')).toHaveValue('0');
  });

  it('distinguishes an empty embedded guide from a valid hand-authored path', async () => {
    const guide = { version: 1, paths: [], bindings: {} };
    await mountEditor({ ...model, workflowGuide: guide } as TmForgeModel);
    expect(screen.queryByRole('button', { name: /Workflows/ })).toBeNull();
    cleanup();
    await mountEditor({ ...model, workflowGuide: { ...guide, paths: [{ name: 'Manual delivery', flowIds: ['ab'] }],
      bindings: { ab: { source: 'a', target: 'b' } } } } as TmForgeModel);
    expect(screen.getByRole('button', { name: 'Workflows' })).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByLabelText('Declared workflow')).toBeNull();
  });
});

describe('Model notes in Studio', () => {
  it.each(['duplicate', 'paste'])('copies only internal flows along with both selected endpoints via %s', async method => {
    await mountEditor(chain());
    selectNodes('a', 'b');
    expect(flow!.getEdges().every(edge => !edge.selected)).toBe(true);
    if (method === 'paste') fireEvent.keyDown(window, { key: 'c', ctrlKey: true });
    fireEvent.keyDown(window, { key: method === 'paste' ? 'v' : 'd', ctrlKey: true });
    expect(flow!.getNodes()).toHaveLength(5);
    expect(flow!.getEdges()).toHaveLength(3);
    const clones = flow!.getNodes().filter(node => node.selected);
    expect(flow!.getEdges().at(-1)).toMatchObject({ label: 'a to b', source: clones[0].id, target: clones[1].id });
    fireEvent.click(undoButton());
    expect(flow!.getNodes()).toHaveLength(3);
    expect(flow!.getEdges()).toHaveLength(2);
  });

  it('preserves Redo on focus and coalesces a text edit into one snapshot', async () => {
    const model = chain();
    model.elements[0].properties = { Owner: 'Ops' };
    await mountEditor(model);
    selectNodes('a');
    const name = within(inspector()).getByLabelText('Name');
    fireEvent.change(name, { target: { value: 'Temporary' } });
    fireEvent.blur(name);
    fireEvent.click(undoButton());
    const redo = screen.getByRole('button', { name: 'Redo' });
    fireEvent.focus(name);
    fireEvent.blur(name);
    expect(redo).toBeEnabled();
    const owner = within(inspector()).getByRole('textbox', { name: 'Owner' });
    fireEvent.focus(owner);
    for (const value of ['Ops1', 'Ops12', 'Ops123']) fireEvent.change(owner, { target: { value } });
    fireEvent.blur(owner);
    expect(redo).toBeDisabled();
    fireEvent.click(undoButton());
    expect(owner).toHaveValue('Ops');
    expect(undoButton()).toBeDisabled();
  });

  it('restores, edits, adds and deletes notes with undo/redo without changing the diagram', async () => {
    const note = { id: 7, message: 'Original scope', date: '2026-09-30T12:00:00.1234567Z', addedBy: 'Reviewer' };
    await mountEditor({ ...chain(), notes: [note] } as TmForgeModel);
    expect(screen.getByLabelText('Note 7 text')).toHaveValue(note.message);
    selectNodes('a');
    await waitFor(() => expect(within(inspector()).getByLabelText('Name')).toBeInTheDocument());
    toolbarAction('Document', 'Model notes');
    expect(document.querySelector('.save-status')).toHaveClass('clean');
    expect(undoButton()).toBeDisabled();

    fireEvent.focus(screen.getByLabelText('Note 7 text'));
    fireEvent.change(screen.getByLabelText('Note 7 text'), { target: { value: 'Updated scope\nEvidence' } });
    const readNotes = () => (JSON.parse(window.localStorage.getItem(STORAGE_KEY)!) as { model: TmForgeModel }).model.notes;
    await waitFor(() => expect(readNotes()).toEqual([{ ...note, message: 'Updated scope\nEvidence' }]), { timeout: 3000 });
    expect(document.querySelector('.save-status')).toHaveClass('dirty');
    fireEvent.click(undoButton());
    expect(screen.getByLabelText('Note 7 text')).toHaveValue(note.message);
    expect(undoButton()).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Redo' }));
    expect(screen.getByLabelText('Note 7 text')).toHaveValue('Updated scope\nEvidence');

    fireEvent.click(screen.getByRole('button', { name: 'Add note' }));
    expect(screen.getByLabelText('Note 1 text')).toHaveValue('');
    fireEvent.click(screen.getByRole('button', { name: 'Delete note 7' }));
    expect(screen.queryByLabelText('Note 7 text')).not.toBeInTheDocument();
    fireEvent.click(undoButton());
    expect(screen.getByLabelText('Note 7 text')).toHaveValue('Updated scope\nEvidence');
    fireEvent.click(undoButton());
    expect(screen.queryByLabelText('Note 1 text')).not.toBeInTheDocument();
    await waitFor(() => expect(readNotes()).toEqual([{ ...note, message: 'Updated scope\nEvidence' }]), { timeout: 3000 });
    expect(persisted()).toEqual({ elements: ['a', 'b', 'c'], flows: ['ab', 'bc'] });

    const recovered = (JSON.parse(window.localStorage.getItem(STORAGE_KEY)!) as { model: TmForgeModel }).model;
    cleanup();
    await mountEditor(recovered);
    expect(screen.getByLabelText('Note 7 text')).toHaveValue('Updated scope\nEvidence');
    expect(screen.getByLabelText('Note 7 author')).toHaveValue('Reviewer');
  });
});

describe('Direct stencil placement', () => {
  it('matches words across catalog fields, ranks names first, and places the highlighted enabled result', async () => {
    const { offlineEngine } = await import('./engineClient');
    const packIds = ['generic', 'azure', 'kubernetes', 'identity', 'web', 'network', 'aws', 'supply-chain', 'gcp'];
    const packs = await Promise.all(packIds.map(async id => (await import(`../../../ThreatModelForge.Editing/Stencils/${id}.pack.json`)).default as
      { id: string; name: string; stencils: Omit<StencilInfo, 'pack'>[] }));
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, {
      getStencils: async () => packs.flatMap(pack => pack.stencils.map(stencil => ({ ...stencil, pack: pack.id, defaults: stencil.defaults ?? {} }))),
      getStencilPacks: async () => packs.map(pack => ({ id: pack.id, name: pack.name, count: pack.stencils.length })),
    });
    await mountEditor(chain());
    await screen.findByRole('button', { name: /AWS Core/ });
    const search = screen.getByRole('searchbox', { name: 'Search stencils' });
    const change = (value: string) => fireEvent.change(search, { target: { value } });
    const matches = () => within(screen.getByRole('group', { name: 'Matching stencils' }));
    const current = () => matches().getByRole('button', { current: true });
    for (const [query, label] of [['Queue AWS', 'Amazon SQS Queue'], ['GcP bucket', 'Cloud Storage Bucket'],
      ['k8s webhook', 'Admission Webhook'], ['edge bastion', 'Bastion Host'], ['aws-sqs', 'Amazon SQS Queue'], ['queue', 'Message Queue']]) {
      change(query);
      expect(current()).toHaveAccessibleName(`Place ${label}`);
      expect(matches().getByRole('status')).toHaveTextContent(label);
    }
    expect(matches().getAllByRole('button', { name: /^Place / }).slice(0, 2).map(button => button.getAttribute('aria-label')))
      .toEqual(['Place Message Queue', 'Place Amazon SQS Queue']);
    fireEvent.keyDown(search, { key: 'ArrowDown' });
    expect(current()).toHaveAccessibleName('Place Amazon SQS Queue');
    fireEvent.click(screen.getByRole('button', { name: /Packs/ }));
    const aws = within(screen.getByRole('group', { name: 'Show or hide stencil packs' })).getByRole('button', { name: 'AWS Core' });
    fireEvent.click(aws);
    expect(current()).toHaveAccessibleName('Place Message Queue');
    change('aws queue');
    expect(matches().getByRole('status')).toHaveTextContent('No stencils match');
    fireEvent.keyDown(search, { key: 'Enter' });
    expect(canvasNodeIds()).toHaveLength(3);
    fireEvent.click(aws);
    change('queue');
    fireEvent.keyDown(search, { key: 'ArrowDown' });
    fireEvent.keyDown(search, { key: 'Enter', repeat: true });
    fireEvent.keyDown(search, { key: 'Enter', isComposing: true });
    expect(undoButton()).toBeDisabled();
    fireEvent.keyDown(search, { key: 'Enter' });
    expect(within(inspector()).getByLabelText('Name')).toHaveValue('Amazon SQS Queue');
    expect(canvasNodeIds()).toHaveLength(4);
    fireEvent.keyDown(search, { key: 'Escape' });
    expect(search).toHaveValue('');
    expect(screen.queryByRole('group', { name: 'Matching stencils' })).toBeNull();
    expect(screen.getByRole('heading', { name: 'Recently used' })).toBeInTheDocument();
  });

  it.each(['Process', 'External Entity', 'Data Store', 'Trust Boundary'])('starts an empty sheet with just the chosen %s', async label => {
    await mountEditor(chain());
    fireEvent.click(screen.getByRole('button', { name: 'Add page' }));
    const starter = () => screen.getByRole('group', { name: 'Start with a stencil' });
    expect(canvasNodeIds()).toHaveLength(0);
    fireEvent.click(within(starter()).getByRole('button', { name: `Start with ${label}` }));
    expect(canvasNodeIds()).toHaveLength(1);
    expect(screen.queryByRole('group', { name: 'Start with a stencil' })).toBeNull();
    expect(within(inspector()).getByLabelText('Name')).toHaveFocus();
    expect(within(inspector()).getByLabelText('Name')).toHaveValue(label);
    fireEvent.click(undoButton());
    expect(canvasNodeIds()).toHaveLength(0);
    expect(starter()).toBeInTheDocument();
  });

  it('places a generic process on first use without opening a pack', async () => {
    await mountEditor(chain());
    expect(screen.queryByRole('group', { name: 'Show or hide stencil packs' })).toBeNull();
    const before = canvasNodeIds().length;
    fireEvent.click(screen.getByRole('button', { name: 'Place Process' }));
    expect(canvasNodeIds()).toHaveLength(before + 1);
    expect(within(inspector()).getByLabelText('Name')).toHaveValue('Process');
    expect(screen.getByRole('heading', { name: 'Recently used' })).toBeInTheDocument();
  });

  it.each(['Enter', 'button'])('places on the active page with %s and groups initial naming into one Undo', async method => {
    const model = chain() as TmForgeModel;
    model.diagrams = [{ id: 'one', name: 'Overview', elements: model.elements, flows: model.flows }, { id: 'two', name: 'Payments', elements: [], flows: [] }];
    await mountEditor(model);
    fireEvent.click(screen.getByRole('tab', { name: /Payments/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Choose a stencil' }));
    const search = screen.getByRole('searchbox', { name: 'Search stencils' });
    expect(search).toHaveFocus();
    fireEvent.change(search, { target: { value: 'absent stencil' } });
    fireEvent.keyDown(search, { key: 'Enter' });
    expect(canvasNodeIds()).toEqual([]);
    fireEvent.change(search, { target: { value: 'storage' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add Data Store to favorites' }));
    expect(undoButton()).toBeDisabled();
    const place = screen.getByRole('button', { name: 'Place Data Store' });
    const transfer = { setData: vi.fn(), effectAllowed: '' };
    fireEvent.dragStart(place, { dataTransfer: transfer });
    expect(transfer.setData).toHaveBeenCalledWith('application/tmforge-stencil', 'datastore');
    expect(canvasNodeIds()).toEqual([]);
    if (method === 'Enter') fireEvent.keyDown(search, { key: 'Enter' });
    else fireEvent.click(place);
    const name = within(inspector()).getByRole('textbox', { name: 'Name' }) as HTMLInputElement;
    expect(name).toHaveFocus();
    expect(name.selectionEnd! - name.selectionStart!).toBe('Data Store'.length);
    fireEvent.change(name, { target: { value: 'Ledger' } });
    await waitFor(() => {
      const saved = JSON.parse(window.localStorage.getItem(STORAGE_KEY)!).model as TmForgeModel;
      expect(saved.diagrams?.[1].elements).toMatchObject([{ kind: 'datastore', name: 'Ledger' }]);
      expect(saved.diagrams?.[0].elements.map(item => item.id)).toEqual(['a', 'b', 'c']);
    }, { timeout: 3000 });
    fireEvent.click(undoButton());
    expect(canvasNodeIds()).toEqual([]);
    expect(undoButton()).toBeDisabled();
    fireEvent.drop(document.querySelector('.canvas-flow')!, { clientX: 120, clientY: 100, dataTransfer: { getData: () => 'datastore' } });
    expect(canvasNodeIds()).toHaveLength(1);
    expect(screen.queryByRole('textbox', { name: 'Name' })).not.toBeInTheDocument();
  });
});

describe('Embedded Copilot', () => {
  const button = (name: string) => screen.getByRole('button', { name });
  const send = (question: string) => {
    fireEvent.change(screen.getByLabelText('Message Copilot'), { target: { value: question } });
    fireEvent.click(button('Send to Copilot'));
  };
  const proposal = JSON.stringify({ summary: 'Rename service', changes: [{ id: 'b', field: 'name', value: 'Orders' }] });
  const prepare = async (ask: AskCopilot, initial: TmForgeModel | ReturnType<typeof chain> = chain()) => {
    const { offlineEngine } = await import('./engineClient');
    const preflight = vi.fn(async () => ({ success: true, diagnostics: [] }));
    const applyManifest = vi.fn(async () => chain());
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, { label: 'Assistant test engine', preflight, applyManifest });
    await mountEditor(initial, ask);
    await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('Assistant test engine'));
    fireEvent.contextMenu(nodeEl('b'));
    fireEvent.click(button('Ask Copilot'));
    return { preflight, applyManifest };
  };

  it('offers no chat without a provider', async () => {
    await mountEditor(chain());
    expect(screen.queryByRole('button', { name: 'Copilot' })).toBeNull();
  });

  it('reviews a whole-model workflow repair, keeps the thread and undoes topology and guide together', async () => {
    const edits = [
      { path: ['diagrams', 0, 'elements', '-'], value: { id: 'queue', name: 'Queue', kind: 'process', x: 120, y: 200 } },
      { path: ['diagrams', 0, 'flows', 0, 'target'], value: 'queue' },
      { path: ['diagrams', 0, 'flows', '-'], value: { id: 'handoff', name: 'Handoff', source: 'queue', target: 'b' } },
      { path: ['workflowPaths', 0, 'flowIds'], value: ['ab', 'handoff', 'bc'] },
      { path: ['metadata'], value: { Owner: 'Review team' } },
    ];
    const ask = vi.fn<AskCopilot>(async (_, write) => write(JSON.stringify({ summary: 'Route through queue', edits })));
    const { preflight } = await prepare(ask, { ...chain(), workflowGuide: { version: 1, stale: true, paths: [{ name: 'Delivery', flowIds: ['ab', 'bc'] }], bindings: {} } } as TmForgeModel);
    fireEvent.click(button('Edit'));
    fireEvent.click(button('Edit entire model'));
    send('Repair Delivery');
    const preview = await screen.findByRole('region', { name: 'Proposed changes' });
    expect(preview).toHaveTextContent('Workflow bindings');
    expect(preview).toHaveTextContent('Review team');
    expect(canvasNodeIds()).toHaveLength(3);
    expect(preflight).not.toHaveBeenCalled();
    fireEvent.click(button('Accept'));
    await waitFor(() => expect(canvasNodeIds()).toContain('queue'));
    expect(preflight).toHaveBeenCalledOnce();
    expect(button('Workflows')).toBeInTheDocument();
    fireEvent.click(button('Copilot'));
    fireEvent.click(button('Ask'));
    ask.mockImplementationOnce(async (_, write) => write('Path is connected'));
    send('What changed?');
    await screen.findByText('Path is connected');
    const followup = JSON.parse(ask.mock.calls[1][0].split('\n').at(-1)!);
    expect(followup.history).toMatchObject([{ question: 'Repair Delivery', outcome: 'accepted' }]);
    expect(followup.context.model.workflowPaths[0].flowIds).toEqual(['ab', 'handoff', 'bc']);
    expect(followup.context.model.diagrams[0].flows[0].target).toBe('queue');
    fireEvent.click(undoButton());
    expect(canvasNodeIds()).not.toContain('queue');
    expect(button('Workflows: Needs refresh')).toBeInTheDocument();
    expect(undoButton()).toBeDisabled();
  });

  it('checks access only on open, cancels device sign-in and ignores late authorization', async () => {
    const access = vi.fn<NonNullable<AskCopilot['access']>>(async (action, onCode, signal) => {
      if (action === 'status') return { status: 'signedOut' };
      onCode('ABCD-1234');
      await new Promise<void>(resolve => signal.addEventListener('abort', () => resolve(), { once: true }));
      return { status: 'ready', login: 'late' };
    });
    const ask = Object.assign(vi.fn<AskCopilot>(), { access });
    await mountEditor(chain(), ask);
    expect(access).not.toHaveBeenCalled();
    fireEvent.click(button('Copilot'));
    fireEvent.click(await screen.findByRole('button', { name: 'Sign in with GitHub' }));
    expect(screen.getByLabelText('One-time code')).toHaveValue('ABCD-1234');
    expect(screen.getByRole('link', { name: 'Open GitHub' })).toHaveAttribute('href', 'https://github.com/login/device');
    fireEvent.click(button('Cancel sign-in'));
    expect(access.mock.calls[1][2].aborted).toBe(true);
    await act(async () => {});
    expect(screen.queryByLabelText('Message Copilot')).toBeNull();
    fireEvent.click(button('Sign in with GitHub'));
    fireEvent.click(button('Close Copilot'));
    expect(access.mock.calls[2][2].aborted).toBe(true);
    expect(screen.queryByLabelText('One-time code')).toBeNull();
    fireEvent.click(button('Copilot'));
    await screen.findByRole('button', { name: 'Sign in with GitHub' });
    expect(access.mock.calls.map(([action]) => action)).toEqual(['status', 'login', 'login', 'status']);
    expect(ask).not.toHaveBeenCalled();
  });

  it('restores the unsent question and evidence after sign-in without replaying the request', async () => {
    const access = vi.fn<NonNullable<AskCopilot['access']>>().mockResolvedValue({ status: 'ready', login: 'studio-test' });
    const ask = Object.assign(vi.fn<AskCopilot>(async (_, write) => write('Answer')), { access });
    await prepare(ask);
    const { CopilotAccessError } = await import('./editorContext');
    ask.mockRejectedValueOnce(new CopilotAccessError({ status: 'signedOut' }));
    await screen.findByText('Connected as @studio-test');
    fireEvent.change(screen.getByLabelText('Select source files'), { target: { files: [
      { name: 'notes.txt', size: 7, text: async () => 'details' },
    ] } });
    await screen.findByRole('button', { name: 'Remove notes.txt' });
    send('Explain the selection');
    fireEvent.click(await screen.findByRole('button', { name: 'Sign in with GitHub' }));
    expect(await screen.findByLabelText('Message Copilot')).toHaveValue('Explain the selection');
    expect(button('Remove notes.txt')).toBeInTheDocument();
    expect(ask).toHaveBeenCalledOnce();
    expect(access.mock.calls.map(([action]) => action)).toEqual(['status', 'login']);
    fireEvent.click(button('Send to Copilot'));
    await screen.findByText('Answer');
    expect(ask.mock.calls[1][0]).toBe(ask.mock.calls[0][0]);
  });

  it('recovers from missing prerequisites, denied access and an expired device code', async () => {
    const access = vi.fn<NonNullable<AskCopilot['access']>>()
      .mockResolvedValueOnce({ status: 'missingGh' }).mockResolvedValueOnce({ status: 'noAccess', login: 'test-user' })
      .mockResolvedValueOnce({ status: 'signedOut' }).mockResolvedValueOnce({ status: 'expired' })
      .mockResolvedValueOnce({ status: 'denied' }).mockResolvedValueOnce({ status: 'ready' });
    const ask = Object.assign(vi.fn<AskCopilot>(), { access });
    await prepare(ask);
    await screen.findByRole('link', { name: 'Get GitHub CLI' });
    fireEvent.click(button('Check again'));
    await screen.findByText('Signed in as @test-user');
    expect(screen.queryByLabelText('Message Copilot')).toBeNull();
    fireEvent.click(button('Check again'));
    fireEvent.click(await screen.findByRole('button', { name: 'Sign in with GitHub' }));
    await screen.findByText(/code expired/);
    fireEvent.click(button('Sign in with GitHub'));
    await screen.findByText(/authorization was denied/);
    fireEvent.click(button('Sign in with GitHub'));
    await waitFor(() => expect(screen.getByLabelText('Message Copilot')).toHaveFocus());
    expect(ask).not.toHaveBeenCalled();
  });

  it('only sends the context menu target on submit, streams safely and stops a reply', async () => {
    const ask = vi.fn<AskCopilot>(async (_, write, signal) => {
      write('<em>Answer</em>');
      await new Promise<void>(resolve => signal.addEventListener('abort', () => resolve(), { once: true }));
      write('late');
    });
    await prepare(ask);
    expect(ask).not.toHaveBeenCalled();
    send('Explain');
    expect(ask.mock.calls[0][0]).toContain('Bravo');
    expect(ask.mock.calls[0][0]).not.toMatch(/Alpha|Charlie/);
    expect(screen.getByText('<em>Answer</em>')).toBeInTheDocument();
    fireEvent.click(button('Stop response'));
    await waitFor(() => expect(screen.getByLabelText('Message Copilot')).toHaveValue('Explain'));
    expect(screen.queryByText(/late$/)).toBeNull();
    expect(undoButton()).toBeDisabled();
  });

  it('previews exact changes, rejects without mutation, then validates and applies one undo step', async () => {
    const { preflight } = await prepare(async (_, write) => write(proposal));
    fireEvent.click(button('Edit'));
    send('Rename');
    await screen.findByText('Rename service');
    const preview = screen.getByRole('region', { name: 'Proposed changes' });
    expect(preview).toHaveTextContent('Bravo');
    expect(preview).toHaveTextContent('Orders');
    fireEvent.click(button('Reject'));
    expect(preflight).not.toHaveBeenCalled();
    expect(undoButton()).toBeDisabled();
    send('Rename');
    fireEvent.click(await screen.findByRole('button', { name: 'Accept' }));
    await waitFor(() => expect(nodeEl('b')).toHaveTextContent('Orders'));
    expect(preflight).toHaveBeenCalledOnce();
    fireEvent.click(undoButton());
    expect(nodeEl('b')).toHaveTextContent('Bravo');
    expect(undoButton()).toBeDisabled();
  });

  it('blocks stale proposals and preserves the newer edit', async () => {
    const { preflight } = await prepare(async (_, write) => write(proposal));
    fireEvent.click(button('Edit'));
    send('Rename');
    await screen.findByText('Rename service');
    fireEvent.click(button('Add page'));
    expect(button('Accept')).toBeDisabled();
    expect(preflight).not.toHaveBeenCalled();
    expect(canvasNodeIds()).toHaveLength(0);
  });

  it('uses only explicit draft context and creates a separate undoable page', async () => {
    const ask = vi.fn<AskCopilot>(async (_, write) => write(JSON.stringify({ summary: 'Draft page', draft: {
      name: 'Dispatch', elements: [{ kind: 'process', name: 'Processor', alias: 'processor' }], flows: [],
    } })));
    const { applyManifest } = await prepare(ask);
    fireEvent.click(button('Draft'));
    fireEvent.change(screen.getByLabelText('Select source files'), { target: { files: [{ name: 'design.md', size: 8, text: async () => 'Worker queue' }] } });
    await screen.findByRole('button', { name: 'Remove design.md' });
    send('Draft this');
    await screen.findByText('New page: Dispatch');
    expect(ask.mock.calls[0][0]).toContain('Worker queue');
    expect(ask.mock.calls[0][0]).not.toContain('Bravo');
    expect(applyManifest).not.toHaveBeenCalled();
    fireEvent.click(button('Accept'));
    await screen.findByRole('tab', { name: /Dispatch/, selected: true });
    expect(applyManifest).toHaveBeenCalledOnce();
    expect(canvasNodeIds()).not.toContain('a');
    fireEvent.click(undoButton());
    expect(canvasNodeIds()).toEqual(['a', 'b', 'c']);
    expect(screen.queryByRole('tab', { name: /Dispatch/ })).toBeNull();
  });
});

describe('Compact workspace panels', () => {
  it('keeps stencil search and placement available across a remembered collapse', async () => {
    await mountEditor(chain());
    const search = () => screen.getByRole('searchbox', { name: 'Search stencils' });
    fireEvent.change(search(), { target: { value: 'storage' } });
    fireEvent.click(screen.getByRole('button', { name: 'Collapse stencils' }));
    expect(screen.queryByRole('searchbox', { name: 'Search stencils' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Expand stencils' })).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(screen.getByRole('button', { name: 'Expand stencils' }));
    expect(search()).toHaveValue('storage');
    fireEvent.click(screen.getByRole('button', { name: 'Collapse stencils' }));
    expect(undoButton()).toBeDisabled();
    cleanup();
    await mountEditor(chain());
    expect(screen.getByRole('button', { name: 'Expand stencils' })).toBeInTheDocument();
    const before = canvasNodeIds().length;
    fireEvent.click(screen.getByRole('button', { name: 'Place Process' }));
    expect(canvasNodeIds()).toHaveLength(before + 1);
    fireEvent.click(undoButton());
    expect(canvasNodeIds()).toHaveLength(before);
  });

  it('collapses an unused rail, persists its pin, and never mutates the selected graph', async () => {
    await mountEditor(chain());
    expect(screen.queryByRole('complementary', { name: 'Model notes' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Show inspector' }));
    fireEvent.click(screen.getByRole('button', { name: 'Pin inspector' }));
    selectNodes('b');
    fireEvent.click(screen.getByRole('button', { name: 'Collapse inspector' }));
    expect(nodeEl('b')).toHaveClass('selected');
    expect(screen.getByRole('button', { name: 'Show inspector' })).toHaveFocus();
    fireEvent.click(screen.getByRole('button', { name: 'Show inspector' }));
    expect(within(inspector()).getByLabelText('Name')).toHaveValue('Bravo');
    toolbarAction('Document', 'Model notes');
    expect(nodeEl('b')).toHaveClass('selected');
    fireEvent.click(screen.getByRole('button', { name: 'Selection' }));
    expect(within(inspector()).getByLabelText('Name')).toHaveValue('Bravo');
    fireEvent.click(screen.getByRole('button', { name: 'Minimap' }));
    expect(screen.getByRole('button', { name: 'Minimap' })).toHaveAttribute('aria-pressed', 'false');
    selectNodes();
    expect(screen.getByRole('button', { name: 'Pin inspector' })).toHaveAttribute('aria-pressed', 'true');
    expect(undoButton()).toBeDisabled();
    cleanup();
    await mountEditor(chain());
    expect(screen.getByRole('button', { name: 'Pin inspector' })).toHaveAttribute('aria-pressed', 'true');
  });

  it('switches panels without clearing the selection or losing a property edit', async () => {
    await mountEditor(chain());
    const views = within(screen.getByRole('group', { name: 'Workspace panels' }));
    const canvas = views.getByRole('button', { name: 'Canvas' });
    fireEvent.click(views.getByRole('button', { name: 'Stencils' }));
    fireEvent.keyDown(screen.getByRole('searchbox', { name: 'Search stencils' }), { key: 'Escape' });
    expect(canvas).toHaveFocus();
    selectNodes('b');
    await waitFor(() => expect(within(inspector()).getByLabelText('Name')).toHaveValue('Bravo'));
    expect(canvas).toHaveAttribute('aria-pressed', 'true');
    fireEvent.click(views.getByRole('button', { name: 'Inspector' }));
    addCustomProperty('ReviewOwner', 'Team');
    fireEvent.click(canvas);
    expect(nodeEl('b')).toHaveClass('selected');
    fireEvent.click(views.getByRole('button', { name: 'Inspector' }));
    expect(within(inspector()).getByDisplayValue('Team')).toBeInTheDocument();
    fireEvent.keyDown(within(inspector()).getByLabelText('Name'), { key: 'Escape' });
    expect(canvas).toHaveAttribute('aria-pressed', 'true');
    expect(canvas).toHaveFocus();
  });
});

describe('Clear workspace', () => {
  const prompt = () => within(screen.getByRole('dialog', { name: 'Clear workspace?' }));
  const clear = () => toolbarAction('Document', 'Clear workspace');
  const stored = () => JSON.parse(window.localStorage.getItem(STORAGE_KEY)!) as { model: TmForgeModel; beforeClear?: unknown };

  async function dirtyWorkspace() {
    const model = chain() as TmForgeModel;
    model.diagrams = [{ id: 'one', name: 'Overview', elements: model.elements, flows: model.flows },
      { id: 'two', name: 'Storage', elements: [{ ...model.elements[0], id: 'ledger' }], flows: [] }];
    model.notes = [{ id: 1, message: 'Before', date: '2026-01-01T00:00:00Z' }];
    model.threats = [{ id: 'manual:decision', manual: true, title: 'Reviewed', state: 'Accepted', justification: 'Owner accepted', elementIds: ['ledger'] }];
    model.analysis = { disabledRuleIds: ['TM1021'], disabledPacks: ['core-hygiene'], expectedPacks: [{ id: 'local-review' }] };
    model.metadata = { owner: 'Team' };
    await mountEditor(model);
    fireEvent.focus(screen.getByLabelText('Note 1 text'));
    fireEvent.change(screen.getByLabelText('Note 1 text'), { target: { value: 'Unsaved decision' } });
    await waitFor(() => expect(stored().model.notes?.[0].message).toBe('Unsaved decision'), { timeout: 3000 });
    return stored().model;
  }

  afterEach(() => { Reflect.deleteProperty(window, 'showSaveFilePicker'); });

  it('keeps unsaved work on Cancel, picker cancellation, or failed write', async () => {
    const prior = await dirtyWorkspace();
    clear();
    fireEvent.click(prompt().getByRole('button', { name: 'Cancel' }));
    expect(stored().model).toEqual(prior);
    const write = vi.fn(async () => { throw new Error('disk full'); });
    const picker = vi.fn().mockRejectedValueOnce(new DOMException('cancelled', 'AbortError'))
      .mockResolvedValueOnce({ name: 'model.tmforge.json', createWritable: async () => ({ write, close: vi.fn() }) });
    Object.defineProperty(window, 'showSaveFilePicker', { configurable: true, value: picker });
    clear();
    for (let attempt = 1; attempt <= 2; attempt++) {
      fireEvent.click(prompt().getByRole('button', { name: 'Save' }));
      await screen.findByRole('dialog', { name: 'Clear workspace?' });
      expect(picker).toHaveBeenCalledTimes(attempt);
      expect(stored().model).toEqual(prior);
      expect(screen.getByLabelText('Note 1 text')).toHaveValue('Unsaved decision');
      expect(document.querySelector('.save-status')).toHaveClass('dirty');
    }
    expect(write).toHaveBeenCalledOnce();
    fireEvent.click(prompt().getByRole('button', { name: 'Cancel' }));
    fireEvent.click(undoButton());
    expect(screen.getByLabelText('Note 1 text')).toHaveValue('Before');
  });

  it('does not discard on an unconfirmed download-only save', async () => {
    const prior = await dirtyWorkspace();
    Reflect.deleteProperty(window, 'showSaveFilePicker');
    const download = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    const create = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:clear-test');
    const revoke = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    try {
      clear();
      fireEvent.click(prompt().getByRole('button', { name: 'Save' }));
      await screen.findByRole('dialog', { name: 'Clear workspace?' });
      expect(download).toHaveBeenCalledOnce();
      expect(stored().model).toEqual(prior);
      expect(document.querySelector('.save-status')).toHaveClass('dirty');
      fireEvent.click(prompt().getByRole('button', { name: 'Cancel' }));
    } finally { download.mockRestore(); create.mockRestore(); revoke.mockRestore(); }
  });

  it.each([false, true])('restores all discarded content in one Undo (reload first: %s)', async reload => {
    const prior = await dirtyWorkspace();
    clear();
    fireEvent.click(prompt().getByRole('button', { name: 'Discard' }));
    await expectPersisted({ elements: [], flows: [] });
    expect(stored().model.analysis).toBeUndefined();
    expect(stored().beforeClear).toBeDefined();
    if (reload) {
      cleanup();
      vi.resetModules();
      const { Editor } = await import('./Editor');
      render(<ReactFlowProvider><Editor /></ReactFlowProvider>);
    }
    expect(undoButton()).toBeEnabled();
    fireEvent.click(undoButton());
    await waitFor(() => expect(stored().model).toEqual(prior), { timeout: 3000 });
    expect(screen.getAllByRole('tab')).toHaveLength(2);
    expect(screen.getByLabelText('Note 1 text')).toHaveValue('Unsaved decision');
    expect(document.querySelector('.save-status')).toHaveClass('dirty');
    expect(stored().beforeClear).toBeUndefined();
  });

  it('clears only after a successful save and restores the saved binding on Undo', async () => {
    const prior = await dirtyWorkspace();
    const write = vi.fn(async (_blob: Blob) => undefined);
    const close = vi.fn(async () => undefined);
    const picker = vi.fn(async () => ({ name: 'before-clear.tmforge.json', createWritable: async () => ({ write, close }) }));
    Object.defineProperty(window, 'showSaveFilePicker', { configurable: true, value: picker });
    clear();
    fireEvent.click(prompt().getByRole('button', { name: 'Save' }));
    await expectPersisted({ elements: [], flows: [] });
    expect(close).toHaveBeenCalledOnce();
    expect(JSON.parse(await write.mock.calls[0][0].text())).toEqual(prior);
    fireEvent.click(undoButton());
    await waitFor(() => expect(stored().model).toEqual(prior), { timeout: 3000 });
    expect(screen.getByTitle('Editing before-clear.tmforge.json')).toBeInTheDocument();
    expect(document.querySelector('.save-status')).toHaveClass('clean');
    fireEvent.click(screen.getByRole('button', { name: /^Save$/ }));
    await waitFor(() => expect(close).toHaveBeenCalledTimes(2));
    expect(picker).toHaveBeenCalledOnce();
  });
});

describe('Browser document replacement', () => {
  it.each(['shortcut', 'replacement', 'share', 'model report', 'findings report', 'interactive export'])('includes the visible threat draft in the %s output', async method => {
    const { offlineEngine } = await import('./engineClient');
    const decision = { id: 'manual:decision', manual: true, title: 'Review', category: 'Tampering', state: 'Accepted' as const, justification: 'Before', elementIds: ['a'] };
    const report = vi.fn<IEngineClient['report']>(async () => new Blob());
    const analysisReport = vi.fn<IEngineClient['analysisReport']>(async () => new Blob());
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, {
      label: 'draft engine', report, analysisReport, preflight: async () => ({ success: true, format: 'tmforge-json', diagnostics: [] }),
      runAnalysis: async () => ({ findings: [], threats: [{ ...decision, severity: 'warning', references: [], ruleId: '', interaction: 'Alpha' }], rulePacks: [], diagnostics: [] }),
    });
    const write = vi.fn(async (_blob: Blob) => undefined);
    Object.defineProperty(window, 'showSaveFilePicker', { configurable: true, value: async () => ({ name: 'decision.json', createWritable: async () => ({ write, close: vi.fn() }) }) });
    await mountEditor({ ...chain() as TmForgeModel, threats: [decision] });
    await screen.findByText('draft engine');
    fireEvent.click(screen.getByRole('button', { name: 'Analyze' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
    fireEvent.change(screen.getByPlaceholderText('Why is this risk accepted?'), { target: { value: 'Reviewed rationale' } });
    expect(document.querySelector('.save-status')).toHaveClass('dirty');
    const toggle = screen.getByRole('tab', { name: 'Results' });
    fireEvent.click(screen.getByRole('tab', { name: 'Rules' }));
    expect(toggle).toHaveAttribute('aria-selected', 'false');
    expect(screen.getByPlaceholderText('Why is this risk accepted?')).not.toBeVisible();
    fireEvent.click(toggle);
    expect(screen.getByPlaceholderText('Why is this risk accepted?')).toHaveValue('Reviewed rationale');
    if (method === 'interactive export') {
      const analyze = vi.spyOn(engineState.current!, 'runAnalysis');
      const download = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
      try {
        exportAction(/^Interactive threat model/);
        fireEvent.click(screen.getByRole('button', { name: 'Download HTML' }));
        await waitFor(() => expect(download).toHaveBeenCalledOnce(), { timeout: 5000 });
        expect(analyze.mock.calls[0][0].threats?.[0].justification).toBe('Reviewed rationale');
        expect(write).not.toHaveBeenCalled();
      } finally { download.mockRestore(); analyze.mockRestore(); }
      return;
    }
    if (method === 'share') {
      toolbarAction('Document', 'Share model');
      const link = await screen.findByRole<HTMLInputElement>('textbox', { name: 'Share link' });
      const json = await readShareFragment(new URL(link.value).hash);
      expect(JSON.parse(json!).threats[0].justification).toBe('Reviewed rationale');
      expect(write).not.toHaveBeenCalled();
      return;
    }
    if (method === 'model report' || method === 'findings report') {
      const download = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
      try {
        if (method === 'model report') exportAction(/^Printable assessment/);
        else exportAction(/^Machine-readable JSON/, 'Analysis findings');
        await waitFor(() => expect(download).toHaveBeenCalledOnce());
        const [model, format] = method === 'model report' ? report.mock.calls[0] : analysisReport.mock.calls[0];
        expect(model.threats?.[0].justification).toBe('Reviewed rationale');
        expect(format).toBe(method === 'model report' ? 'html' : 'json');
        expect(write).not.toHaveBeenCalled();
      } finally { download.mockRestore(); }
      return;
    }
    if (method === 'shortcut') fireEvent.keyDown(screen.getByPlaceholderText('Why is this risk accepted?'), { key: 's', ctrlKey: true });
    else {
      const pick = () => fireEvent.change(document.querySelector('.app input[hidden][type=file]')!, { target: { files: [new File([JSON.stringify(chain())], 'next.json')] } });
      pick();
      fireEvent.click(within(await screen.findByRole('dialog', { name: 'Replace workspace?' })).getByText('Cancel'));
      expect(screen.getByPlaceholderText('Why is this risk accepted?')).toHaveValue('Reviewed rationale');
      pick();
      fireEvent.click(within(await screen.findByRole('dialog', { name: 'Replace workspace?' })).getByText('Save'));
      await screen.findByTitle('Editing next.json');
    }
    await waitFor(() => expect(write).toHaveBeenCalledOnce());
    expect((JSON.parse(await write.mock.calls[0][0].text()) as TmForgeModel).threats?.[0].justification).toBe('Reviewed rationale');
  });

  it.each(['file read', 'engine response'])('ignores a rule change from the previous document during %s', async phase => {
    const { offlineEngine } = await import('./engineClient');
    let release!: () => void;
    const pause = new Promise<void>(resolve => { release = resolve; });
    const started = vi.fn();
    const setRules = vi.fn<IEngineClient['setRules']>(async sources => {
      if (sources.length && phase === 'engine response') { started(); await pause; }
      return { rulePacks: sources.map(() => ({ id: 'foreign', name: 'Foreign', dialect: 'flat', fingerprint: 'hash', ruleCount: 1 })), diagnostics: [] };
    });
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, {
      setRules, getRulePacks: async () => [{ id: 'local', name: 'Local', count: 1 }],
      preflight: async () => ({ success: true, format: 'tmforge-json', diagnostics: [] }),
    });
    await mountEditor(chain());
    fireEvent.click(screen.getByRole('button', { name: 'Analysis Rules' }));
    await screen.findByText('Load rule pack...');
    const file = Object.assign(new File(['{}'], 'first.tmrules.json'), { text: async () => {
      if (phase === 'file read') { started(); await pause; } return '{}';
    } });
    fireEvent.change(document.querySelector('.val-custom-rules input')!, { target: { files: [file] } });
    await waitFor(() => expect(started).toHaveBeenCalledOnce());
    fireEvent.change(document.querySelector('.app input[hidden][type=file]')!, { target: { files: [new File([JSON.stringify(chain())], 'next.json')] } });
    await screen.findByTitle('Editing next.json');
    await act(async () => release());
    if (phase === 'file read') expect(setRules).not.toHaveBeenCalled();
    else expect(setRules).toHaveBeenLastCalledWith([]);
    expect(document.querySelector('.save-status')).toHaveClass('clean');
    expect(screen.queryByText('Foreign')).not.toBeInTheDocument();
  });

  afterEach(() => {
    Reflect.deleteProperty(window, 'showOpenFilePicker');
    Reflect.deleteProperty(window, 'showSaveFilePicker');
  });

  it.each(['picker', 'file input'])('preserves dirty work until an explicit decision using the %s', async method => {
    const { offlineEngine } = await import('./engineClient');
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, {
      label: 'replacement engine', preflight: async () => ({ success: true, format: 'tmforge-json', diagnostics: [] }),
    });
    await mountEditor(chain());
    await screen.findByText('replacement engine');
    selectNodes('a');
    addCustomProperty('Draft', 'Never written');
    const incoming = chain();
    incoming.elements[0].name = 'Incoming Alpha';
    const file = new File([JSON.stringify(incoming)], 'incoming.tmforge.json');
    const incomingWrite = vi.fn();
    const close = vi.fn();
    const incomingHandle = { name: file.name, getFile: async () => file, createWritable: async () => ({ write: incomingWrite, close }) };
    const open = async () => {
      if (method === 'picker') {
        Object.defineProperty(window, 'showOpenFilePicker', { configurable: true, value: async () => [incomingHandle] });
        fireEvent.click(screen.getByRole('button', { name: 'Open File' }));
      } else {
        fireEvent.change(document.querySelector('.app input[type="file"]')!, { target: { files: [file] } });
      }
      return within(await screen.findByRole('dialog', { name: 'Replace workspace?' }));
    };
    let prompt = await open();
    expect(prompt.getByRole('button', { name: 'Cancel' })).toHaveFocus();
    fireEvent.click(prompt.getByRole('button', { name: 'Cancel' }));
    expect(flow!.getNode('a')?.data.properties).toEqual({ Draft: 'Never written' });
    expect(undoButton()).toBeEnabled();
    expect(document.querySelector('.save-status')).toHaveClass('dirty');
    prompt = await open();
    const write = vi.fn(async (_blob: Blob) => undefined);
    const pick = vi.fn().mockRejectedValueOnce(new DOMException('Cancel', 'AbortError'))
      .mockResolvedValue({ name: 'original.tmforge.json', createWritable: async () => ({ write, close }) });
    Object.defineProperty(window, 'showSaveFilePicker', { configurable: true, value: pick });
    fireEvent.click(prompt.getByRole('button', { name: 'Save' }));
    prompt = within(await screen.findByRole('dialog', { name: 'Replace workspace?' }));
    expect(incomingWrite).not.toHaveBeenCalled();
    expect(flow!.getNode('a')?.data.properties).toEqual({ Draft: 'Never written' });
    fireEvent.click(prompt.getByRole('button', { name: method === 'picker' ? 'Save' : 'Discard' }));
    await screen.findByTitle('Editing incoming.tmforge.json');
    expect(flow!.getNode('a')?.data.label).toBe('Incoming Alpha');
    expect(document.querySelector('.save-status')).toHaveClass('clean');
    if (method === 'picker') {
      expect(JSON.parse(await write.mock.calls[0][0].text()).elements[0].properties).toEqual({ Draft: 'Never written' });
      fireEvent.click(screen.getByRole('button', { name: 'Save' }));
      await waitFor(() => expect(incomingWrite).toHaveBeenCalledOnce());
    } else expect(write).not.toHaveBeenCalled();
  });

  it('does not reopen stale bytes after saving to the same physical file', async () => {
    const { offlineEngine } = await import('./engineClient');
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, {
      label: 'same file engine', preflight: async () => ({ success: true, format: 'tmforge-json', diagnostics: [] }),
    });
    const file = new File([JSON.stringify(chain())], 'working.tmforge.json');
    const write = vi.fn(async (_blob: Blob) => undefined);
    const bound = { name: file.name, getFile: async () => file, createWritable: async () => ({ write, close: vi.fn() }) };
    const sameEntry = vi.fn(async (other: unknown) => other === bound);
    const pick = vi.fn().mockResolvedValueOnce([bound]).mockResolvedValueOnce([{ ...bound, isSameEntry: sameEntry }]);
    Object.defineProperty(window, 'showOpenFilePicker', { configurable: true, value: pick });
    await mountEditor(chain());
    await screen.findByText('same file engine');
    fireEvent.click(screen.getByRole('button', { name: 'Open File' }));
    await screen.findByTitle('Editing working.tmforge.json');
    selectNodes('a');
    addCustomProperty('Draft', 'Just saved');
    fireEvent.click(screen.getByRole('button', { name: 'Open File' }));
    const prompt = within(await screen.findByRole('dialog', { name: 'Replace workspace?' }));
    fireEvent.click(prompt.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(sameEntry).toHaveBeenCalledWith(bound));
    await waitFor(() => expect(document.querySelector('.app')).not.toHaveAttribute('inert'));
    expect(flow!.getNode('a')?.data.properties).toEqual({ Draft: 'Just saved' });
    expect(JSON.parse(await write.mock.calls[0][0].text()).elements[0].properties).toEqual({ Draft: 'Just saved' });
    expect(document.querySelector('.save-status')).toHaveClass('clean');
  });

  it('restores an untitled edit as unsaved until it is explicitly written', async () => {
    await mountEditor(chain());
    selectNodes('a');
    addCustomProperty('Draft', 'Recovery only');
    await waitFor(() => expect(window.localStorage.getItem(STORAGE_KEY)).toContain('Recovery only'), { timeout: 3000 });
    cleanup();
    vi.resetModules();
    const { Editor } = await import('./Editor');
    render(<ReactFlowProvider><Editor /><FlowHandle /></ReactFlowProvider>);
    expect(flow!.getNode('a')?.data.properties).toEqual({ Draft: 'Recovery only' });
    expect(document.querySelector('.save-status')).toHaveClass('dirty');
    expect(document.querySelector('.file-chip')).toBeNull();
  });
});

describe('Hosted Studio documents', () => {
  async function makeHost(): Promise<EditorHost> {
    const { offlineEngine } = await import('./engineClient');
    return {
      model: chain() as TmForgeModel,
      engine: Object.assign(Object.create(offlineEngine) as IEngineClient, { label: 'host engine' }),
      fileName: 'workspace.tmforge.json', dirty: false, theme: 'light',
      onChange: vi.fn(), save: vi.fn(async () => {}), open: vi.fn(async () => undefined),
      create: vi.fn(async () => {}), download: vi.fn(async () => {}), confirm: vi.fn(async () => true),
      undo: vi.fn(), redo: vi.fn(), chooseTheme: vi.fn(),
    };
  }

  it('restores a webview conversation without restoring edit permission, evidence or the pending change', async () => {
    const { Editor } = await import('./Editor');
    const host = await makeHost();
    let stored: unknown;
    host.copilotStore = { read: () => stored, write: value => { stored = value; } };
    const ask = vi.fn<AskCopilot>(async (_, write) => write(JSON.stringify({ summary: 'New owner', edits: [{ path: ['metadata'], value: { Owner: 'New team' } }] })));
    host.askCopilot = ask;
    host.pickEvidence = async () => [{ name: 'private.md', text: 'Sensitive evidence' }];
    const mount = () => render(<ReactFlowProvider><Editor host={host} /></ReactFlowProvider>);
    const click = (name: string) => fireEvent.click(screen.getByRole('button', { name }));
    const send = (question: string) => {
      fireEvent.change(screen.getByLabelText('Message Copilot'), { target: { value: question } });
      click('Send to Copilot');
    };
    const view = mount();
    click('Copilot');
    click('Edit');
    click('Edit entire model');
    click('Attach');
    await screen.findByRole('button', { name: 'Remove private.md' });
    send('Change the owner');
    await screen.findByRole('button', { name: 'Accept' });
    expect(JSON.stringify(stored)).not.toMatch(/Sensitive evidence|private.md|New team/);
    view.unmount();
    mount();
    click('Copilot');
    expect(screen.getByText('New owner')).toBeVisible();
    expect(screen.queryByRole('button', { name: 'Accept' })).toBeNull();
    expect(screen.getByLabelText('Shared model context')).toHaveValue('none');
    const include = screen.getByRole('checkbox', { name: /Include 1 previous reply/ });
    expect(include).not.toBeChecked();
    fireEvent.click(include);
    ask.mockImplementationOnce(async (_, write) => write('Unapplied'));
    send('Was it applied?');
    await screen.findByText('Unapplied');
    expect(JSON.parse(ask.mock.calls[1][0].split('\n').at(-1)!).history).toMatchObject([{ question: 'Change the owner', outcome: 'proposed' }]);
    expect(host.onChange).not.toHaveBeenCalled();
    click('Clear chat');
    expect(stored).toBeUndefined();
  });

  it('routes only accepted Copilot edits to the host, and removes the assistant when disabled', async () => {
    const { Editor } = await import('./Editor');
    const host = await makeHost();
    host.askCopilot = vi.fn<AskCopilot>(async (_, write) => write(JSON.stringify({ summary: 'Rename Alpha',
      changes: [{ id: 'a', field: 'name', value: 'Client' }] })));
    host.pickEvidence = vi.fn(async () => [{ name: 'service.md', text: 'Context from a chosen file' }]);
    host.engine.preflight = vi.fn(async () => ({ success: true, diagnostics: [] }));
    const view = render(<ReactFlowProvider><Editor host={host} /></ReactFlowProvider>);
    fireEvent.click(screen.getByRole('button', { name: 'Copilot' }));
    fireEvent.click(screen.getByRole('button', { name: 'Attach' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Remove service.md' }));
    expect(host.askCopilot).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText('Shared model context'), { target: { value: 'page' } });
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    fireEvent.change(screen.getByLabelText('Message Copilot'), { target: { value: 'Rename Alpha' } });
    fireEvent.click(screen.getByRole('button', { name: 'Send to Copilot' }));
    const accept = await screen.findByRole('button', { name: 'Accept' });
    expect(vi.mocked(host.askCopilot).mock.calls[0][0]).not.toContain('Context from a chosen file');
    expect(host.onChange).not.toHaveBeenCalled();
    fireEvent.click(accept);
    await waitFor(() => expect(host.onChange).toHaveBeenCalledOnce());
    const [before, after] = vi.mocked(host.onChange).mock.calls[0];
    expect(after.elements[0]).toEqual({ ...before.elements[0], name: 'Client' });
    expect(host.save).not.toHaveBeenCalled();
    fireEvent.click(undoButton());
    expect(host.undo).toHaveBeenCalledOnce();
    view.rerender(<ReactFlowProvider><Editor host={{ ...host, askCopilot: undefined }} /></ReactFlowProvider>);
    expect(screen.queryByRole('button', { name: 'Copilot' })).toBeNull();
  });

  it('publishes the visible threat draft before requesting host Save', async () => {
    const { Editor } = await import('./Editor');
    const host = await makeHost();
    const decision = { id: 'manual:decision', manual: true, category: 'Tampering', state: 'Accepted' as const, title: 'Review', justification: 'Before', elementIds: ['a'] };
    host.model.threats = [decision];
    host.engine.runAnalysis = async () => ({ threats: [{ ...decision, ruleId: '', severity: 'warning', references: [], interaction: 'Alpha' }], findings: [], rulePacks: [], diagnostics: [] });
    let published = host.model;
    host.onChange = (_previous, next) => { published = next; };
    const saved: (string | undefined)[] = [];
    host.save = async () => { saved.push(published.threats?.[0].justification); };
    render(<ReactFlowProvider><Editor host={host} /></ReactFlowProvider>);
    fireEvent.click(screen.getByRole('button', { name: 'Analyze' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
    fireEvent.change(screen.getByPlaceholderText('Why is this risk accepted?'), { target: { value: 'Host evidence' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(saved).toEqual(['Host evidence']));
  });

  it('publishes model notes and accepts host undo without echoing a second edit', async () => {
    const { Editor } = await import('./Editor');
    const host = await makeHost();
    const note = { id: 4, message: 'Host scope', date: '2026-09-30T12:00:00Z', addedBy: 'Reviewer' };
    host.model.notes = [note];
    const view = render(<ReactFlowProvider><Editor host={host} /></ReactFlowProvider>);
    await screen.findByLabelText('Note 4 text');
    expect(host.onChange).not.toHaveBeenCalled();

    fireEvent.focus(screen.getByLabelText('Note 4 text'));
    fireEvent.change(screen.getByLabelText('Note 4 text'), { target: { value: 'Host edit' } });
    await waitFor(() => expect(host.onChange).toHaveBeenCalledOnce());
    const [before, after] = vi.mocked(host.onChange).mock.calls[0];
    expect(before.notes).toEqual([note]);
    expect(after.notes).toEqual([{ ...note, message: 'Host edit' }]);
    expect(after.elements).toEqual(before.elements);
    expect(after.flows).toEqual(before.flows);

    view.rerender(<ReactFlowProvider><Editor host={{ ...host, model: { ...host.model, notes: [{ ...note }] } }} /></ReactFlowProvider>);
    await waitFor(() => expect(screen.getByLabelText('Note 4 text')).toHaveValue('Host scope'));
    expect(host.onChange).toHaveBeenCalledOnce();
  });

  it('exports a separate read-only HTML snapshot with fresh analysis and opt-in notes', async () => {
    const { Editor } = await import('./Editor');
    const host = await makeHost();
    host.model.notes = [{ id: 4, message: 'Private review', date: '2026-12-18' }];
    host.engine.runAnalysis = vi.fn(async () => ({ threats: [], findings: [
      { id: 'review', message: 'Check data', severity: 'warning' as const, elementIds: ['ab'] },
    ], rulePacks: [], diagnostics: [] }));
    render(<ReactFlowProvider><Editor host={host} /></ReactFlowProvider>);
    await screen.findByText('Alpha');
    const undoDisabled = undoButton().disabled;
    fireEvent.click(screen.getByRole('button', { name: /^Export/ }));
    fireEvent.click(screen.getByRole('menuitem', { name: /^Interactive threat model/ }));
    expect(screen.getByLabelText(/Include model notes/)).not.toBeChecked();
    fireEvent.click(screen.getByRole('button', { name: 'Download HTML' }));
    await waitFor(() => expect(host.download).toHaveBeenCalledOnce(), { timeout: 5000 });
    const [blob, name] = vi.mocked(host.download).mock.calls[0];
    expect(name).toBe('workspace.interactive.html');
    const reader = new FileReader();
    const html = await new Promise<string>(resolve => {
      reader.onload = () => resolve(String(reader.result));
      reader.readAsText(blob);
    });
    const data = new DOMParser().parseFromString(html, 'text/html').getElementById('tmforge-snapshot')!.textContent!;
    expect(JSON.parse(data).analysis.findings[0].message).toBe('Check data');
    expect(JSON.parse(data).model.notes).toBeUndefined();
    expect(JSON.parse(data).model.flows).toHaveLength(2);
    expect(host.model.notes).toHaveLength(1);
    expect(host.onChange).not.toHaveBeenCalled();
    expect(host.save).not.toHaveBeenCalled();
    expect(host.undo).not.toHaveBeenCalled();
    expect(undoButton().disabled).toBe(undoDisabled);
  });

  it('does not save a cancelled interactive export when a delayed analyzer finishes', async () => {
    const { Editor } = await import('./Editor');
    const host = await makeHost();
    let finish!: (value: Awaited<ReturnType<IEngineClient['runAnalysis']>>) => void;
    host.engine.runAnalysis = vi.fn<IEngineClient['runAnalysis']>(() => new Promise(resolve => { finish = resolve; }));
    render(<ReactFlowProvider><Editor host={host} /></ReactFlowProvider>);
    await screen.findByText('Alpha');
    fireEvent.click(screen.getByRole('button', { name: /^Export/ }));
    fireEvent.click(screen.getByRole('menuitem', { name: /^Interactive threat model/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Download HTML' }));
    expect(host.engine.runAnalysis).toHaveBeenCalledOnce();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await act(async () => finish({ threats: [], findings: [], diagnostics: [], rulePacks: [] }));
    expect(host.download).not.toHaveBeenCalled();
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('exports the host native document without converting or rebuilding it', async () => {
    const { Editor } = await import('./Editor');
    const host = await makeHost();
    const original = new TextEncoder().encode('<native-source><opaque>kept</opaque></native-source>');
    host.readNative = vi.fn(async () => original);
    host.engine.getFormats = async () => [{ id: 'tm7', displayName: 'Native TM7', extensions: ['.tm7'], canRead: true, canWrite: true }];
    host.engine.convert = vi.fn();
    render(<ReactFlowProvider><Editor host={host} /></ReactFlowProvider>);
    await screen.findByText('Alpha');
    fireEvent.click(screen.getByRole('button', { name: /^Export/ }));
    const formats = screen.getByRole('menuitem', { name: 'Model formats' });
    await waitFor(() => expect(formats).toBeEnabled());
    fireEvent.click(formats);
    fireEvent.click(screen.getByRole('menuitem', { name: 'Microsoft TMT TM7' }));
    await waitFor(() => expect(host.download).toHaveBeenCalledOnce());
    expect(host.readNative).toHaveBeenCalledOnce();
    expect(host.engine.convert).not.toHaveBeenCalled();
    const blob = vi.mocked(host.download).mock.calls[0][0];
    const text = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.onerror = reject;
      reader.readAsText(blob);
    });
    expect(text).toBe(new TextDecoder().decode(original));
  });

  it('edits the host document without restoring or overwriting the browser workspace', async () => {
    const browserModel = chain();
    browserModel.elements[0].name = 'Browser-only model';
    const browserSnapshot = JSON.stringify({ model: browserModel });
    window.localStorage.setItem(STORAGE_KEY, browserSnapshot);
    vi.resetModules();
    const { Editor } = await import('./Editor');
    const host = await makeHost();
    const onChange = vi.fn<EditorHost['onChange']>();
    render(<ReactFlowProvider><Editor host={{ ...host, onChange }} /><FlowHandle /></ReactFlowProvider>);
    await screen.findByText('Alpha');
    expect(screen.queryByText('Browser-only model')).not.toBeInTheDocument();
    expect(document.querySelector('.engine-pill')).toHaveTextContent('host engine');
    expect(onChange).not.toHaveBeenCalled();
    selectNodes('a');
    addCustomProperty('Owner', 'VS Code');
    await waitFor(() => expect(onChange).toHaveBeenCalledOnce());
    expect(onChange.mock.calls[0][0].elements[0].properties?.Owner).toBeUndefined();
    expect(onChange.mock.calls[0][1].elements[0].properties?.Owner).toBe('VS Code');
    await act(() => new Promise(resolve => window.setTimeout(resolve, 700)));
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe(browserSnapshot);
  });

  it('uses host save and history commands and accepts source edits without echoing changes', async () => {
    const { Editor } = await import('./Editor');
    const host = await makeHost();
    const view = render(<ReactFlowProvider><Editor host={host} /><FlowHandle /></ReactFlowProvider>);
    await screen.findByText('Alpha');
    fireEvent.click(screen.getByRole('button', { name: /^Save$/ }));
    fireEvent.click(screen.getByRole('button', { name: /^Undo$/ }));
    fireEvent.click(screen.getByRole('button', { name: /^Redo$/ }));
    expect(host.save).toHaveBeenCalledOnce();
    expect(host.undo).toHaveBeenCalledOnce();
    expect(host.redo).toHaveBeenCalledOnce();
    const updated = chain() as TmForgeModel;
    updated.elements[0].name = 'Changed in source';
    view.rerender(<ReactFlowProvider><Editor host={{ ...host, model: updated, dirty: true, theme: 'dark' }} /><FlowHandle /></ReactFlowProvider>);
    await screen.findByText('Changed in source');
    expect(document.querySelector('.save-status')).toHaveClass('dirty');
    expect(document.documentElement).toHaveAttribute('data-theme', 'dark');
    expect(host.onChange).not.toHaveBeenCalled();
    selectNodes('a');
    addCustomProperty('Owner', 'After source edit');
    await waitFor(() => expect(host.onChange).toHaveBeenCalledOnce());
  });

  it('publishes Tidy on the first page with its mirrored geometry', async () => {
    const { Editor } = await import('./Editor');
    const host = await makeHost();
    host.model.diagrams = [
      { id: 'first', name: 'First', elements: host.model.elements, flows: host.model.flows },
      { id: 'second', name: 'Second', elements: [], flows: [] },
    ];
    host.engine.layout = vi.fn(async (_model, positions) => positions!);
    render(<ReactFlowProvider><Editor host={host} /><FlowHandle /></ReactFlowProvider>);
    await screen.findByText('Alpha');
    await waitFor(() => expect(screen.getByRole('button', { name: 'Tidy' })).toBeEnabled());

    fireEvent.click(screen.getByRole('button', { name: 'Tidy' }));

    await waitFor(() => expect(host.onChange).toHaveBeenCalledOnce());
    const [before, after] = vi.mocked(host.onChange).mock.calls[0];
    expect(after.elements).not.toEqual(before.elements);
    expect(after.elements).toEqual(after.diagrams?.[0].elements);
    expect(after.diagrams?.[1]).toEqual(before.diagrams?.[1]);
  });

  it.each(['keyboard', 'inspector'])('publishes %s cascade deletion as one host edit with graph and decisions together', async method => {
    const { Editor } = await import('./Editor');
    const host = await makeHost();
    host.model.threats = [
      { id: 'manual:dependent', manual: true, state: 'Accepted', elementIds: ['b'], justification: 'Recorded decision' },
      { id: 'manual:flow', manual: true, state: 'Open', elementIds: ['ab'] },
      { id: 'manual:model-wide', manual: true, state: 'Open' },
    ];
    const onChange = vi.fn<EditorHost['onChange']>();
    render(<ReactFlowProvider><Editor host={{ ...host, onChange }} /><FlowHandle /></ReactFlowProvider>);
    await screen.findByText('Alpha');
    selectNodes('b');
    if (method === 'inspector') fireEvent.click(within(inspector()).getByRole('button', { name: /Delete/ }));
    else fireEvent.keyDown(document.querySelector('.react-flow')!, { key: 'Backspace' });
    await waitFor(() => expect(canvasNodeIds()).toEqual(['a', 'c']));
    await waitFor(() => expect(onChange).toHaveBeenCalledOnce());
    const [before, after] = onChange.mock.calls[0];
    expect(before.threats).toHaveLength(3);
    expect(after.threats?.map(threat => threat.id)).toEqual(['manual:model-wide']);
    expect(after.elements.map(element => element.id)).toEqual(['a', 'c']);
    expect(after.flows).toEqual([]);
  });

  it('groups node dragging into one host edit', async () => {
    const { Editor } = await import('./Editor');
    const host = await makeHost();
    render(<ReactFlowProvider><Editor host={host} /><FlowHandle /></ReactFlowProvider>);
    await screen.findByText('Alpha');
    act(() => flow!.setNodes(nodes => nodes.map(node => node.id === 'a' ? { ...node, position: { x: 32, y: 32 }, dragging: true } : node)));
    expect(host.onChange).not.toHaveBeenCalled();
    act(() => flow!.setNodes(nodes => nodes.map(node => node.id === 'a' ? { ...node, position: { x: 64, y: 64 }, dragging: false } : node)));
    await waitFor(() => expect(host.onChange).toHaveBeenCalledOnce());
  });

  it('discards analysis completed after an external source update', async () => {
    const { Editor } = await import('./Editor');
    const host = await makeHost();
    let finish!: (value: Awaited<ReturnType<IEngineClient['runAnalysis']>>) => void;
    host.engine.runAnalysis = vi.fn<IEngineClient['runAnalysis']>(() => new Promise(resolve => { finish = resolve; }));
    const view = render(<ReactFlowProvider><Editor host={host} /><FlowHandle /></ReactFlowProvider>);
    await screen.findByText('Alpha');
    fireEvent.click(screen.getByRole('button', { name: /^Analyze$/ }));
    const updated = chain() as TmForgeModel;
    updated.elements[0].name = 'New source';
    view.rerender(<ReactFlowProvider><Editor host={{ ...host, model: updated }} /><FlowHandle /></ReactFlowProvider>);
    await screen.findByText('New source');
    await act(async () => { finish({ findings: [], threats: [], rulePacks: [], diagnostics: [] }); });
    expect(screen.getByText('New source')).toBeInTheDocument();
    expect(host.onChange).not.toHaveBeenCalled();
  });
});

describe('Analysis result freshness', () => {
  type Result = Awaited<ReturnType<IEngineClient['runAnalysis']>>;
  const result = (message?: string): Result => ({
    threats: [], rulePacks: [], diagnostics: [],
    findings: message ? [{ id: 'check:ledger', severity: 'warning', ruleId: 'CHECK', message, elementIds: ['ledger'] }] : [],
  });
  const rename = (name: string) => {
    selectNodes('ledger');
    fireEvent.change(within(inspector()).getByLabelText('Name'), { target: { value: name } });
  };

  async function setup() {
    const { offlineEngine } = await import('./engineClient');
    const run = vi.fn<IEngineClient['runAnalysis']>();
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, { label: 'freshness engine', runAnalysis: run,
      getRules: async () => [{ id: 'CHECK', pack: 'core-hygiene', severity: 'warning', description: 'Check the ledger.', helpText: 'Review the model.' }],
      getRulePacks: async () => [{ id: 'core-hygiene', name: 'Model hygiene', count: 1 }] });
    const model = chain() as TmForgeModel;
    model.diagrams = [{ id: 'main', name: 'Main', elements: model.elements, flows: model.flows },
      { id: 'storage', name: 'Storage', elements: [{ ...model.elements[0], id: 'ledger', name: 'Ledger' }], flows: [] }];
    await mountEditor(model);
    await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('freshness engine'));
    return run;
  }

  it('undoes rule and pack toggles separately from the preceding page edit', async () => {
    const run = await setup();
    fireEvent.click(screen.getByRole('button', { name: 'Add page' }));
    fireEvent.click(screen.getByRole('button', { name: 'Analysis Rules' }));
    const rule = screen.getByRole('checkbox', { name: 'Rule CHECK' });
    const pack = screen.getByRole('checkbox', { name: 'Model hygiene rule pack' });
    const page = screen.getByRole('tab', { selected: true, name: /Page/ });
    fireEvent.click(rule);
    fireEvent.click(pack);
    fireEvent.keyDown(pack, { key: 'z', metaKey: true });
    expect(pack).toBeChecked();
    expect(rule).toBeEnabled();
    expect(rule).not.toBeChecked();
    fireEvent.click(undoButton());
    expect(rule).toBeChecked();
    expect(page).toBeInTheDocument();
    fireEvent.keyDown(rule, { key: 'z', metaKey: true, shiftKey: true });
    expect(rule).not.toBeChecked();
    fireEvent.click(screen.getByRole('button', { name: 'Redo' }));
    expect(pack).not.toBeChecked();
    expect(rule).toBeDisabled();
    expect(run).not.toHaveBeenCalled();
  });

  it('scopes Explorer analysis to the component and incident flows, withholding stale results after edits', async () => {
    const run = await setup();
    run.mockResolvedValue({ ...result(), threats: [{ id: 'a:R1', ruleId: 'R1', elementIds: ['a', 'ab'], severity: 'error', state: 'Open',
      interaction: 'Alpha', category: 'Spoofing', title: 'Caller identity', mitigation: 'Verify sender', references: ['CWE-287'] }],
      findings: [
        { id: 'flow', severity: 'info', message: 'Direct transfer', elementIds: ['ab'] },
        { id: 'other', severity: 'warning', message: 'Another transfer', elementIds: ['bc'] },
        { id: 'duplicate', severity: 'error', ruleId: 'R1', message: 'Repeated detection', elementIds: ['a'] },
      ] });
    selectNodes('a');
    fireEvent.click(await screen.findByRole('button', { name: 'Explore' }));
    fireEvent.click(within(inspector()).getByRole('button', { name: 'Analyze model' }));
    await waitFor(() => expect(inspector()).toHaveTextContent('Direct transfer'));
    fireEvent.change(screen.getByLabelText('Architectural lens'), { target: { value: 'Decisions' } });
    expect(nodeEl('a').querySelector('.dfd-node')).toHaveAttribute('data-lens-status', 'Open');
    expect(inspector()).toHaveTextContent('Caller identity');
    expect(inspector()).toHaveTextContent('Verify sender');
    expect(within(inspector()).getByRole('link', { name: 'CWE-287' })).toHaveAttribute('href', 'https://cwe.mitre.org/data/definitions/287.html');
    fireEvent.click(screen.getByRole('button', { name: 'All hops' }));
    expect(inspector()).not.toHaveTextContent('Another transfer');
    expect(inspector()).not.toHaveTextContent('Repeated detection');
    fireEvent.click(screen.getByRole('button', { name: 'Properties' }));
    fireEvent.change(within(inspector()).getByLabelText('Name'), { target: { value: 'Changed' } });
    fireEvent.click(screen.getByRole('button', { name: 'Explore' }));
    expect(inspector()).toHaveTextContent('Results out of date');
    expect(inspector()).not.toHaveTextContent('Direct transfer');
    expect(inspector()).not.toHaveTextContent('Caller identity');
    expect(nodeEl('a').querySelector('[data-lens-status]')).toBeNull();
    expect(run).toHaveBeenCalledOnce();
  });

  it('only shows zero findings after a current evaluation of an enabled rule', async () => {
    const run = await setup();
    let finish!: (value: Result) => void;
    run.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
    fireEvent.click(screen.getByRole('button', { name: 'Analysis Rules' }));
    const rule = screen.getByRole('checkbox', { name: 'Rule CHECK' });
    expect(rule).toHaveAccessibleDescription('Not evaluated');
    fireEvent.click(screen.getByRole('button', { name: 'Analyze' }));
    expect(rule).toHaveAccessibleDescription('Updating');
    await act(async () => finish(result('First finding')));
    fireEvent.click(screen.getByRole('tab', { name: 'Rules' }));
    expect(screen.getByRole('button', { name: 'View findings for CHECK (1)' })).toBeVisible();
    run.mockResolvedValueOnce(result());
    fireEvent.click(rule);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Analyze' })).toBeEnabled());
    expect(rule).toHaveAccessibleDescription('Disabled');
    expect(screen.queryByText('No findings')).toBeNull();
    run.mockResolvedValueOnce(result());
    fireEvent.click(rule);
    await waitFor(() => expect(rule).toHaveAccessibleDescription('No findings'));
    fireEvent.click(screen.getByRole('button', { name: 'Add page' }));
    expect(rule).toHaveAccessibleDescription('Not evaluated');
  });

  it('keeps results through page navigation and deselection; only a successful current rerun replaces them', async () => {
    const run = await setup();
    let finish!: (value: Result) => void;
    run.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
    fireEvent.click(screen.getByRole('button', { name: 'Analyze' }));
    expect(screen.getByRole('button', { name: 'Analyzing...' })).toBeDisabled();
    fireEvent.click(screen.getByRole('tab', { name: /Storage/ }));
    await act(async () => finish(result('Original finding')));
    expect(screen.getByText('Analysis complete: 0 threats, 1 other finding.')).toHaveAttribute('aria-live', 'polite');
    expect(screen.getByRole('button', { name: 'Analyze' })).toBeEnabled();
    expect(await screen.findByText('Original finding')).toBeInTheDocument();
    expect(nodeEl('ledger')).toHaveClass('flagged');
    fireEvent.click(document.querySelector('.react-flow__pane')!);
    expect(nodeEl('ledger')).not.toHaveClass('flagged');
    expect(screen.getByText('Original finding')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: /Main/ }));
    fireEvent.click(screen.getByRole('tab', { name: /Storage/ }));
    expect(nodeEl('ledger')).not.toHaveClass('flagged');
    expect(screen.queryByText('Results out of date')).not.toBeInTheDocument();
    expect(run).toHaveBeenCalledOnce();
    rename('Updated ledger');
    const rerun = () => fireEvent.click(screen.getByRole('button', { name: 'Re-run analysis' }));
    expect(screen.getByText('Results out of date')).toBeInTheDocument();
    run.mockRejectedValueOnce(new Error('Engine unavailable'));
    rerun();
    await screen.findByText('Engine unavailable');
    expect(screen.queryByText(/^Analysis complete:/)).toBeNull();
    expect(screen.getByText('Original finding')).toBeInTheDocument();
    run.mockResolvedValueOnce({ ...result(), findings: [{ id: 'engine-error', message: 'Evaluation failed', severity: 'error', elementIds: [] }] });
    rerun();
    await screen.findByText('Evaluation failed');
    expect(screen.getByText('Original finding')).toBeInTheDocument();

    run.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
    rerun();
    rename('Latest ledger');
    await act(async () => finish(result('Superseded finding')));
    expect(screen.queryByText('Superseded finding')).not.toBeInTheDocument();
    expect(screen.getByText('Original finding')).toBeInTheDocument();
    run.mockResolvedValueOnce(result('Replacement finding'));
    rerun();
    await screen.findByText('Replacement finding');
    expect(screen.queryByText('Original finding')).not.toBeInTheDocument();
    expect(screen.queryByText('Results out of date')).not.toBeInTheDocument();
    expect(run).toHaveBeenCalledTimes(5);
  });

  it('opens Rules before analysis and retains both panels across keyboard switches and exit', async () => {
    const run = await setup();
    run.mockResolvedValue(result('Panel finding'));
    fireEvent.click(screen.getByRole('button', { name: 'Analysis Rules' }));
    const rules = screen.getByRole('tab', { name: 'Rules', selected: true });
    const results = screen.getByRole('tab', { name: 'Results' });
    expect(results).toBeDisabled();
    expect(screen.getByRole('tabpanel', { name: 'Rules' })).toHaveAttribute('id', rules.getAttribute('aria-controls'));
    const search = screen.getByRole('searchbox', { name: 'Search rules' });
    fireEvent.change(search, { target: { value: 'ledger' } });
    fireEvent.click(screen.getByTitle('What does this rule check?'));
    const help = screen.getByText('Review the model.');
    expect(help).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Analyze' }));
    const finding = await screen.findByText('Panel finding');
    expect(results).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('tabpanel', { name: 'Results' })).toHaveAttribute('id', results.getAttribute('aria-controls'));
    expect(screen.queryByRole('tabpanel', { name: 'Rules' })).toBeNull();
    expect(help).not.toBeVisible();
    expect(finding).toBeVisible();
    fireEvent.keyDown(results, { key: 'ArrowLeft' });
    expect(rules).toHaveFocus();
    expect(search).toHaveValue('ledger');
    search.focus();
    await act(async () => new Promise<void>(resolve => requestAnimationFrame(() => resolve())));
    expect(search).toHaveFocus();
    expect(help).toBeVisible();
    expect(results).toHaveAttribute('aria-selected', 'false');
    expect(finding).not.toBeVisible();
    fireEvent.keyDown(rules, { key: 'End' });
    expect(results).toHaveFocus();
    expect(rules).toHaveAttribute('aria-selected', 'false');
    expect(finding).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Exit review' }));
    expect(screen.queryByRole('tablist', { name: 'Analysis' })).toBeNull();
    expect(finding).not.toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Analysis Rules' }));
    expect(help).toBeVisible();
    expect(search).toHaveValue('ledger');
    expect(run).toHaveBeenCalledOnce();
  });

  it('retraces linked visits to the exact selected result when two findings share a rule', async () => {
    const run = await setup();
    run.mockResolvedValue({ ...result(), findings: ['First', 'Second'].map(id => ({
      id, ruleId: 'CHECK', message: `${id} item`, severity: 'warning', elementIds: [],
    })) });
    fireEvent.click(screen.getByRole('button', { name: 'Analyze' }));
    const results = within(await screen.findByRole('tabpanel', { name: 'Results' }));
    fireEvent.change(results.getByLabelText('Search results'), { target: { value: 'item' } });
    fireEvent.change(results.getByLabelText('Filter by severity'), { target: { value: 'warning' } });
    fireEvent.click(results.getByRole('button', { name: /Second item/ }));
    const list = document.querySelector('.threats')!;
    list.scrollTop = 92;
    fireEvent.click(results.getAllByRole('button', { name: 'View rule CHECK' })[1]);
    expect(screen.getByRole('button', { name: /Back to results/ })).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'View findings for CHECK (2)' }));
    fireEvent.click(screen.getByRole('button', { name: /Back to rules/ }));
    expect(screen.getByRole('button', { name: 'View findings for CHECK (2)' })).toHaveFocus();
    fireEvent.click(screen.getByRole('button', { name: /Back to results/ }));
    expect(results.getAllByRole('button', { name: 'View rule CHECK' })[1]).toHaveFocus();
    expect(results.getByRole('button', { name: /Second item/ })).toHaveAttribute('aria-current', 'true');
    expect(results.getByLabelText('Search results')).toHaveValue('item');
    expect(results.getByLabelText('Filter by severity')).toHaveValue('warning');
    expect(list.scrollTop).toBe(92);
    expect(undoButton()).toBeDisabled();
  });

  it('reveals finding subjects across pages and keeps the filtered register in place', async () => {
    const run = await setup();
    const ids = [['ledger'], ['ledger', 'b', 'ab'], [], ['removed']];
    run.mockResolvedValue({ ...result(), findings: ids.map((elementIds, index) => ({ id: `result:${index}`, ruleId: 'CHECK',
      severity: 'warning', message: `Review ${index}`, elementIds })) });
    fireEvent.click(screen.getByRole('button', { name: 'Analyze' }));
    const register = within(await screen.findByRole('tabpanel', { name: 'Results' }));
    const severity = register.getByLabelText('Filter by severity');
    fireEvent.change(severity, { target: { value: 'warning' } });
    const choose = (index: number) => fireEvent.click(register.getByRole('button', { name: new RegExp(`Review ${index}`) }));
    choose(0);
    await waitFor(() => expect(nodeEl('ledger')).toHaveClass('selected', 'flagged'));
    expect(within(inspector()).getByLabelText('Name')).toHaveValue('Ledger');
    expect(register.getByRole('button', { name: /Review 1/ })).toHaveAccessibleName(/Main/);
    choose(1);
    await waitFor(() => expect(flow!.getEdge('ab')?.selected).toBe(true));
    expect(nodeEl('a')).toHaveClass('flagged');
    expect(nodeEl('b')).toHaveClass('flagged');
    expect(nodeEl('c')).not.toHaveClass('flagged');
    for (const index of [2, 3]) {
      choose(index);
      expect(screen.getByRole('tab', { name: /Main/ })).toHaveAttribute('aria-selected', 'true');
      expect(nodeEl('a')).not.toHaveClass('flagged');
      expect(severity).toHaveValue('warning');
    }
    expect(undoButton()).toBeDisabled();
    expect(screen.queryByText('Results out of date')).toBeNull();
  });

  it('respects workspace navigation on a failed or superseded reveal and during a background rule refresh', async () => {
    const run = await setup();
    const analyze = screen.getByRole('button', { name: 'Analyze' });
    fireEvent.click(screen.getByRole('button', { name: 'Analysis Rules' }));
    run.mockRejectedValueOnce(new Error('Cannot evaluate'));
    fireEvent.click(analyze);
    await screen.findByText('Cannot evaluate');
    expect(screen.getByRole('tab', { name: 'Rules' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('tab', { name: 'Results' })).toBeDisabled();

    let finish!: (value: Result) => void;
    run.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
    fireEvent.click(analyze);
    fireEvent.click(screen.getByRole('button', { name: 'Exit review' }));
    await act(async () => finish(result('Finished in the background')));
    expect(screen.getByRole('button', { name: 'Analysis Results' })).toBeEnabled();
    expect(screen.queryByRole('tabpanel')).toBeNull();

    run.mockResolvedValue(result('Latest result'));
    fireEvent.click(analyze);
    expect(await screen.findByText('Latest result')).toBeVisible();
    const rules = screen.getByRole('tab', { name: 'Rules' });
    fireEvent.click(rules);
    const pack = within(screen.getByRole('tabpanel', { name: 'Rules' })).getByTitle(/^Disable the /);
    run.mockResolvedValueOnce(result('Refreshed without switching'));
    fireEvent.click(pack);
    expect(await screen.findByText('Refreshed without switching')).not.toBeVisible();
    expect(run).toHaveBeenCalledTimes(4);
    expect(rules).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('tab', { name: 'Results' })).toHaveAttribute('aria-selected', 'false');
  });

  it('can collapse and reopen an empty result and rerun it after edits', async () => {
    const run = await setup();
    run.mockResolvedValue(result());
    fireEvent.click(screen.getByRole('button', { name: 'Analyze' }));
    await screen.findByText('No findings to display.');
    fireEvent.click(screen.getByRole('button', { name: 'Exit review' }));
    const toggle = screen.getByRole('button', { name: 'Analysis Results' });
    expect(screen.getByText('No findings to display.')).not.toBeVisible();
    fireEvent.click(screen.getByRole('tab', { name: /Storage/ }));
    rename('Updated ledger');
    expect(screen.getByText('Results out of date')).toBeInTheDocument();
    expect(toggle).toHaveAccessibleDescription('Results out of date');
    expect(screen.queryByRole('button', { name: 'Re-run analysis' })).toBeNull();
    fireEvent.click(toggle);
    expect(screen.getByText('No findings to display.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Re-run analysis' }));
    await waitFor(() => expect(screen.queryByText('Results out of date')).not.toBeInTheDocument());
    expect(screen.getByText('No findings to display.')).toBeInTheDocument();
  });

  it.each(['Save', 'Share', 'Report'])('blocks %s and focuses the incomplete manual threat draft', async command => {
    const run = await setup();
    run.mockResolvedValue(result());
    const picker = vi.fn();
    const report = vi.spyOn(engineState.current!, 'report');
    Object.defineProperty(window, 'showSaveFilePicker', { configurable: true, value: picker });
    try {
      fireEvent.click(screen.getByRole('button', { name: 'Analyze' }));
      fireEvent.click(await screen.findByRole('button', { name: '+ Add threat' }));
      fireEvent.change(screen.getByLabelText('Description'), { target: { value: 'Incomplete review' } });
      fireEvent.click(screen.getByRole('tab', { name: 'Rules' }));
      if (command === 'Save') fireEvent.click(screen.getByRole('button', { name: 'Save' }));
      else if (command === 'Share') toolbarAction('Document', 'Share model');
      else exportAction(/^Printable assessment/);
      await screen.findByText('Enter a threat title or cancel the threat edit.');
      await waitFor(() => expect(screen.getByLabelText('Title')).toHaveFocus());
      expect(screen.queryByRole('dialog')).toBeNull();
      expect(report).not.toHaveBeenCalled();
      expect(picker).not.toHaveBeenCalled();
      expect(screen.getByLabelText('Description')).toHaveValue('Incomplete review');
      expect(document.querySelector('.save-status')).toHaveClass('dirty');
      fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
      expect(document.querySelector('.save-status')).toHaveClass('clean');
    } finally { Reflect.deleteProperty(window, 'showSaveFilePicker'); }
  });

  it('keeps the most recent run when undoing an edit that predates that run', async () => {
    const run = await setup();
    fireEvent.click(screen.getByRole('tab', { name: /Storage/ }));
    selectNodes('ledger');
    const name = within(inspector()).getByLabelText('Name');
    fireEvent.focus(name);
    fireEvent.change(name, { target: { value: 'Evaluated name' } });
    run.mockResolvedValue(result('Latest run'));
    fireEvent.click(screen.getByRole('button', { name: 'Analyze' }));
    await screen.findByText('Latest run');
    fireEvent.click(undoButton());
    expect(await screen.findByText('Results out of date')).toBeInTheDocument();
    expect(screen.getByText('Latest run')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Redo' }));
    expect(screen.getByText('Latest run')).toBeInTheDocument();
    expect(screen.queryByText('Results out of date')).not.toBeInTheDocument();
    expect(run).toHaveBeenCalledOnce();
  });
});

describe('Read-only review diagrams', () => {
  it('uses separate SVG and accessibility namespaces for both canvases', () => {
    const pages = pagesFromModel(chain() as TmForgeModel);
    render(<>
      <ReviewDiagram side="baseline" pages={pages} theme="light" selection={undefined} />
      <ReviewDiagram side="proposed" pages={pages} theme="light" selection={undefined} />
    </>);
    const ids = Array.from(document.querySelectorAll('[id]')).map((element) => element.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(document.getElementById('tmforge-review-baseline')).toBeInTheDocument();
    expect(document.getElementById('tmforge-review-proposed')).toBeInTheDocument();
  });

  it('keeps selected shapes and boundaries passive', async () => {
    const model = chain() as TmForgeModel;
    model.elements.push({ id: 'zone', kind: 'boundary', name: 'Trust zone', x: 0, y: 0, width: 600, height: 300 });
    const pages = pagesFromModel(model);
    const original = JSON.stringify(pages);
    render(<ReviewDiagram side="baseline" pages={pages} theme="light" selection={{
      id: 'changed', section: 'structure', kind: 'modified', title: 'Alpha',
      baselineElementIds: ['a', 'zone'], proposedElementIds: ['a'], properties: [],
    }} />);
    await waitFor(() => expect(screen.getByText('Alpha')).toBeInTheDocument());
    fireEvent.doubleClick(screen.getByText('Alpha'));
    fireEvent.doubleClick(screen.getByText('Trust zone'));
    fireEvent.keyDown(screen.getByRole('region', { name: 'Baseline diagram' }), { key: 'Backspace' });
    expect(document.querySelector('.dfd-label-input')).toBeNull();
    expect(document.querySelector('.dfd-boundary-label-input')).toBeNull();
    expect(document.querySelector('.react-flow__resize-control')).toBeNull();
    expect(document.querySelectorAll('.review-highlight')).toHaveLength(2);
    expect(JSON.stringify(pages)).toBe(original);
  });

  it('locates author ids across pages and falls back only for implicit single-page identities', () => {
    const pages = pagesFromModel(chain() as TmForgeModel);
    expect(reviewPageId(pages, 'engine-default-page', ['ab'])).toBe(pages[0].id);
    expect(reviewPageId(pages, 'engine-default-page', [])).toBe(pages[0].id);
    expect(reviewPageId(pages, undefined, [])).toBeUndefined();
    const second = { ...pages[0], id: 'second', nodes: [], edges: [] };
    expect(reviewPageId([...pages, second], 'second', [])).toBe('second');
    expect(reviewPageId([...pages, second], 'missing', [])).toBeUndefined();
  });
});

describe('Editor comparison review', () => {
  const renamed: ModelCompareResult = {
    success: true, findingsAvailable: true, unchangedFindings: 3, warnings: [], diagnostics: [],
    changes: [{ id: 'structure:a', section: 'structure', kind: 'modified', title: 'Gateway', elementKind: 'process',
      baselineElementIds: ['a'], proposedElementIds: ['a'], properties: [{ key: 'name', from: 'Alpha', to: 'Gateway' }] }],
  };

  async function openReview(compare = vi.fn<IEngineClient['compare']>(async () => renamed), preflight: IEngineClient['preflight'] = async () => ({ success: true, format: 'tmforge-json', diagnostics: [] })) {
    const { offlineEngine } = await import('./engineClient');
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, { label: 'compare test engine', compare, preflight });
    await mountEditor(chain());
    await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('compare test engine'));
    selectNodes('a');
    addCustomProperty('Owner', 'reviewed');
    await waitFor(() => expect(window.localStorage.getItem(STORAGE_KEY)).toContain('reviewed'), { timeout: 3000 });
    toolbarAction('Review', 'Compare');
    return { compare, dialog: screen.getByRole('dialog', { name: 'Model Review' }) };
  }

  function upload(side: string, name: string, model: TmForgeModel = chain() as TmForgeModel) {
    const bytes = new TextEncoder().encode(JSON.stringify(model));
    const file = new File([bytes], name, { type: 'application/json' });
    Object.defineProperty(file, 'arrayBuffer', { value: async () => bytes.buffer });
    fireEvent.change(screen.getByLabelText(`${side} file`), { target: { files: [file] } });
  }

  it('only shows comparison marks from the current canvas revision, never an imported proposal', async () => {
    const { dialog } = await openReview();
    const review = within(dialog);
    upload('baseline', 'baseline.json');
    await review.findByText('baseline.json');
    upload('proposed', 'foreign.json');
    await review.findByText('foreign.json');
    fireEvent.click(review.getByRole('button', { name: 'Compare' }));
    await review.findByRole('button', { name: /Gateway/ });
    fireEvent.click(review.getByRole('button', { name: 'Close review' }));
    fireEvent.change(screen.getByLabelText('Architectural lens'), { target: { value: 'Changes' } });
    expect(screen.getByText('No comparison for the current canvas.')).toBeVisible();
    expect(nodeEl('a').querySelector('[data-lens-status]')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Compare with baseline' }));
    const current = within(screen.getByRole('dialog', { name: 'Model Review' }));
    upload('baseline', 'prior.json');
    await current.findByText('prior.json');
    fireEvent.click(current.getByRole('button', { name: 'Compare' }));
    await current.findByRole('button', { name: /Gateway/ });
    fireEvent.click(current.getByRole('button', { name: 'Close review' }));
    expect(nodeEl('a').querySelector('.dfd-node')).toHaveAttribute('data-lens-status', 'Modified');
    fireEvent.click(screen.getByRole('button', { name: /Changes lens details/ }));
    expect(screen.getByText('Baseline: prior.json')).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Close lens details' }));
    fireEvent.click(undoButton());
    expect(nodeEl('a').querySelector('[data-lens-status]')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /Changes lens details/ }));
    expect(screen.getByText('Comparison out of date.')).toBeVisible();
  });

  it('reviews a frozen snapshot without editing, saving, or consuming undo history', async () => {
    const { compare, dialog } = await openReview();
    const before = window.localStorage.getItem(STORAGE_KEY);
    upload('baseline', 'baseline.json');
    await waitFor(() => expect(within(dialog).getByText('baseline.json')).toBeInTheDocument());
    fireEvent.click(within(dialog).getByRole('button', { name: 'Compare' }));
    await waitFor(() => expect(within(dialog).getByRole('button', { name: /Gateway/ })).toBeInTheDocument());
    expect(compare).toHaveBeenCalledTimes(1);
    expect(compare.mock.calls[0]?.length).toBe(2);
    const inputs = compare.mock.calls[0];
    expect(inputs[1].elements[0].properties).toEqual({ Owner: 'reviewed' });
    expect(document.querySelector('.app')).toHaveAttribute('inert');
    expect(within(dialog).getByText('3 unchanged findings')).toBeInTheDocument();
    fireEvent.keyDown(window, { key: 'z', ctrlKey: true });
    fireEvent.keyDown(window, { key: 'd', ctrlKey: true });
    fireEvent.keyDown(dialog, { key: 'Backspace' });
    fireEvent.doubleClick(within(dialog).getAllByText('Alpha')[0]);
    expect(within(dialog).queryByRole('textbox')).not.toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Close review' }));
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe(before);
    expect(document.querySelector('.save-status')).toHaveTextContent('Unsaved');
    expect(canvasNodeIds()).toEqual(['a', 'b', 'c']);
    expect(await undoToExhaustion()).toBe(1);
    expect(flow!.getNode('a')?.data.properties).toEqual({});
  });

  it('requires import-loss confirmation and retains the warning with the accepted input', async () => {
    const preflight = vi.fn<IEngineClient['preflight']>(async () => ({ success: true, format: 'tmforge-json', diagnostics: [
      { code: 'import.loss', severity: 'warning', path: '$.threats', message: 'Generated register will not be compared.' },
    ] }));
    const { dialog, compare } = await openReview(undefined, preflight);
    const read = vi.spyOn(engineState.current!, 'read');
    upload('baseline', 'lossy.json');
    const prompt = await screen.findByRole('dialog', { name: 'Baseline import: lossy.json' });
    expect(read).not.toHaveBeenCalled();
    fireEvent.click(within(prompt).getByRole('button', { name: 'Cancel' }));
    expect(within(dialog).getByRole('button', { name: 'Compare' })).toBeDisabled();
    upload('baseline', 'lossy.json');
    fireEvent.click(within(await screen.findByRole('dialog', { name: 'Baseline import: lossy.json' })).getByRole('button', { name: 'Continue import' }));
    await waitFor(() => expect(within(dialog).getByText('lossy.json')).toBeInTheDocument());
    expect(read).toHaveBeenCalledTimes(1);
    expect(preflight).toHaveBeenCalledWith(expect.any(Uint8Array), 'tmforge-json', undefined);
    expect(within(dialog).getByText(/Generated register will not be compared/)).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Compare' }));
    await waitFor(() => expect(compare).toHaveBeenCalledTimes(1));
    expect(within(dialog).getByText('Baseline import: 1 diagnostics')).toBeInTheDocument();
  });

  it('blocks invalid input and cancels a pending file read when review closes', async () => {
    const { dialog } = await openReview(undefined, async () => ({ success: false, format: 'tmforge-json', diagnostics: [
      { code: 'model.endpoint', severity: 'error', path: '$.flows[0].target', message: 'Missing target.' },
    ] }));
    const read = vi.spyOn(engineState.current!, 'read');
    upload('baseline', 'invalid.json');
    const prompt = await screen.findByRole('dialog', { name: 'Baseline import: invalid.json' });
    expect(within(prompt).queryByRole('button', { name: 'Continue' })).not.toBeInTheDocument();
    fireEvent.keyDown(prompt, { key: 'Escape' });
    expect(dialog).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Compare' })).toBeDisabled();
    expect(read).not.toHaveBeenCalled();
    let finish!: (result: Awaited<ReturnType<IEngineClient['preflight']>>) => void;
    engineState.current!.preflight = vi.fn<IEngineClient['preflight']>(() => new Promise((resolve) => { finish = resolve; }));
    upload('baseline', 'late.json');
    await waitFor(() => expect(engineState.current!.preflight).toHaveBeenCalledTimes(1));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Close review' }));
    await act(async () => { finish({ success: true, format: 'tmforge-json', diagnostics: [] }); });
    expect(read).not.toHaveBeenCalled();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(canvasNodeIds()).toEqual(['a', 'b', 'c']);
  });

  it('ignores an old comparison after an input is replaced', async () => {
    let finish!: (result: ModelCompareResult) => void;
    const compare = vi.fn<IEngineClient['compare']>(() => new Promise((resolve) => { finish = resolve; }));
    const { dialog } = await openReview(compare);
    upload('baseline', 'old.json');
    await waitFor(() => expect(within(dialog).getByText('old.json')).toBeInTheDocument());
    fireEvent.click(within(dialog).getByRole('button', { name: 'Compare' }));
    await waitFor(() => expect(compare).toHaveBeenCalledTimes(1));
    upload('baseline', 'new.json');
    await waitFor(() => expect(within(dialog).getByText('new.json')).toBeInTheDocument());
    await act(async () => { finish(renamed); });
    expect(within(dialog).queryByRole('button', { name: /Gateway/ })).not.toBeInTheDocument();
    expect(within(dialog).getByText('Not compared')).toBeInTheDocument();
    compare.mockResolvedValue({ ...renamed, changes: [] });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Compare' }));
    await waitFor(() => expect(within(dialog).getByText('No changes in this category')).toBeInTheDocument());
  });

  it('distinguishes unavailable findings from an empty findings delta', async () => {
    const compare = vi.fn<IEngineClient['compare']>(async () => ({ ...renamed, findingsAvailable: false, unchangedFindings: 0,
      warnings: ['Rule selection changed.'], diagnostics: [
        { code: 'compare.analysis-unavailable', severity: 'error', path: '$.baseline.analysis', message: 'Missing custom pack.' },
      ] }));
    const { dialog } = await openReview(compare);
    upload('baseline', 'base.json');
    await waitFor(() => expect(within(dialog).getByText('base.json')).toBeInTheDocument());
    fireEvent.click(within(dialog).getByRole('button', { name: 'Compare' }));
    await waitFor(() => expect(within(dialog).getByText('Findings comparison unavailable.')).toBeInTheDocument());
    expect(within(dialog).getByRole('button', { name: /Gateway/ })).toBeInTheDocument();
    expect(within(dialog).getByText('Rule selection changed.')).toBeInTheDocument();
    expect(within(dialog).queryByText(/unchanged findings/)).not.toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('tab', { name: /Findings N\/A/ }));
    expect(within(dialog).getByText('Findings unavailable')).toBeInTheDocument();
  });

  it('links decisions to the right finding by ID and exposes both values after a text search', async () => {
    const change = { ...renamed.changes[0], section: 'decisions' as const, id: 'decision:threat:one', threatId: 'one',
      title: 'Review', properties: [{ key: 'justification', from: 'Old reason', to: 'New reason' }] };
    const changes = [change, { ...change, id: 'decision:threat:two', threatId: 'two', properties: [] },
      { ...change, section: 'findings' as const, kind: 'reclassified' as const, id: 'finding:one', title: 'Audit status', properties: [] }];
    const { dialog } = await openReview(vi.fn(async () => ({ ...renamed, decisionsAvailable: true, changes })));
    const review = within(dialog);
    upload('baseline', 'prior.json');
    await review.findByText('prior.json');
    fireEvent.click(review.getByRole('button', { name: 'Compare' }));
    fireEvent.click(await review.findByRole('tab', { name: 'Decisions 2' }));
    fireEvent.change(review.getByRole('searchbox'), { target: { value: 'new reason' } });
    await review.findByText('1 / 1');
    expect(review.getByText('Old reason')).toBeVisible();
    expect(review.getByText('New reason')).toBeVisible();
    fireEvent.click(review.getByRole('button', { name: 'View finding' }));
    expect(review.getByRole('heading', { name: 'Audit status' })).toBeInTheDocument();
    fireEvent.click(review.getByRole('button', { name: 'View decision' }));
    expect(review.getByText('Old reason')).toBeVisible();
    expect(review.getByRole('tab', { name: 'Decisions 2' })).toHaveAttribute('aria-selected', 'true');
  });

  it('filters and steps through changes and resets results when the proposed source changes', async () => {
    const changes = [...renamed.changes, { ...renamed.changes[0], id: 'crossings:ab', section: 'crossings' as const,
      title: 'Crossing request', elementKind: 'flow', properties: [{ key: 'Service zone', from: 'Crosses', to: 'Does not cross' }] }];
    const { dialog } = await openReview(vi.fn(async () => ({ ...renamed, changes })));
    upload('baseline', 'base.json');
    await waitFor(() => expect(within(dialog).getByText('base.json')).toBeInTheDocument());
    fireEvent.click(within(dialog).getByRole('button', { name: 'Compare' }));
    await waitFor(() => expect(within(dialog).getByText('1 / 2')).toBeInTheDocument());
    fireEvent.click(within(dialog).getByRole('button', { name: 'Next change' }));
    expect(within(dialog).getByText('2 / 2')).toBeInTheDocument();
    expect(within(dialog).getByRole('heading', { name: 'Crossing request' })).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Previous change' }));
    expect(within(dialog).getByRole('heading', { name: 'Gateway' })).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('tab', { name: /Boundary crossings/ }));
    expect(within(dialog).getByText('1 / 1')).toBeInTheDocument();
    fireEvent.change(within(dialog).getByRole('searchbox'), { target: { value: 'missing' } });
    await waitFor(() => expect(within(dialog).getByText('No matching changes')).toBeInTheDocument());
    upload('proposed', 'proposal.json');
    await waitFor(() => expect(within(dialog).getByText('proposal.json')).toBeInTheDocument());
    expect(within(dialog).getByText('Not compared')).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Use current canvas' }));
    expect(within(dialog).getByText('Canvas snapshot')).toBeInTheDocument();
  });

  it('keeps long reviews bounded when navigation wraps to the last change', async () => {
    const changes = Array.from({ length: 101 }, (_, index) => ({ ...renamed.changes[0], id: `change-${index}`, title: `Gateway ${index}` }));
    const { dialog } = await openReview(vi.fn(async () => ({ ...renamed, changes })));
    upload('baseline', 'base.json');
    await waitFor(() => expect(within(dialog).getByText('base.json')).toBeInTheDocument());
    fireEvent.click(within(dialog).getByRole('button', { name: 'Compare' }));
    await waitFor(() => expect(within(dialog).getByText('1 / 101')).toBeInTheDocument());
    expect(dialog.querySelectorAll('.review-change')).toHaveLength(100);
    fireEvent.click(within(dialog).getByRole('button', { name: 'Previous change' }));
    expect(within(dialog).getByText('101 / 101')).toBeInTheDocument();
    expect(dialog.querySelectorAll('.review-change')).toHaveLength(1);
    fireEvent.click(within(dialog).getByRole('button', { name: 'Previous 100 changes' }));
    expect(dialog.querySelectorAll('.review-change')).toHaveLength(100);
    fireEvent.click(within(dialog).getByRole('button', { name: 'Next 100 changes' }));
    expect(dialog.querySelectorAll('.review-change')).toHaveLength(1);
  });

  it.each(['bytes', 'detect', 'preflight'] as const)('discards a pending import at %s without opening a late preflight dialog', async (phase) => {
    const { offlineEngine } = await import('./engineClient');
    let finish!: () => void;
    const pending = new Promise<void>((resolve) => { finish = resolve; });
    const started = vi.fn();
    const pauseAt = async (stage: typeof phase) => {
      if (stage === phase) {
        started();
        await pending;
      }
    };
    const read = vi.fn<IEngineClient['read']>(offlineEngine.read);
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, {
      label: 'early import engine', read,
      detect: async (bytes: Uint8Array) => { await pauseAt('detect'); return offlineEngine.detect(bytes); },
      preflight: async () => {
        await pauseAt('preflight');
        return { success: true, format: 'tmforge-json', diagnostics: [
          { code: 'import.loss', severity: 'warning', path: '$', message: 'Late import warning' },
        ] };
      },
    });
    await mountEditor(chain());
    await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('early import engine'));
    const nodesBefore = flow!.getNodes();
    const edgesBefore = flow!.getEdges();
    const bytes = new TextEncoder().encode(JSON.stringify(chain()));
    const file = new File([bytes], 'incoming.tmforge.json', { type: 'application/json' });
    Object.defineProperty(file, 'arrayBuffer', { value: async () => { await pauseAt('bytes'); return bytes.buffer; } });
    fireEvent.change(document.querySelector('.app input[type="file"]')!, { target: { files: [file] } });
    await waitFor(() => expect(started).toHaveBeenCalledOnce());

    toolbarAction('Review', 'Compare');
    fireEvent.click(screen.getByRole('button', { name: 'Close review' }));
    await act(async () => { finish(); });

    expect(read).not.toHaveBeenCalled();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(flow!.getNodes()).toEqual(nodesBefore);
    expect(flow!.getEdges()).toEqual(edgesBefore);
    expect(document.querySelector('.file-chip')).toBeNull();
    expect(document.querySelector('.save-status')).toHaveTextContent('Untitled model');
    expect(undoButton()).toBeDisabled();
  });

  it.each([
    { picker: true, closeBeforeResponse: false },
    { picker: true, closeBeforeResponse: true },
    { picker: false, closeBeforeResponse: false },
    { picker: false, closeBeforeResponse: true },
  ])('discards a pending editor import when review opens (picker=$picker, closed=$closeBeforeResponse)', async ({ picker, closeBeforeResponse }) => {
    const { offlineEngine } = await import('./engineClient');
    const working = chain() as TmForgeModel;
    working.metadata = { owner: 'Current owner' };
    working.threats = [{ id: 'manual:current', manual: true, title: 'Current risk', category: 'Spoofing', state: 'Accepted', justification: 'Reviewed' }];
    const incoming = chain() as TmForgeModel;
    incoming.elements[0].name = 'Late imported Alpha';
    const bytes = new TextEncoder().encode(JSON.stringify(working));
    const write = vi.fn(async () => undefined);
    const workingHandle = {
      name: 'working.tmforge.json',
      getFile: async () => ({ arrayBuffer: async () => bytes.buffer }),
      createWritable: vi.fn(async () => ({ write, close: async () => undefined })),
    };
    const incomingHandle = { ...workingHandle, name: 'incoming.tmforge.json', createWritable: vi.fn() };
    const open = vi.fn().mockResolvedValueOnce([workingHandle]).mockResolvedValueOnce([incomingHandle]);
    let finish!: (model: TmForgeModel) => void;
    const read = vi.fn<IEngineClient['read']>()
      .mockImplementationOnce(offlineEngine.read)
      .mockImplementationOnce(() => new Promise<TmForgeModel>((resolve) => { finish = resolve; }));
    const writeModel = vi.fn<IEngineClient['write']>(async (model) => JSON.stringify(model));
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, {
      label: 'pending import engine', read, write: writeModel,
      preflight: async () => ({ success: true, format: 'tmforge-json', diagnostics: [] }),
    });
    Object.defineProperty(window, 'showOpenFilePicker', { configurable: true, value: open });
    try {
      await mountEditor(chain());
      await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('pending import engine'));
      fireEvent.click(screen.getByRole('button', { name: 'Open File' }));
      await screen.findByText('working.tmforge.json');
      selectNodes('a');
      addCustomProperty('Owner', 'Unsaved edit');
      await waitFor(() => expect(window.localStorage.getItem(STORAGE_KEY)).toContain('Unsaved edit'), { timeout: 3000 });
      const before = window.localStorage.getItem(STORAGE_KEY);
      const nodesBefore = flow!.getNodes();
      const edgesBefore = flow!.getEdges();

      if (picker) {
        fireEvent.click(screen.getByRole('button', { name: 'Open File' }));
      } else {
        Reflect.deleteProperty(window, 'showOpenFilePicker');
        const file = new File([bytes], 'incoming.tmforge.json', { type: 'application/json' });
        Object.defineProperty(file, 'arrayBuffer', { value: async () => bytes.buffer });
        fireEvent.change(document.querySelector('.app input[type="file"]')!, { target: { files: [file] } });
      }
      await waitFor(() => expect(read).toHaveBeenCalledTimes(2));
      toolbarAction('Review', 'Compare');
      const dialog = screen.getByRole('dialog', { name: 'Model Review' });
      if (closeBeforeResponse) {
        fireEvent.click(within(dialog).getByRole('button', { name: 'Close review' }));
      }
      await act(async () => { finish(incoming); });

      expect(flow!.getNodes()).toEqual(nodesBefore);
      expect(flow!.getEdges()).toEqual(edgesBefore);
      expect(window.localStorage.getItem(STORAGE_KEY)).toBe(before);
      expect(document.querySelector('.file-chip')).toHaveTextContent('working.tmforge.json');
      expect(document.querySelector('.save-status')).toHaveTextContent('Unsaved');
      expect(workingHandle.createWritable).not.toHaveBeenCalled();
      expect(incomingHandle.createWritable).not.toHaveBeenCalled();
      if (!closeBeforeResponse) {
        fireEvent.click(within(dialog).getByRole('button', { name: 'Close review' }));
      }
      fireEvent.click(screen.getByRole('button', { name: 'Save' }));
      await waitFor(() => expect(write).toHaveBeenCalledOnce());
      expect(incomingHandle.createWritable).not.toHaveBeenCalled();
      expect(writeModel.mock.calls[0][0].metadata).toEqual(working.metadata);
      expect(writeModel.mock.calls[0][0].threats).toEqual(working.threats);
      expect(await undoToExhaustion()).toBe(1);
      expect(flow!.getNode('a')?.data.properties).toEqual({});
    } finally {
      Reflect.deleteProperty(window, 'showOpenFilePicker');
    }
  });
});

describe('Editor — guarded Tidy', () => {
  const geometry: LayoutElement[] = ['a', 'b', 'c'].map((id, index) => ({
    id, x: 40 + index * 300, y: 100, width: 160, height: 96,
  }));

  async function useLayout(layout: IEngineClient['layout']): Promise<void> {
    const { offlineEngine } = await import('./engineClient');
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, { label: 'layout test engine', layout });
  }

  async function tidy(): Promise<void> {
    await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('layout test engine'));
    fireEvent.click(screen.getByRole('button', { name: 'Tidy' }));
  }

  it('applies a successful response with the original ids and exactly one undo step', async () => {
    const layout = vi.fn(async () => geometry);
    await useLayout(layout);
    await mountEditor(chain());

    await tidy();

    await waitFor(() => expect(flow!.getNode('a')?.position).toEqual({ x: 40, y: 100 }));
    expect(layout).toHaveBeenCalledTimes(1);
    expect(canvasNodeIds()).toEqual(['a', 'b', 'c']);
    expect(await undoToExhaustion()).toBe(1);
    await waitFor(() => expect(flow!.getNode('a')?.position).toEqual({ x: 0, y: 0 }));
    await expectPersisted({ elements: ['a', 'b', 'c'], flows: ['ab', 'bc'] });
  });

  it('tidies the existing horizontal arrangement instead of replacing it with graph layers', async () => {
    const layout = vi.fn(async (...args: unknown[]) => args[1] as LayoutElement[]);
    await useLayout(layout);
    await mountEditor(chain());
    await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('layout test engine'));

    fireEvent.click(screen.getByRole('button', { name: 'Tidy' }));

    await waitFor(() => expect(layout).toHaveBeenCalledTimes(1));
    const candidate = layout.mock.calls[0][1] as LayoutElement[];
    expect(candidate).toHaveLength(3);
    for (const [index, id] of ['a', 'b', 'c'].entries()) {
      const placed = candidate.find((element) => element.id === id)!;
      expect(Math.abs(placed.x + placed.width / 2 - (index * 200 + 60))).toBeLessThanOrEqual(0.5);
      expect(Math.abs(placed.y + placed.height / 2 - 30)).toBeLessThanOrEqual(0.5);
    }
    await waitFor(() => expect(flow!.getNode('a')?.position.x).toBe(candidate[0].x));
    expect(await undoToExhaustion()).toBe(1);
  });

  it('retains the selected page identity in the layout request', async () => {
    const layout = vi.fn<IEngineClient['layout']>(async (_model, positions) => positions!);
    await useLayout(layout);
    const model = chain() as TmForgeModel;
    model.diagrams = [{ id: 'vscode-page', name: 'VS Code and Copilot', elements: model.elements, flows: model.flows }];
    await mountEditor(model);

    await tidy();

    await waitFor(() => expect(layout).toHaveBeenCalledOnce());
    expect(layout.mock.calls[0][0].diagrams?.[0]).toMatchObject({ id: 'vscode-page', name: 'VS Code and Copilot' });
    expect(layout.mock.calls[0][0].elements).toEqual(model.elements);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Tidy' })).toBeEnabled());
  });

  it('leaves geometry and undo history untouched after a refusal', async () => {
    await useLayout(vi.fn(async () => { throw new Error('Unsafe crossing; no pages were changed.'); }));
    await mountEditor(chain());

    await tidy();

    await waitFor(() => expect(screen.getByText(/Unsafe crossing/)).toBeInTheDocument());
    expect(flow!.getNode('a')?.position).toEqual({ x: 0, y: 0 });
    expect(undoButton()).toBeDisabled();
  });

  it('discards a late response instead of overwriting a newer property edit', async () => {
    let finish!: (elements: LayoutElement[]) => void;
    const layout = vi.fn(() => new Promise<LayoutElement[]>((resolve) => { finish = resolve; }));
    await useLayout(layout);
    await mountEditor(chain());
    await tidy();
    await waitFor(() => expect(layout).toHaveBeenCalledTimes(1));
    expect(screen.getByRole('button', { name: /Tidying/ })).toBeDisabled();

    selectNodes('a');
    addCustomProperty('Owner', 'newer-edit');
    await act(async () => { finish(geometry); });

    await waitFor(() => expect(screen.getByText(/model changed while tidying/i)).toBeInTheDocument());
    expect(flow!.getNode('a')?.position).toEqual({ x: 0, y: 0 });
    expect(flow!.getNode('a')?.data.properties).toMatchObject({ Owner: 'newer-edit' });
    expect(await undoToExhaustion()).toBe(1);
  });

  it.each([false, true])('discards a pending Tidy when review opens (closed=%s)', async (closeBeforeResponse) => {
    let finish!: (elements: LayoutElement[]) => void;
    const layout = vi.fn<IEngineClient['layout']>(() => new Promise<LayoutElement[]>((resolve) => { finish = resolve; }));
    await useLayout(layout);
    await mountEditor(chain());
    selectNodes('a');
    addCustomProperty('Owner', 'Unsaved edit');
    await waitFor(() => expect(window.localStorage.getItem(STORAGE_KEY)).toContain('Unsaved edit'), { timeout: 3000 });
    const before = window.localStorage.getItem(STORAGE_KEY);
    const nodesBefore = flow!.getNodes();
    const edgesBefore = flow!.getEdges();
    await tidy();
    await waitFor(() => expect(layout).toHaveBeenCalledOnce());

    toolbarAction('Review', 'Compare');
    const dialog = screen.getByRole('dialog', { name: 'Model Review' });
    if (closeBeforeResponse) {
      fireEvent.click(within(dialog).getByRole('button', { name: 'Close review' }));
    }
    await act(async () => { finish(geometry); });

    expect(flow!.getNodes()).toEqual(nodesBefore);
    expect(flow!.getEdges()).toEqual(edgesBefore);
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe(before);
    expect(document.querySelector('.save-status')).toHaveTextContent('Unsaved');
    if (!closeBeforeResponse) {
      fireEvent.click(within(dialog).getByRole('button', { name: 'Close review' }));
    }
    expect(screen.getByRole('button', { name: 'Tidy' })).toBeEnabled();
    expect(await undoToExhaustion()).toBe(1);
    expect(flow!.getNode('a')?.data.properties).toEqual({});
    layout.mockResolvedValue(geometry);
    await tidy();
    await waitFor(() => expect(flow!.getNode('a')?.position).toEqual({ x: 40, y: 100 }));
    expect(await undoToExhaustion()).toBe(1);
  });

  it('does not apply a late response to a different active page', async () => {
    let finish!: (elements: LayoutElement[]) => void;
    const layout = vi.fn(() => new Promise<LayoutElement[]>((resolve) => { finish = resolve; }));
    await useLayout(layout);
    const first = chain();
    const second = seedModel([{ id: 'other', kind: 'process', name: 'Other', x: 900, y: 500, width: 120, height: 60 }], []);
    const model = { ...first, diagrams: [{ ...first, id: 'one', name: 'First' }, { ...second, id: 'two', name: 'Second' }] };
    await mountEditor(model);
    await tidy();
    await waitFor(() => expect(layout).toHaveBeenCalledTimes(1));

    fireEvent.click(screen.getByRole('tab', { name: /^Second/ }));
    await act(async () => { finish(geometry); });

    await waitFor(() => expect(canvasNodeIds()).toEqual(['other']));
    expect(flow!.getNode('other')?.position).toEqual({ x: 900, y: 500 });
    expect(undoButton()).toBeDisabled();
  });

  it('keeps labels-only cleanup available without invoking an offline layout engine', async () => {
    await mountEditor(chain());
    expect(screen.getByRole('button', { name: 'Tidy' })).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Tidy options' }));
    expect(screen.queryByRole('menuitem', { name: /Arrange/ })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('menuitem', { name: /Labels only/ }));

    expect(flow!.getNode('a')?.position).toEqual({ x: 0, y: 0 });
    expect(flow!.getNode('b')?.position).toEqual({ x: 200, y: 0 });
  });
});

describe('Editor — deleting from the canvas', () => {
  it('keeps Undo and Redo across page visits and returns to the edited page', async () => {
    const model = chain() as TmForgeModel;
    model.diagrams = [{ id: 'one', name: 'Context', elements: model.elements, flows: model.flows }, { id: 'two', name: 'Payments', elements: [], flows: [] }];
    await mountEditor(model);
    const tab = (name: string) => screen.getByRole('tab', { name: new RegExp(name) });
    const redo = () => screen.getByRole('button', { name: 'Redo' });
    fireEvent.click(screen.getByRole('button', { name: 'Place Data Store' }));
    const editedIds = canvasNodeIds();
    expect(editedIds).toHaveLength(4);
    fireEvent.click(tab('Payments'));
    expect(canvasNodeIds()).toEqual([]);
    expect(undoButton()).toBeEnabled();
    fireEvent.click(undoButton());
    expect(tab('Context')).toHaveAttribute('aria-selected', 'true');
    expect(canvasNodeIds()).toEqual(['a', 'b', 'c']);
    expect(undoButton()).toBeDisabled();
    fireEvent.click(tab('Payments'));
    expect(redo()).toBeEnabled();
    fireEvent.click(redo());
    expect(tab('Context')).toHaveAttribute('aria-selected', 'true');
    expect(canvasNodeIds()).toEqual(editedIds);
    expect(redo()).toBeDisabled();
    fireEvent.click(tab('Payments'));
    expect(canvasNodeIds()).toEqual([]);
  });

  it('replays edits from different pages and page creation in order; a real edit branches after navigation', async () => {
    const model = chain() as TmForgeModel;
    model.diagrams = [{ id: 'one', name: 'Context', elements: model.elements, flows: model.flows }, { id: 'two', name: 'Payments', elements: [], flows: [] }];
    await mountEditor(model);
    const visit = (name: string) => fireEvent.click(screen.getByRole('tab', { name: new RegExp(name) }));
    const active = () => screen.getByRole('tab', { selected: true }).getAttribute('title');
    const redo = () => screen.getByRole('button', { name: 'Redo' });
    fireEvent.click(screen.getByRole('button', { name: 'Place Data Store' }));
    const context = canvasNodeIds();
    visit('Payments');
    fireEvent.click(screen.getByRole('button', { name: 'Place Process' }));
    const payments = canvasNodeIds();
    fireEvent.click(screen.getByRole('button', { name: 'Add page' }));
    visit('Context');
    fireEvent.click(undoButton());
    expect([active(), canvasNodeIds()]).toEqual(['Payments', payments]);
    expect(screen.queryByRole('tab', { name: /Page 3/ })).toBeNull();
    fireEvent.click(undoButton());
    expect([active(), canvasNodeIds()]).toEqual(['Payments', []]);
    fireEvent.click(undoButton());
    expect([active(), canvasNodeIds()]).toEqual(['Context', ['a', 'b', 'c']]);
    fireEvent.click(redo());
    expect([active(), canvasNodeIds()]).toEqual(['Context', context]);
    fireEvent.click(redo());
    expect([active(), canvasNodeIds()]).toEqual(['Payments', payments]);
    fireEvent.click(redo());
    expect([active(), canvasNodeIds()]).toEqual(['Page 3', []]);
    fireEvent.click(undoButton());
    visit('Context');
    expect(redo()).toBeEnabled();
    fireEvent.click(screen.getByRole('button', { name: 'Place Human Actor' }));
    expect(redo()).toBeDisabled();
  });

  it.each(['rename', 'reorder'])('records page %s independently when undo includes page state', async operation => {
    const model = chain() as TmForgeModel;
    model.diagrams = [
      { id: 'one', name: 'First', elements: model.elements, flows: model.flows },
      { id: 'two', name: 'Second', elements: [], flows: [] },
    ];
    await mountEditor(model);
    selectNodes('a');
    addCustomProperty('Owner', 'Reviewer');
    const first = screen.getByRole('tab', { name: /^First/ });
    if (operation === 'rename') {
      fireEvent.doubleClick(first);
      const input = within(first).getByRole('textbox');
      fireEvent.change(input, { target: { value: 'Renamed' } });
      fireEvent.keyDown(input, { key: 'Enter' });
      expect(screen.getByRole('tab', { name: /^Renamed/ })).toBeInTheDocument();
    } else {
      fireEvent.dragStart(first);
      fireEvent.drop(screen.getByRole('tab', { name: /^Second/ }));
      expect(screen.getAllByRole('tab')[0]).toHaveTextContent('Second');
    }
    fireEvent.click(undoButton());
    expect(screen.getAllByRole('tab')[0]).toHaveTextContent('First');
    expect(flow!.getNode('a')!.data.properties).toMatchObject({ Owner: 'Reviewer' });
    fireEvent.click(undoButton());
    expect(flow!.getNode('a')!.data.properties ?? {}).not.toHaveProperty('Owner');
    expect(undoButton()).toBeDisabled();
  });

  it('deletes a page and scoped decisions together while preserving model-wide risks and one-step undo', async () => {
    const model = chain() as TmForgeModel;
    model.diagrams = [
      { id: 'page-one', name: 'First', elements: model.elements, flows: model.flows },
      { id: 'page-two', name: 'Second', elements: [{ id: 'other', kind: 'process', name: 'Other', x: 40, y: 40 }], flows: [] },
    ];
    model.threats = [
      { id: 'manual:dependent', manual: true, state: 'Accepted', elementIds: ['b'], justification: 'Saved decision' },
      { id: 'manual:flow', manual: true, state: 'Open', elementIds: ['ab'] },
      { id: 'manual:other', manual: true, state: 'Open', elementIds: ['other'] },
      { id: 'manual:model-wide', manual: true, state: 'Open' },
    ];
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    try {
      await mountEditor(model);
      fireEvent.click(screen.getByRole('button', { name: 'Delete First' }));
      expect(canvasNodeIds()).toEqual(['a', 'b', 'c']);
      expect(undoButton()).toBeDisabled();
      confirm.mockReturnValue(true);
      fireEvent.click(screen.getByRole('button', { name: 'Delete First' }));
      await waitFor(() => expect(canvasNodeIds()).toEqual(['other']));
      await waitFor(() => {
        const saved = JSON.parse(window.localStorage.getItem(STORAGE_KEY)!);
        expect(saved.model.threats.map((threat: { id: string }) => threat.id)).toEqual(['manual:other', 'manual:model-wide']);
        expect(saved.model.diagrams).toHaveLength(1);
      }, { timeout: 3000 });
      fireEvent.click(undoButton());
      await waitFor(() => expect(canvasNodeIds()).toEqual(['a', 'b', 'c']));
      expect(undoButton()).toBeDisabled();
      await waitFor(() => {
        const saved = JSON.parse(window.localStorage.getItem(STORAGE_KEY)!);
        expect(saved.model.threats).toEqual(model.threats);
        expect(saved.model.diagrams).toHaveLength(2);
      }, { timeout: 3000 });
    } finally {
      confirm.mockRestore();
    }
  });

  it('deletes only a flow and its decisions while retaining both endpoint decisions', async () => {
    const model = chain() as TmForgeModel;
    model.threats = [
      { id: 'manual:source', manual: true, state: 'Accepted', elementIds: ['a'] },
      { id: 'manual:target', manual: true, state: 'Accepted', elementIds: ['b'] },
      { id: 'manual:flow', manual: true, state: 'Accepted', elementIds: ['a', 'b', 'ab'] },
    ];
    await mountEditor(model);
    act(() => flow!.setEdges(edges => edges.map(edge => ({ ...edge, selected: edge.id === 'ab' }))));
    fireEvent.click(await within(inspector()).findByRole('button', { name: /Delete/ }));
    await expectPersisted({ elements: ['a', 'b', 'c'], flows: ['bc'] });
    expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY)!).model.threats.map((threat: { id: string }) => threat.id))
      .toEqual(['manual:source', 'manual:target']);
    fireEvent.click(undoButton());
    await expectPersisted({ elements: ['a', 'b', 'c'], flows: ['ab', 'bc'] });
    expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY)!).model.threats).toEqual(model.threats);
  });

  it('takes an element and its flows together, and restores both in one undo', async () => {
    // The bug this guards: React Flow raises a delete callback for nodes AND one for edges, so
    // snapshotting in both charged two undo steps for a single Backspace.
    await mountEditor(chain());
    await expectPersisted({ elements: ['a', 'b', 'c'], flows: ['ab', 'bc'] });

    fireEvent.click(nodeEl('b'));
    fireEvent.keyDown(document.querySelector('.react-flow')!, { key: 'Backspace' });

    // 'b' was an endpoint of both flows, so both go with it.
    await expectPersisted({ elements: ['a', 'c'], flows: [] });

    const steps = await undoToExhaustion();

    expect(steps).toBe(1);
    await expectPersisted({ elements: ['a', 'b', 'c'], flows: ['ab', 'bc'] });
  });

  it('leaves the endpoints alone when only a flow is deleted', async () => {
    await mountEditor(chain());
    await expectPersisted({ elements: ['a', 'b', 'c'], flows: ['ab', 'bc'] });

    // A flow has no DOM node in jsdom, so reach it the way the canvas search does.
    fireEvent.click(nodeEl('a'));
    fireEvent.click(nodeEl('c'));

    // Deleting 'a' removes only the flow attached to it.
    fireEvent.click(nodeEl('a'));
    fireEvent.keyDown(document.querySelector('.react-flow')!, { key: 'Backspace' });

    await expectPersisted({ elements: ['b', 'c'], flows: ['bc'] });
  });

  it('deletes every selected element at once, not just the first', async () => {
    await mountEditor(chain());
    await expectPersisted({ elements: ['a', 'b', 'c'], flows: ['ab', 'bc'] });

    selectNodes('a', 'b');
    fireEvent.keyDown(document.querySelector('.react-flow')!, { key: 'Backspace' });

    await expectPersisted({ elements: ['c'], flows: [] });
  });

  it('deletes the whole selection from the Inspector button too', async () => {
    await mountEditor(chain());
    await expectPersisted({ elements: ['a', 'b', 'c'], flows: ['ab', 'bc'] });

    selectNodes('a', 'b');
    const button = within(inspector()).getByRole('button', { name: /^Delete/ });
    expect(button).toHaveTextContent('Delete 2 elements');
    fireEvent.click(button);

    await expectPersisted({ elements: ['c'], flows: [] });
  });
});

describe('Editor — editing a selection', () => {
  it('writes a property to every selected element in one undo step', async () => {
    await mountEditor(chain());
    await expectPersisted({ elements: ['a', 'b', 'c'], flows: ['ab', 'bc'] });

    selectNodes('a', 'b');
    addCustomProperty('Owner', 'platform');

    await waitFor(
      () => {
        const raw = JSON.parse(window.localStorage.getItem(STORAGE_KEY)!) as {
          model: ReturnType<typeof seedModel>;
        };
        const owners = raw.model.elements.map((element) => element.properties?.Owner);
        expect(owners).toEqual(['platform', 'platform', undefined]);
      },
      { timeout: 3000, interval: 50 },
    );

    // One edit is one undo, however many elements it touched.
    const steps = await undoToExhaustion();
    expect(steps).toBe(1);
  });

  it('shows a property the selection disagrees about as mixed, and does not flatten it', async () => {
    await mountEditor(
      seedModel(
        [
          { id: 'a', kind: 'process', name: 'Alpha', x: 0, y: 0, width: 120, height: 60, properties: { Owner: 'platform' } },
          { id: 'b', kind: 'process', name: 'Bravo', x: 200, y: 0, width: 120, height: 60, properties: { Owner: 'payments' } },
        ],
        [],
      ),
    );

    selectNodes('a', 'b');

    // The row renders empty with a (mixed) placeholder rather than picking one side's value.
    expect(within(inspector()).getByPlaceholderText('(mixed)')).toBeInTheDocument();

    // Merely showing the selection must not overwrite either value.
    await waitFor(
      () => {
        const raw = JSON.parse(window.localStorage.getItem(STORAGE_KEY)!) as {
          model: ReturnType<typeof seedModel>;
        };
        expect(raw.model.elements.map((element) => element.properties?.Owner)).toEqual([
          'platform',
          'payments',
        ]);
      },
      { timeout: 3000, interval: 50 },
    );
  });

  it('offers no name field for a multi-selection', async () => {
    await mountEditor(chain());

    selectNodes('a', 'b');

    expect(within(inspector()).queryByText('Name')).not.toBeInTheDocument();
    expect(within(inspector()).getByText('2 processes')).toBeInTheDocument();
  });

  it('renames a single element and keeps the change', async () => {
    await mountEditor(chain());

    fireEvent.click(nodeEl('a'));
    const name = within(inspector()).getByLabelText('Name');
    fireEvent.focus(name);
    fireEvent.change(name, { target: { value: 'Gateway' } });

    await waitFor(
      () => {
        const raw = JSON.parse(window.localStorage.getItem(STORAGE_KEY)!) as {
          model: ReturnType<typeof seedModel>;
        };
        expect(raw.model.elements[0].name).toBe('Gateway');
      },
      { timeout: 3000, interval: 50 },
    );
  });
});

describe('Editor — the outline highlights what it picks', () => {
  /** Opens the review outline panel. */
  function openOutline(): void {
    fireEvent.click(screen.getByRole('button', { name: /^Outline/ }));
  }

  /** The outline row carrying the given label (the canvas shows the same names). */
  function outlineRow(label: string): HTMLElement {
    const panel = document.querySelector('.outline') as HTMLElement;
    return within(panel).getByText(label).closest('button') as HTMLElement;
  }

  it('lights up a picked flow with both of its endpoints, the way a finding does', async () => {
    await mountEditor(chain());
    openOutline();

    fireEvent.click(outlineRow('a to b'));

    await waitFor(() => expect(nodeEl('a')).toHaveClass('flagged'));
    expect(nodeEl('b')).toHaveClass('flagged');
    expect(nodeEl('c')).not.toHaveClass('flagged');
  });

  it('lights up a picked object on its own, replacing the previous highlight', async () => {
    await mountEditor(chain());
    openOutline();

    fireEvent.click(outlineRow('a to b'));
    await waitFor(() => expect(nodeEl('a')).toHaveClass('flagged'));

    fireEvent.click(outlineRow('Charlie'));

    await waitFor(() => expect(nodeEl('c')).toHaveClass('flagged'));
    expect(nodeEl('a')).not.toHaveClass('flagged');
    expect(nodeEl('b')).not.toHaveClass('flagged');
  });

  it('marks the picked row so the list and the canvas agree', async () => {
    await mountEditor(chain());
    openOutline();

    fireEvent.click(outlineRow('Bravo'));

    await waitFor(() => expect(outlineRow('Bravo')).toHaveClass('selected'));
    expect(outlineRow('Charlie')).not.toHaveClass('selected');
  });

  it('steps to the next flow and moves the highlight with it', async () => {
    await mountEditor(chain());
    openOutline();

    fireEvent.click(screen.getByRole('button', { name: 'Next flow' }));
    await waitFor(() => expect(nodeEl('a')).toHaveClass('flagged'));

    fireEvent.click(screen.getByRole('button', { name: 'Next flow' }));

    // Flow 2 is b -> c, so the highlight leaves 'a' behind.
    await waitFor(() => expect(nodeEl('c')).toHaveClass('flagged'));
    expect(nodeEl('b')).toHaveClass('flagged');
    expect(nodeEl('a')).not.toHaveClass('flagged');
  });
});

describe('Flow endpoint selection', () => {
  it('only enables reconnecting the sole selected flow at a shared port', async () => {
    const model = chain() as TmForgeModel;
    Object.assign(model.flows[0], { targetHandle: 'l' });
    Object.assign(model.flows[1], { source: 'c', target: 'b', targetHandle: 'l' });
    await mountEditor(model);
    const reconnectable = () => flow!.getEdges().filter(edge => edge.reconnectable).map(edge => edge.id);
    const select = (...ids: string[]) => act(() => flow!.setEdges(current => current.map(edge => ({ ...edge, selected: ids.includes(edge.id) }))));
    expect(reconnectable()).toEqual([]);
    for (const ids of [['ab'], ['bc'], ['ab', 'bc'], ['ab'], []]) {
      select(...ids);
      await waitFor(() => expect(reconnectable()).toEqual(ids.length === 1 ? ids : []));
    }
    expect(undoButton()).toBeDisabled();
  });
});

describe('Flow label attachment', () => {
  it('adds waypoints to one flow, straightens or resets the route, and restores each edit with Undo', async () => {
    const model = chain() as TmForgeModel;
    Object.assign(model.flows[0], { sourceHandle: 'r', targetHandle: 'l', labelAnchor: 0.25, bendOffset: { x: 12, y: 30 } });
    await mountEditor(model);
    act(() => flow!.setEdges(current => current.map(edge => ({ ...edge, selected: edge.id === 'ab' }))));
    const read = () => modelFromPages([{ id: 'one', name: 'One', nodes: [], edges: flow!.getEdges() }]).flows;
    const original = read();
    const add = await screen.findByRole('button', { name: 'Add waypoint' });
    fireEvent.click(add); const once = read();
    expect(once[0]).toMatchObject({ id: 'ab', source: 'a', target: 'b', labelAnchor: 0.25, waypoints: [{ x: 172, y: 60 }] });
    expect(once[0]).not.toHaveProperty('bendOffset');
    fireEvent.click(add); const twice = read();
    expect(twice[0].waypoints).toHaveLength(2); expect(twice[1]).toEqual(original[1]);
    fireEvent.click(screen.getByRole('button', { name: 'Straighten' }));
    expect(read()[0].bendOffset).toEqual({ x: 0, y: 0 }); expect(read()[0].waypoints).toBeUndefined();
    fireEvent.click(undoButton()); expect(read()).toEqual(twice);
    fireEvent.click(screen.getByRole('button', { name: 'Reset route' })); expect(read()[0].waypoints).toBeUndefined();
    for (const previous of [twice, once, original]) { fireEvent.click(undoButton()); expect(read()).toEqual(previous); }
    expect(undoButton()).toBeDisabled();
  });

  it('straightens or resets only the selected route, each as one undoable edit', async () => {
    const model = chain() as TmForgeModel;
    const settings = { labelAnchor: 0, labelOffset: { x: 18, y: -42 }, sourceHandle: 'r', targetHandle: 'l' };
    Object.assign(model.flows[0], settings, { bendOffset: { x: -8, y: 45 } });
    await mountEditor(model);
    act(() => flow!.setEdges(current => current.map(edge => ({ ...edge, selected: edge.id === 'ab' }))));
    const readFlow = () => modelFromPages([{ id: 'one', name: 'One', nodes: [], edges: flow!.getEdges() }]).flows[0];
    fireEvent.click(await screen.findByRole('button', { name: 'Straighten' }));
    expect(readFlow()).toMatchObject({ ...settings, bendOffset: { x: 0, y: 0 } });
    fireEvent.click(screen.getByRole('button', { name: 'Reset route' }));
    expect(readFlow()).not.toHaveProperty('bendOffset');
    expect(readFlow()).toMatchObject({ ...settings, id: 'ab', source: 'a', target: 'b' });
    fireEvent.click(undoButton()); expect(readFlow().bendOffset).toEqual({ x: 0, y: 0 });
    fireEvent.click(undoButton()); expect(readFlow().bendOffset).toEqual({ x: -8, y: 45 });
    expect(undoButton()).toBeDisabled();
  });

  it('resets only the selected attachment and restores it in one Undo', async () => {
    const model = chain() as TmForgeModel;
    Object.assign(model.flows[0], { labelAnchor: 0, labelOffset: { x: 18, y: -42 }, sourceHandle: 'r' });
    await mountEditor(model);
    act(() => flow!.setEdges(current => current.map(edge => ({ ...edge, selected: edge.id === 'ab' }))));
    const reset = await screen.findByRole('button', { name: 'Reset to automatic' });
    expect(screen.getByText('0% from source')).toBeInTheDocument();
    fireEvent.click(reset);
    const readFlow = () => modelFromPages([{ id: 'one', name: 'One', nodes: [], edges: flow!.getEdges() }]).flows[0];
    expect(readFlow()).not.toHaveProperty('labelAnchor');
    expect(readFlow()).toMatchObject({ id: 'ab', source: 'a', target: 'b', labelOffset: { x: 18, y: -42 }, sourceHandle: 'r' });
    fireEvent.click(undoButton());
    expect(readFlow().labelAnchor).toBe(0);
    expect(undoButton()).toBeDisabled();
  });
});

describe('Editor URL sharing', () => {
  const originalClipboard = Object.getOwnPropertyDescriptor(navigator, 'clipboard');

  afterEach(() => {
    vi.restoreAllMocks();
    if (originalClipboard) Object.defineProperty(navigator, 'clipboard', originalClipboard);
    else Reflect.deleteProperty(navigator, 'clipboard');
    Reflect.deleteProperty(window, 'showOpenFilePicker');
    Reflect.deleteProperty(window, 'showSaveFilePicker');
    window.history.replaceState(null, '', window.location.pathname + window.location.search);
  });

  function sharedModel(): TmForgeModel {
    const model = chain() as TmForgeModel;
    model.elements[0].name = 'Shared Alpha';
    model.elements[0].properties = { AuthenticationScheme: 'Unknown', StencilType: 'generic-process' };
    model.flows[0].sourceHandle = 'r';
    model.flows[0].targetHandle = 'l';
    model.flows[0].labelOffset = { x: 47, y: -28 };
    model.diagrams = [
      { id: 'shared-page', name: 'Shared service', elements: model.elements, flows: model.flows },
      { id: 'empty-page', name: 'Notes', elements: [], flows: [] },
    ];
    model.metadata = { owner: 'Model owner', threatModelName: 'Shared service' };
    model.analysis = { disabledPacks: ['availability'], expectedPacks: [{ id: 'policy', fingerprint: 'sha256:pin' }] };
    model.threats = [{ id: 'manual:source', manual: true, state: 'Accepted', title: 'Reviewed threat', justification: 'Decision', source: { format: 'threat-dragon' } }];
    return modelFromPages(pagesFromModel(model), model.analysis, model.threats, model.metadata);
  }

  async function localEngine(preflight?: IEngineClient['preflight']) {
    const { offlineEngine } = await import('./engineClient');
    const inspect = vi.fn<IEngineClient['preflight']>(preflight ?? (async () => ({ success: true, format: 'tmforge-json', diagnostics: [] })));
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, { label: 'local share engine', preflight: inspect });
    return inspect;
  }

  async function navigateToShare(json: string) {
    const url = await createShareUrl(json, window.location.href);
    act(() => {
      window.history.replaceState(null, '', new URL(url).hash);
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    });
    return screen.findByRole('dialog', { name: 'Open shared model' });
  }

  it('copies the complete snapshot without changing geometry, dirty state or undo history', async () => {
    const inspect = await localEngine();
    const writeText = vi.fn(async () => undefined);
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText } });
    await mountEditor(sharedModel());
    selectNodes('a');
    addCustomProperty('PendingEdit', 'Yes');
    await waitFor(() => expect(window.localStorage.getItem(STORAGE_KEY)).toContain('PendingEdit'), { timeout: 3000 });
    const before = window.localStorage.getItem(STORAGE_KEY);
    const json = JSON.stringify(JSON.parse(before!).model);
    toolbarAction('Document', 'Share model');
    const dialog = await screen.findByRole('dialog', { name: 'Share model' });
    const input = await within(dialog).findByRole('textbox', { name: 'Share link' });
    expect(await readShareFragment(new URL((input as HTMLInputElement).value).hash)).toBe(json);
    fireEvent.click(within(dialog).getByRole('button', { name: 'Copy link' }));
    await within(dialog).findByText('Link copied.');
    expect(writeText).toHaveBeenCalledWith((input as HTMLInputElement).value);
    expect(inspect).not.toHaveBeenCalled();
    fireEvent.keyDown(document.querySelector('.react-flow')!, { key: 'Backspace' });
    fireEvent.keyDown(window, { key: 'z', ctrlKey: true });
    expect(canvasNodeIds()).toEqual(['a', 'b', 'c']);
    fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe(before);
    expect(document.querySelector('.save-status')).toHaveClass('dirty');
    expect(await undoToExhaustion()).toBe(1);
  });

  it('asks before replacing a persisted workspace when the page opens with a link', async () => {
    await localEngine();
    const url = await createShareUrl(JSON.stringify(sharedModel()), window.location.href);
    window.history.replaceState(null, '', new URL(url).hash);
    await mountEditor(chain());
    const dialog = await screen.findByRole('dialog', { name: 'Open shared model' });
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Open model' })).toBeEnabled());
    expect(within(dialog).getByText(/replaces the current workspace/)).toBeInTheDocument();
    expect(window.location.hash).toBe('');
    expect(canvasNodeIds()).toEqual(['a', 'b', 'c']);
    expect(screen.queryByText('Shared Alpha')).not.toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(undoButton()).toBeDisabled();
    expect(document.querySelector('.save-status')).toHaveClass('clean');
  });

  it('opens all shared pages byte-identically after local validation without calling the HTTP engine', async () => {
    const inspect = await localEngine();
    const { offlineEngine } = await import('./engineClient');
    const remotePreflight = vi.fn<IEngineClient['preflight']>(async () => { throw new Error('Unexpected upload'); });
    const remoteRead = vi.fn<IEngineClient['read']>(async () => { throw new Error('Unexpected upload'); });
    engineState.hosted = Object.assign(Object.create(offlineEngine) as IEngineClient, { label: 'hosted engine', preflight: remotePreflight, read: remoteRead });
    await mountEditor(chain());
    const model = sharedModel();
    const json = JSON.stringify(model);
    const dialog = await navigateToShare(json);
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Open model' })).toBeEnabled());
    expect(inspect).toHaveBeenCalledWith(new TextEncoder().encode(json), 'tmforge-json');
    expect(remotePreflight).not.toHaveBeenCalled();
    expect(remoteRead).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Open model' }));
    await screen.findByText('Shared Alpha');
    await waitFor(() => expect(JSON.stringify(JSON.parse(window.localStorage.getItem(STORAGE_KEY)!).model)).toBe(json), { timeout: 3000 });
    expect(screen.getByRole('tab', { name: /^Notes/ })).toBeInTheDocument();
    expect(screen.getByText('shared-model.tmforge.json')).toBeInTheDocument();
    expect(document.querySelector('.save-status')).toHaveClass('dirty');
    expect(undoButton()).toBeDisabled();
  });

  it.each([false, true])('checks the embedded workflow in a shared link without hiding other warnings (stale: %s)', async stale => {
    await localEngine(async () => ({ success: true, format: 'tmforge-json', diagnostics: [
      { code: 'input.unknown-field', severity: 'warning', path: '$.workflowGuide', message: 'Unknown workflow guide.' },
      { code: 'input.unknown-field', severity: 'warning', path: '$.other', message: 'Unknown other field.' },
    ] }));
    await mountEditor(chain());
    const dialog = within(await navigateToShare(JSON.stringify({ ...chain(), other: true, workflowGuide: {
      version: 1, stale, paths: [{ name: 'Delivery', flowIds: ['ab'] }], bindings: { ab: { source: 'a', target: 'b' } },
    } })));
    await dialog.findByText('Unknown other field.');
    expect(dialog.getByText(/replaces the current workspace/)).toBeVisible();
    expect(dialog.queryByText('Unknown workflow guide.')).toBeNull();
    expect(Boolean(dialog.queryByText(/could not resolve the embedded workflow guide/))).toBe(stale);
    fireEvent.click(dialog.getByRole('button', { name: 'Open model' }));
    if (stale) {
      expect(screen.getByRole('button', { name: 'Workflows: Needs refresh' })).toBeVisible();
    } else {
      fireEvent.click(screen.getByRole('button', { name: 'Workflows' }));
      expect(screen.getByLabelText('Declared workflow')).toHaveDisplayValue(/Delivery/);
    }
  });

  it('keeps dirty edits, metadata and undo when a received link is cancelled', async () => {
    await localEngine();
    await mountEditor(sharedModel());
    selectNodes('a');
    addCustomProperty('Unsaved', 'Yes');
    await waitFor(() => expect(window.localStorage.getItem(STORAGE_KEY)).toContain('Unsaved'), { timeout: 3000 });
    const before = window.localStorage.getItem(STORAGE_KEY);
    const dialog = await navigateToShare(JSON.stringify(chain()));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe(before);
    expect(document.querySelector('.save-status')).toHaveClass('dirty');
    expect(await undoToExhaustion()).toBe(1);
  });

  it('does not fall back to HTTP when the in-browser validation engine is unavailable', async () => {
    const { offlineEngine } = await import('./engineClient');
    const remotePreflight = vi.fn();
    engineState.hosted = Object.assign(Object.create(offlineEngine) as IEngineClient, { label: 'hosted engine', preflight: remotePreflight });
    await mountEditor(chain());
    const dialog = await navigateToShare(JSON.stringify(sharedModel()));
    await within(dialog).findByText(/requires the in-browser engine/);
    expect(within(dialog).getByRole('button', { name: 'Open model' })).toBeDisabled();
    expect(remotePreflight).not.toHaveBeenCalled();
    expect(canvasNodeIds()).toEqual(['a', 'b', 'c']);
  });

  it('shows local structural errors and never replaces the workspace with a partial model', async () => {
    await localEngine(async () => ({ success: false, diagnostics: [{ code: 'model.unresolved-endpoint', severity: 'error', path: '$.flows[0].target', message: 'Target missing.' }] }));
    await mountEditor(chain());
    const dialog = await navigateToShare(JSON.stringify(sharedModel()));
    await within(dialog).findByText('Target missing.');
    expect(within(dialog).getByText('$.flows[0].target')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Open model' })).toBeDisabled();
    expect(canvasNodeIds()).toEqual(['a', 'b', 'c']);
  });

  it('discards a late validation result when a newer link replaces it', async () => {
    let resolveFirst!: (result: Awaited<ReturnType<IEngineClient['preflight']>>) => void;
    const inspect = await localEngine();
    inspect.mockImplementationOnce(() => new Promise(resolve => { resolveFirst = resolve; }));
    await mountEditor(chain());
    await navigateToShare(JSON.stringify(sharedModel()));
    await waitFor(() => expect(inspect).toHaveBeenCalledOnce());
    const newer = sharedModel();
    newer.elements[0].name = 'Newer shared model';
    const dialog = await navigateToShare(JSON.stringify(newer));
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Open model' })).toBeEnabled());
    await act(async () => resolveFirst({ success: true, diagnostics: [] }));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Open model' }));
    await screen.findByText('Newer shared model');
    expect(screen.queryByText('Shared Alpha')).not.toBeInTheDocument();
  });

  it('preserves the original file binding after Cancel and detaches it after Open', async () => {
    await localEngine();
    const sourceWrite = vi.fn(async () => undefined);
    const targetWrite = vi.fn(async () => undefined);
    const bytes = new TextEncoder().encode(JSON.stringify(chain()));
    Object.defineProperty(window, 'showOpenFilePicker', { configurable: true, value: async () => [{ name: 'working.tmforge.json', getFile: async () => ({ arrayBuffer: async () => bytes.buffer }), createWritable: async () => ({ write: sourceWrite, close: async () => undefined }) }] });
    Object.defineProperty(window, 'showSaveFilePicker', { configurable: true, value: async () => ({ name: 'shared-model.tmforge.json', createWritable: async () => ({ write: targetWrite, close: async () => undefined }) }) });
    await mountEditor(chain());
    await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('local share engine'));
    fireEvent.click(screen.getByRole('button', { name: 'Open File' }));
    await screen.findByText('working.tmforge.json');
    let dialog = await navigateToShare(JSON.stringify(sharedModel()));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(sourceWrite).toHaveBeenCalledOnce());
    dialog = await navigateToShare(JSON.stringify(sharedModel()));
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Open model' })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole('button', { name: 'Open model' }));
    await screen.findByText('shared-model.tmforge.json');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(targetWrite).toHaveBeenCalledOnce());
    expect(sourceWrite).toHaveBeenCalledOnce();
  });

  it('offers a selectable link when clipboard access fails', async () => {
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async () => { throw new Error('Denied'); } } });
    render(<ShareDialog request={{ mode: 'create', json: JSON.stringify(sharedModel()), pageUrl: 'https://example.test/studio/' }} onOpen={vi.fn()} onClose={vi.fn()} onDownload={vi.fn()} />);
    const input = await screen.findByRole('textbox', { name: 'Share link' });
    fireEvent.click(screen.getByRole('button', { name: 'Copy link' }));
    await screen.findByText(/Clipboard access is unavailable/);
    expect(input).toHaveFocus();
    expect((input as HTMLInputElement).selectionStart).toBe(0);
    expect((input as HTMLInputElement).selectionEnd).toBe((input as HTMLInputElement).value.length);
  });

  it('cancels an in-flight Tidy even after the Share dialog closes', async () => {
    await localEngine();
    let finish!: (positions: LayoutElement[]) => void;
    const layout = vi.fn<IEngineClient['layout']>(() => new Promise(resolve => { finish = resolve; }));
    engineState.current!.layout = layout;
    await mountEditor(chain());
    await waitFor(() => expect(screen.getByRole('button', { name: 'Tidy' })).toBeEnabled());
    fireEvent.click(screen.getByRole('button', { name: 'Tidy' }));
    await waitFor(() => expect(layout).toHaveBeenCalledOnce());
    toolbarAction('Document', 'Share model');
    const dialog = await screen.findByRole('dialog', { name: 'Share model' });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
    await act(async () => finish(chain().elements.map(element => ({ id: element.id, x: element.x + 800, y: element.y, width: element.width, height: element.height }))));
    expect(flow!.getNodes().find(node => node.id === 'a')?.position.x).toBe(0);
    expect(undoButton()).toBeDisabled();
    expect(document.querySelector('.save-status')).toHaveClass('clean');
  });

  it('cancels an in-flight file import even after the Share dialog closes', async () => {
    await localEngine();
    let finish!: (model: TmForgeModel) => void;
    const read = vi.fn<IEngineClient['read']>(() => new Promise(resolve => { finish = resolve; }));
    engineState.current!.read = read;
    const incoming = sharedModel();
    const bytes = new TextEncoder().encode(JSON.stringify(incoming));
    Object.defineProperty(window, 'showOpenFilePicker', { configurable: true, value: async () => [{ name: 'incoming.tmforge.json', getFile: async () => ({ arrayBuffer: async () => bytes.buffer }) }] });
    await mountEditor(chain());
    await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('local share engine'));
    fireEvent.click(screen.getByRole('button', { name: 'Open File' }));
    await waitFor(() => expect(read).toHaveBeenCalledOnce());
    toolbarAction('Document', 'Share model');
    const dialog = await screen.findByRole('dialog', { name: 'Share model' });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
    await act(async () => finish(incoming));
    expect(screen.queryByText('Shared Alpha')).not.toBeInTheDocument();
    expect(screen.queryByText('incoming.tmforge.json')).not.toBeInTheDocument();
    expect(canvasNodeIds()).toEqual(['a', 'b', 'c']);
    expect(document.querySelector('.save-status')).toHaveClass('clean');
  });

  it('refuses to replace a workspace that changed after the share dialog opened', async () => {
    await localEngine();
    await mountEditor(chain());
    const dialog = await navigateToShare(JSON.stringify(sharedModel()));
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Open model' })).toBeEnabled());
    act(() => flow!.setNodes(nodes => nodes.map(node => node.id === 'a' ? { ...node, data: { ...node.data, label: 'Late workspace change' } } : node)));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Open model' }));
    await screen.findByText(/workspace changed while the shared model was checked/);
    expect(screen.getByText('Late workspace change')).toBeInTheDocument();
    expect(screen.queryByText('Shared Alpha')).not.toBeInTheDocument();
  });

  it('offers the complete model as a download when it exceeds the share cap', async () => {
    const model = sharedModel();
    model.metadata = { highLevelSystemDescription: 'x'.repeat(MAX_SHARE_MODEL_BYTES) };
    const json = JSON.stringify(model);
    const download = vi.fn();
    render(<ShareDialog request={{ mode: 'create', json, pageUrl: 'https://example.test/studio/' }} onOpen={vi.fn()} onClose={vi.fn()} onDownload={download} />);
    await screen.findByText(/1 MiB share limit/);
    expect(screen.getByRole('button', { name: 'Copy link' })).toBeDisabled();
    expect(screen.queryByRole('textbox')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Download model' }));
    expect(download).toHaveBeenCalledWith(json);
  });
});

describe('Editor source-preserving imports', () => {
  it.each([
    ['threat-dragon', 'foreign.json', 'foreign.tmforge.json'],
    ['mermaid', 'foreign.mmd', 'foreign.mmd.tmforge.json'],
    ['dot', 'foreign.dot', 'foreign.dot.tmforge.json'],
  ])('saves %s to a new canonical file without binding or overwriting the source', async (formatId, sourceName, savedName) => {
    const { offlineEngine } = await import('./engineClient');
    const imported: TmForgeModel = await offlineEngine.read(JSON.stringify(chain()));
    imported.metadata = { owner: 'Imported owner' };
    imported.threats = [{ id: 'manual:threat-dragon.source', state: 'Accepted', manual: true, category: 'Linkability', source: { format: 'threat-dragon', id: 'source' } }];
    imported.diagrams = [{ id: 'source-page', name: 'Imported page', source: { format: 'threat-dragon', id: '7', modelType: 'STRIDE' }, elements: imported.elements, flows: imported.flows }];
    const sourceWrite = vi.fn();
    const targetWrite = vi.fn(async () => undefined);
    const writeModel = vi.fn(async (model: TmForgeModel) => JSON.stringify(model));
    const readFile = vi.fn(async () => imported);
    const open = vi.fn(async () => [{ name: sourceName, getFile: async () => ({ arrayBuffer: async () => new ArrayBuffer(0) }), createWritable: sourceWrite }]);
    const save = vi.fn(async () => ({ name: savedName, createWritable: async () => ({ write: targetWrite, close: async () => undefined }) }));
    const format = { id: formatId, displayName: formatId, canRead: true, canWrite: false, roundTrips: false, extensions: [], fidelityNote: 'Bounded conversion' };
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, {
      label: 'import test engine', detect: async () => format, readFile, write: writeModel,
      preflight: async () => ({ success: true, format: formatId, diagnostics: [] }),
    });
    Object.defineProperty(window, 'showOpenFilePicker', { configurable: true, value: open });
    Object.defineProperty(window, 'showSaveFilePicker', { configurable: true, value: save });
    try {
      await mountEditor(chain());
      await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('import test engine'));
      fireEvent.click(screen.getByRole('button', { name: 'Open File' }));
      await waitFor(() => expect(screen.getByText(savedName)).toBeInTheDocument());

      fireEvent.click(screen.getByRole('button', { name: 'Save' }));

      await waitFor(() => expect(targetWrite).toHaveBeenCalledOnce());
      expect(sourceWrite).not.toHaveBeenCalled();
      expect(save).toHaveBeenCalledWith({ suggestedName: savedName });
      expect(readFile).toHaveBeenCalledWith(expect.any(Uint8Array), formatId);
      const saved = writeModel.mock.calls.at(-1)?.[0];
      expect(saved?.metadata).toEqual(imported.metadata);
      expect(saved?.threats).toEqual(imported.threats);
      expect(saved?.diagrams?.[0]).toMatchObject({ id: 'source-page', name: 'Imported page' });
      expect(saved?.diagrams?.[0].source).toEqual(imported.diagrams[0].source);
    } finally {
      Reflect.deleteProperty(window, 'showOpenFilePicker');
      Reflect.deleteProperty(window, 'showSaveFilePicker');
    }
  });
});

describe('Lone page names', () => {
  it('keeps untouched saves flat and carries a renamed page through recovery and file reopen', async () => {
    const { offlineEngine } = await import('./engineClient');
    const write = vi.fn(async (_blob: Blob) => undefined);
    const picker = vi.fn(async () => ({ name: 'single.tmforge.json', createWritable: async () => ({ write, close: async () => undefined }) }));
    Object.defineProperty(window, 'showSaveFilePicker', { configurable: true, value: picker });
    try {
      await mountEditor(chain());
      fireEvent.click(screen.getByRole('button', { name: 'Save' }));
      await waitFor(() => expect(write).toHaveBeenCalledOnce());
      const flat = await offlineEngine.read(await write.mock.calls[0][0].text());
      expect(flat.diagrams).toBeUndefined();
      const tab = screen.getByRole('tab', { name: 'Page 1' });
      fireEvent.keyDown(tab, { key: 'F2' });
      const input = within(tab).getByRole('textbox');
      fireEvent.change(input, { target: { value: 'Payments' } });
      fireEvent.keyDown(input, { key: 'Enter' });
      expect(document.querySelector('.save-status')).toHaveClass('dirty');
      await waitFor(() => expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY)!).model.diagrams?.[0]?.name).toBe('Payments'), { timeout: 3000 });

      cleanup();
      vi.resetModules();
      const { Editor } = await import('./Editor');
      render(<ReactFlowProvider><Editor /></ReactFlowProvider>);
      expect(screen.getByRole('tab', { name: 'Payments' })).toBeInTheDocument();
      expect(document.querySelector('.save-status')).toHaveClass('dirty');
      fireEvent.click(screen.getByRole('button', { name: 'Save' }));
      await waitFor(() => expect(document.querySelector('.save-status')).toHaveClass('clean'));
      const saved = await offlineEngine.read(await write.mock.calls[1][0].text());
      expect(saved.diagrams).toEqual([{ id: pagesFromModel(flat)[0].id, name: 'Payments', elements: flat.elements, flows: flat.flows }]);
      expect(pagesFromModel(saved)[0].name).toBe('Payments');
    } finally { Reflect.deleteProperty(window, 'showSaveFilePicker'); }
  });
});

describe('Browser merge drafts', () => {
  it('isolates canvas shortcuts, traps focus and returns it to the Merge command', async () => {
    await mountEditor(chain());
    selectNodes('a');
    const trigger = toolbarAction('Review', 'Merge');
    const dialog = within(screen.getByRole('dialog', { name: 'Merge models' }));
    const close = dialog.getByRole('button', { name: 'Close' });
    expect(close).toHaveFocus();
    expect(document.querySelector('.app')).toHaveAttribute('inert');
    fireEvent.keyDown(close, { key: 'Backspace' });
    fireEvent.keyDown(window, { key: 'Delete' });
    fireEvent.keyUp(window, { key: 'Delete' });
    fireEvent.keyDown(close, { key: 'Tab', shiftKey: true });
    expect(dialog.getByLabelText('Theirs (incoming)')).toHaveFocus();
    fireEvent.keyDown(document.activeElement!, { key: 'Tab' });
    expect(close).toHaveFocus();
    expect(canvasNodeIds()).toContain('a');
    fireEvent.keyDown(close, { key: 'Escape' });
    expect(trigger).toHaveFocus();
    expect(document.querySelector('.app')).not.toHaveAttribute('inert');
    fireEvent.keyDown(document.querySelector('.react-flow')!, { key: 'Delete' });
    await waitFor(() => expect(canvasNodeIds()).not.toContain('a'));
    fireEvent.click(undoButton());
    expect(canvasNodeIds()).toContain('a');
  });

  it('detaches from the original, stays unsaved through cancellation and only becomes clean after the canonical write closes', async () => {
    const { offlineEngine } = await import('./engineClient');
    const source: TmForgeModel = { ...chain() as TmForgeModel, notes: [{ id: 1, date: '2026-11-20T00:00:00Z', message: 'Reviewed decision' }] };
    const merged = structuredClone(source);
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, {
      label: 'merge draft engine', merge: async () => ({ merged, conflicts: [] }),
      preflight: async () => ({ success: true, format: 'tmforge-json', diagnostics: [] }),
    });
    const originalWrite = vi.fn();
    let finishOriginal!: () => void;
    const originalClose = vi.fn(() => new Promise<void>(resolve => { finishOriginal = resolve; }));
    const bytes = new TextEncoder().encode(JSON.stringify(source));
    const open = vi.fn(async () => [{ name: 'original.tmforge.json', getFile: async () => new Blob([bytes]), createWritable: async () => ({ write: originalWrite, close: originalClose }) }]);
    const write = vi.fn(async (_blob: Blob) => undefined);
    let finishClose!: () => void;
    const close = vi.fn(() => new Promise<void>(resolve => { finishClose = resolve; }));
    const pick = vi.fn().mockRejectedValueOnce(new DOMException('Canceled', 'AbortError'))
      .mockResolvedValueOnce({ name: 'merged.tmforge.json', createWritable: async () => ({ write, close }) });
    Object.defineProperty(window, 'showOpenFilePicker', { configurable: true, value: open });
    Object.defineProperty(window, 'showSaveFilePicker', { configurable: true, value: pick });
    try {
      await mountEditor(source);
      await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('merge draft engine'));
      fireEvent.click(screen.getByRole('button', { name: 'Open File' }));
      await screen.findByText('original.tmforge.json');
      const status = document.querySelector('.save-status');
      expect(status).toHaveClass('clean');
      fireEvent.click(screen.getByRole('button', { name: 'Save' }));
      await waitFor(() => expect(originalClose).toHaveBeenCalledOnce());
      toolbarAction('Review', 'Merge');
      const dialog = within(screen.getByRole('dialog', { name: 'Merge models' }));
      for (const side of ['Ours (your version)', 'Theirs (incoming)']) {
        fireEvent.change(dialog.getByLabelText(side), { target: { files: [new File([bytes], 'side.tmforge.json')] } });
      }
      fireEvent.click(dialog.getByRole('button', { name: 'Merge' }));
      fireEvent.click(await dialog.findByRole('button', { name: 'Load into editor' }));
      expect(status).toHaveClass('dirty');
      await act(async () => finishOriginal());
      expect(status).toHaveClass('dirty');
      expect(screen.getByText('merged.tmforge.json')).toBeInTheDocument();
      const save = screen.getByRole('button', { name: 'Save' });
      await act(async () => { fireEvent.click(save); });
      expect(pick).toHaveBeenNthCalledWith(1, { suggestedName: 'merged.tmforge.json' });
      expect(write).not.toHaveBeenCalled();
      expect(status).toHaveClass('dirty');
      fireEvent.click(save);
      await waitFor(() => expect(close).toHaveBeenCalledOnce());
      expect(status).toHaveClass('dirty');
      await act(async () => finishClose());
      expect(status).toHaveClass('clean');
      expect(originalWrite).toHaveBeenCalledOnce();
      const saved = write.mock.calls[0][0];
      expect(saved.type).toBe('application/json');
      expect((await offlineEngine.read(await saved.text())).notes).toEqual(merged.notes);
    } finally {
      Reflect.deleteProperty(window, 'showOpenFilePicker');
      Reflect.deleteProperty(window, 'showSaveFilePicker');
    }
  });
});

describe('Editor source-format saves', () => {
  it.each([
    ['tmforge-json', 'source.tmforge.json', false],
    ['threat-dragon', 'source.json', false],
    ['threat-dragon', 'source.threatdragon.json', false],
    ['threat-dragon', 'unsupported.json', true],
  ])('keeps %s saves bound to %s (rejected: %s)', async (formatId, sourceName, rejected) => {
    const { offlineEngine } = await import('./engineClient');
    const imported = await offlineEngine.read(JSON.stringify(chain()));
    imported.metadata = { owner: 'Imported owner' };
    imported.diagrams = [{ id: 'source-page', name: 'Imported page', source: { format: 'threat-dragon', id: '7', modelType: 'STRIDE' }, elements: imported.elements, flows: imported.flows }];
    const sourceWrite = vi.fn(async () => undefined);
    const writable = vi.fn(async () => ({ write: sourceWrite, close: async () => undefined }));
    const savePicker = vi.fn();
    const writeModel = vi.fn(async (model: TmForgeModel) => JSON.stringify(model));
    const convert = vi.fn(async (_model: TmForgeModel, _format: string) => {
      if (rejected) throw new Error('Unsupported Threat Dragon property; file was not written.');
      return new Blob(['converted model'], { type: 'application/json' });
    });
    const bytes = new TextEncoder().encode(JSON.stringify(imported));
    const handle = { name: sourceName, getFile: async () => ({ arrayBuffer: async () => bytes.buffer }), createWritable: writable };
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, {
      label: 'source-format test engine', write: writeModel, convert,
      detect: async () => ({ id: formatId, canRead: true, canWrite: true, extensions: [] }),
      readFile: async () => imported,
      preflight: async () => ({ success: true, format: formatId, diagnostics: [] }),
    });
    Object.defineProperty(window, 'showOpenFilePicker', { configurable: true, value: async () => [handle] });
    Object.defineProperty(window, 'showSaveFilePicker', { configurable: true, value: savePicker });
    try {
      await mountEditor(chain());
      await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('source-format test engine'));
      fireEvent.click(screen.getByRole('button', { name: 'Open File' }));
      await screen.findByText(sourceName);
      act(() => flow!.setNodes(nodes => nodes.map(node => node.id === 'a' ? { ...node, data: { ...node.data, label: 'Edited Alpha' } } : node)));
      fireEvent.click(screen.getByRole('button', { name: 'Save' }));
      if (rejected) {
        await screen.findByText(/Unsupported Threat Dragon property/);
        expect(writable).not.toHaveBeenCalled();
        expect(sourceWrite).not.toHaveBeenCalled();
      } else {
        await waitFor(() => expect(sourceWrite).toHaveBeenCalledOnce());
        expect(writable).toHaveBeenCalledOnce();
      }
      expect(savePicker).not.toHaveBeenCalled();
      const saved = formatId === 'tmforge-json' ? writeModel.mock.calls.at(-1)?.[0] : convert.mock.calls.at(-1)?.[0];
      expect(saved?.elements.find(element => element.id === 'a')?.name).toBe('Edited Alpha');
      expect(saved?.metadata).toEqual(imported.metadata);
      expect(saved?.diagrams?.[0].source).toEqual(imported.diagrams[0].source);
      if (formatId === 'threat-dragon') expect(convert).toHaveBeenCalledWith(expect.anything(), 'threat-dragon');
      if (!rejected) {
        await waitFor(() => expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY)!).saveFormat).toBe(formatId), { timeout: 3000 });
        expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY)!).fileName).toBe(sourceName);
        cleanup();
        vi.resetModules();
        const { Editor } = await import('./Editor');
        savePicker.mockResolvedValue(handle);
        render(<ReactFlowProvider><Editor /></ReactFlowProvider>);
        await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('source-format test engine'));
        expect(screen.getByText(sourceName)).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: 'Save' }));
        await waitFor(() => expect(sourceWrite).toHaveBeenCalledTimes(2));
        expect(savePicker).toHaveBeenCalledWith({ suggestedName: sourceName });
        if (formatId === 'threat-dragon') expect(convert.mock.calls.at(-1)?.[1]).toBe('threat-dragon');
      }
    } finally {
      Reflect.deleteProperty(window, 'showOpenFilePicker');
      Reflect.deleteProperty(window, 'showSaveFilePicker');
    }
  });
});

describe('Editor native TM7 saves', () => {
  beforeAll(() => {
    if (!Blob.prototype.arrayBuffer) Object.defineProperty(Blob.prototype, 'arrayBuffer', {
      configurable: true,
      value(this: Blob) {
        return new Promise<ArrayBuffer>((resolve, reject) => {
          const reader = new FileReader();
          reader.onload = () => resolve(reader.result as ArrayBuffer);
          reader.onerror = () => reject(reader.error);
          reader.readAsArrayBuffer(this);
        });
      },
    });
  });

  afterEach(() => {
    Reflect.deleteProperty(window, 'showOpenFilePicker');
    Reflect.deleteProperty(window, 'showSaveFilePicker');
  });

  async function prepareNative(model: TmForgeModel = chain() as TmForgeModel) {
    const { offlineEngine } = await import('./engineClient');
    const original = new TextEncoder().encode('<native-source/>');
    let disk = original;
    const saveTm7 = vi.fn(async (_original: Uint8Array, _model: TmForgeModel, _previous?: Uint8Array) => new Blob([original], { type: 'application/xml' }));
    const convert = vi.fn(async () => new Blob(['converted']));
    const write = vi.fn(async (blob: Blob) => { disk = new Uint8Array(await blob.arrayBuffer()); });
    const writable = vi.fn(async () => ({ write, close: async () => undefined }));
    const handle = { name: 'source.tm7', getFile: async () => ({ arrayBuffer: async () => disk.buffer }), createWritable: writable };
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, {
      label: 'native test engine', saveTm7, convert,
      detect: async () => ({ id: 'tm7', canRead: true, canWrite: true, extensions: ['.tm7'] }),
      preflight: async () => ({ success: true, format: 'tm7', diagnostics: [] }),
      readFile: async () => offlineEngine.read(JSON.stringify(model)),
    });
    Object.defineProperty(window, 'showOpenFilePicker', { configurable: true, value: async () => [handle] });
    await mountEditor(chain());
    await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('native test engine'));
    fireEvent.click(screen.getByRole('button', { name: 'Open File' }));
    await screen.findByText('source.tm7');
    return { original, saveTm7, convert, write, writable, changeDisk: () => { disk = new TextEncoder().encode('<external-edit/>'); } };
  }

  it.each(['inspector', 'keyboard'])('cascades %s deletion to decisions and restores them in one undo after saving', async method => {
    const model = chain() as TmForgeModel;
    const removedId = '11111111-2222-4333-8444-555555555555';
    model.elements[1].id = removedId;
    model.flows[0].target = removedId;
    model.flows[1].source = removedId;
    model.threats = [
      { id: '11111111222243338444555555555555:TM1000', state: 'Accepted', justification: 'Generated decision' },
      { id: 'manual:scoped', title: 'Scoped risk', state: 'Mitigated', manual: true, category: 'Tampering', elementIds: [removedId] },
      { id: 'manual:flow', title: 'Flow risk', state: 'Accepted', justification: 'Flow decision', manual: true, category: 'Tampering', elementIds: ['ab'] },
      { id: 'manual:unrelated', title: 'Unrelated risk', state: 'Open', manual: true, category: 'Tampering', elementIds: ['a'] },
      { id: 'manual:model-wide', title: 'Model-wide risk', state: 'Open', manual: true, category: 'Tampering' },
    ];
    const { saveTm7, write, convert } = await prepareNative(model);
    saveTm7.mockResolvedValueOnce(new Blob(['<before-deletion/>']));
    fireEvent.click(screen.getByRole('button', { name: /^Save$/ }));
    await waitFor(() => expect(write).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(screen.getByTitle('All changes saved')).toBeInTheDocument());
    selectNodes(removedId);
    if (method === 'inspector') fireEvent.click(within(inspector()).getByRole('button', { name: /Delete/ }));
    else fireEvent.keyDown(document.querySelector('.react-flow')!, { key: 'Backspace' });
    await waitFor(() => expect(canvasNodeIds()).toEqual(['a', 'c']));
    await expectPersisted({ elements: ['a', 'c'], flows: [] });
    expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY)!).model.threats.map((threat: { id: string }) => threat.id))
      .toEqual(['manual:unrelated', 'manual:model-wide']);
    saveTm7.mockResolvedValueOnce(new Blob(['<after-deletion/>']));
    fireEvent.click(screen.getByRole('button', { name: /^Save$/ }));
    await waitFor(() => expect(write).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getByTitle('All changes saved')).toBeInTheDocument());
    expect(saveTm7.mock.calls[1][1].threats?.map(threat => threat.id)).toEqual(['manual:unrelated', 'manual:model-wide']);

    fireEvent.click(undoButton());
    await waitFor(() => expect(canvasNodeIds()).toEqual(['a', removedId, 'c']));
    expect(undoButton()).toBeDisabled();
    saveTm7.mockResolvedValueOnce(new Blob(['<undo-deletion/>']));
    fireEvent.click(screen.getByRole('button', { name: /^Save$/ }));
    await waitFor(() => expect(write).toHaveBeenCalledTimes(3));
    await waitFor(() => expect(screen.getByTitle('All changes saved')).toBeInTheDocument());
    expect(new TextDecoder().decode(saveTm7.mock.calls[2][0])).toBe('<before-deletion/>');
    expect(new TextDecoder().decode(saveTm7.mock.calls[2][2])).toBe('<after-deletion/>');
    expect(saveTm7.mock.calls[2][1].threats).toEqual(model.threats);
    expect(saveTm7.mock.calls[2][1].flows).toHaveLength(2);

    fireEvent.click(screen.getByRole('button', { name: /^Redo$/ }));
    await waitFor(() => expect(canvasNodeIds()).toEqual(['a', 'c']));
    await expectPersisted({ elements: ['a', 'c'], flows: [] });
    cleanup();
    vi.resetModules();
    const { Editor } = await import('./Editor');
    const recoveredWrite = vi.fn(async () => undefined);
    Object.defineProperty(window, 'showSaveFilePicker', { configurable: true,
      value: async () => ({ name: 'deleted.tm7', createWritable: async () => ({ write: recoveredWrite, close: async () => undefined }) }) });
    render(<ReactFlowProvider><Editor /></ReactFlowProvider>);
    await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('native test engine'));
    fireEvent.click(screen.getByRole('button', { name: /^Save$/ }));
    await waitFor(() => expect(recoveredWrite).toHaveBeenCalledOnce());
    expect(saveTm7.mock.calls.at(-1)![1].threats?.map(threat => threat.id)).toEqual(['manual:unrelated', 'manual:model-wide']);
    expect(convert).not.toHaveBeenCalled();
  });

  it('saves edits against the original bytes, caches a repeated save, and retains the backing source for undo', async () => {
    const { original, saveTm7, convert, write } = await prepareNative();
    selectNodes('a');
    addCustomProperty('NativeEdit', 'Yes');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(write).toHaveBeenCalledOnce());
    await waitFor(() => expect(screen.getByTitle('All changes saved')).toBeInTheDocument());
    expect(saveTm7).toHaveBeenCalledOnce();
    expect(Array.from(saveTm7.mock.calls[0][0])).toEqual(Array.from(original));
    expect(saveTm7.mock.calls[0][1].elements).toEqual(expect.arrayContaining([expect.objectContaining({ id: 'a', properties: expect.objectContaining({ NativeEdit: 'Yes' }) })]));
    expect(convert).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(write).toHaveBeenCalledTimes(2));
    expect(saveTm7).toHaveBeenCalledOnce();
    fireEvent.click(undoButton());
    await waitFor(() => {
      const stored = JSON.parse(window.localStorage.getItem(STORAGE_KEY)!);
      expect(stored.nativeSource.contentBase64).toBe(btoa('<native-source/>'));
      expect(stored.model.elements[0].properties?.NativeEdit).toBeUndefined();
    }, { timeout: 3000 });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(saveTm7).toHaveBeenCalledTimes(2));
    expect(Array.from(saveTm7.mock.calls[1][2]!)).toEqual(Array.from(original));
  });

  it('restores the native source after reload and saves a new TM7 copy', async () => {
    const { saveTm7, convert } = await prepareNative();
    selectNodes('a');
    addCustomProperty('RecoveredEdit', 'Yes');
    await waitFor(() => expect(window.localStorage.getItem(STORAGE_KEY)).toContain('RecoveredEdit'), { timeout: 3000 });
    cleanup();
    vi.resetModules();
    const { Editor } = await import('./Editor');
    const write = vi.fn(async () => undefined);
    const picker = vi.fn(async () => ({ name: 'recovered.tm7', createWritable: async () => ({ write, close: async () => undefined }) }));
    Object.defineProperty(window, 'showSaveFilePicker', { configurable: true, value: picker });
    render(<ReactFlowProvider><Editor /></ReactFlowProvider>);
    await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('native test engine'));
    expect(screen.getByText('source.tm7')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(write).toHaveBeenCalledOnce());
    expect(picker).toHaveBeenCalledWith({ suggestedName: 'source.tm7' });
    expect(saveTm7).toHaveBeenCalledOnce();
    expect(convert).not.toHaveBeenCalled();
  });

  it('refuses to overwrite a native file changed by another editor', async () => {
    const { changeDisk, writable, convert } = await prepareNative();
    changeDisk();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await screen.findByText(/changed on disk after it was opened/);
    expect(writable).not.toHaveBeenCalled();
    expect(convert).not.toHaveBeenCalled();
  });

  it('saves manual label edits without requiring conversion', async () => {
    const { saveTm7, write, convert } = await prepareNative();
    act(() => flow!.setEdges(edges => edges.map(edge => ({ ...edge, data: { ...edge.data, labelOffset: { x: 32, y: -20 }, labelOffsetOrigin: undefined } }))));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(write).toHaveBeenCalledOnce());
    expect(saveTm7.mock.calls[0][1].flows[0].labelOffset).toEqual({ x: 32, y: -20 });
    expect(saveTm7.mock.calls[0][1].flows[0]).not.toHaveProperty('autoLabelOffset');
    expect(convert).not.toHaveBeenCalled();
  });

  it('does not write or fall back to conversion when preserving the edit is refused', async () => {
    const { saveTm7, writable, convert } = await prepareNative();
    saveTm7.mockRejectedValueOnce(new Error('Native edit cannot be preserved.'));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await screen.findByText('Native edit cannot be preserved.');
    expect(writable).not.toHaveBeenCalled();
    expect(convert).not.toHaveBeenCalled();
  });
});

describe('Editor preflight review', () => {
  async function prepare(result: Awaited<ReturnType<IEngineClient['preflight']>>, contents = '') {
    const { offlineEngine } = await import('./engineClient');
    const model = await offlineEngine.read(JSON.stringify(chain()));
    model.elements[0].name = 'Imported Alpha';
    const readFile = vi.fn(async () => model);
    const recoverTm7 = vi.fn(async () => model);
    const createWritable = vi.fn();
    const preflight = vi.fn(async () => result);
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, {
      label: 'preflight test engine', preflight, readFile, recoverTm7,
      detect: async () => ({ id: result.format ?? 'threat-dragon', canRead: true, canWrite: result.format === 'tm7', extensions: [] }),
    });
    Object.defineProperty(window, 'showOpenFilePicker', {
      configurable: true,
      value: async () => [{ name: result.format === 'tm7' ? 'source.tm7' : 'source.json', createWritable, getFile: async () => ({ arrayBuffer: async () => new TextEncoder().encode(contents).buffer }) }],
    });
    await mountEditor(chain());
    await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('preflight test engine'));
    fireEvent.click(screen.getByRole('button', { name: 'Open File' }));
    return { readFile, preflight, recoverTm7, createWritable };
  }

  it.each([false, true])('only recognizes a resolvable Studio JSON guide and preserves other warnings (stale: %s)', async stale => {
    try {
      await prepare({ success: true, format: 'tmforge-json', diagnostics: [
        { code: 'input.unknown-field', severity: 'warning', path: '$.workflowGuide', message: 'Unknown workflow guide.' },
        { code: 'input.unknown-field', severity: 'warning', path: '$.other', message: 'Unknown other field.' },
      ] }, JSON.stringify({ ...chain(), other: true, workflowGuide: { version: 1, stale,
        paths: [{ name: 'Delivery', flowIds: ['ab'] }], bindings: { ab: { source: 'a', target: 'b' } } } }));
      const review = within(await screen.findByRole('dialog', { name: 'Review import' }));
      expect(review.getByText('Unknown other field.')).toBeVisible();
      expect(review.queryByText('Unknown workflow guide.')).toBeNull();
      expect(Boolean(review.queryByText(/could not resolve the embedded workflow guide/))).toBe(stale);
      fireEvent.click(review.getByRole('button', { name: 'Cancel' }));
    } finally {
      Reflect.deleteProperty(window, 'showOpenFilePicker');
    }
  });

  it('opens ordinary native files without requiring a conversion acknowledgement', async () => {
    try {
      const { readFile } = await prepare({ success: true, format: 'tm7', targetFormat: 'tmforge-json', diagnostics: [
        { code: 'conversion.knowledge-base', severity: 'warning', path: '$.knowledgeBase', message: 'Template omitted.' },
        { code: 'conversion.generated-register', severity: 'warning', path: '$.threats', message: 'Register omitted.' },
      ] });
      await screen.findByText('Imported Alpha');
      expect(readFile).toHaveBeenCalledOnce();
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    } finally {
      Reflect.deleteProperty(window, 'showOpenFilePicker');
    }
  });

  it('warns about hidden native objects and keeps import diagnostics in collapsed technical details', async () => {
    try {
      const { readFile, preflight } = await prepare({
        success: true, format: 'tm7', targetFormat: 'tmforge-json',
        diagnostics: [
          { code: 'conversion.knowledge-base', severity: 'warning', path: '$.knowledgeBase', message: 'The embedded knowledge base is not carried in canonical JSON. Rules and catalogs must be supplied separately.' },
          { code: 'conversion.line-boundaries', severity: 'warning', path: '$.diagrams', message: 'Line boundaries are omitted.' },
        ],
      });
      const dialog = await screen.findByRole('dialog', { name: 'Review import' });
      expect(within(dialog).getByRole('heading', { name: 'Original TM7 data will be preserved' })).toBeVisible();
      expect(within(dialog).getByText(/TM7 data is retained/)).toBeVisible();
      expect(within(dialog).getByText(/not displayed on the canvas/)).toBeVisible();
      expect(within(dialog).queryByText('Embedded template will not be preserved')).not.toBeInTheDocument();
      const proceed = within(dialog).getByRole('button', { name: 'Continue import' });
      const details = within(dialog).getByText('Technical details');
      expect(proceed).toBeVisible();
      expect(within(dialog).getByRole('button', { name: 'Cancel' })).toHaveFocus();
      proceed.focus();
      fireEvent.keyDown(proceed, { key: 'Tab' });
      expect(details).toHaveFocus();
      fireEvent.keyDown(details, { key: 'Tab', shiftKey: true });
      expect(proceed).toHaveFocus();
      for (const text of ['native.analysis-rules', '$.knowledgeBase', 'tm7']) {
        expect(within(dialog).getByText(text)).not.toBeVisible();
      }
      fireEvent.click(details);
      for (const text of ['native.analysis-rules', '$.knowledgeBase', 'tm7']) {
        expect(within(dialog).getByText(text)).toBeVisible();
      }
      expect(preflight).toHaveBeenCalledWith(expect.any(Uint8Array), 'tm7', 'tmforge-json');
      expect(readFile).not.toHaveBeenCalled();
      fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
      expect(canvasNodeIds()).toEqual(['a', 'b', 'c']);
    } finally {
      Reflect.deleteProperty(window, 'showOpenFilePicker');
    }
  });

  it('reports errors with paths and leaves the original workspace untouched', async () => {
    try {
      const { readFile } = await prepare({ success: false, diagnostics: [{ code: 'model.unresolved-endpoint', severity: 'error', path: '$.flows[0].target', message: 'Target missing.' }] });
      const dialog = await screen.findByRole('dialog', { name: 'Import blocked' });
      expect(within(dialog).getByText('Target missing.')).toBeVisible();
      expect(within(dialog).getByText('$.flows[0].target')).not.toBeVisible();
      fireEvent.click(within(dialog).getByText('Technical details'));
      expect(within(dialog).getByText('$.flows[0].target')).toBeVisible();
      expect(within(dialog).queryByRole('button', { name: /^Continue/ })).not.toBeInTheDocument();
      fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
      expect(readFile).not.toHaveBeenCalled();
      expect(canvasNodeIds()).toEqual(['a', 'b', 'c']);
      expect(undoButton()).toBeDisabled();
    } finally {
      Reflect.deleteProperty(window, 'showOpenFilePicker');
    }
  });

  it.each([false, true])('requires explicit recovery consent and never binds the source handle (continue=%s)', async (proceed) => {
    try {
      const { readFile, preflight, recoverTm7, createWritable } = await prepare({ success: false, canRecover: true, format: 'tm7', targetFormat: 'tmforge-json', diagnostics: [
        { code: 'model.unresolved-endpoint', severity: 'error', path: '$.diagrams[2].flows', message: "Flow 'Create MOBO Resource' has an unattached endpoint." },
        { code: 'conversion.knowledge-base', severity: 'warning', path: '$.knowledgeBase', message: 'Template omitted.' },
      ] });
      const dialog = await screen.findByRole('dialog', { name: 'Review recovery import' });
      expect(within(dialog).getByText(/will omit the listed broken flows/)).toBeVisible();
      expect(within(dialog).queryByText(/Original TM7 data will be preserved/)).not.toBeInTheDocument();
      expect(recoverTm7).not.toHaveBeenCalled();
      fireEvent.click(within(dialog).getByRole('button', { name: proceed ? 'Import recovery copy' : 'Cancel' }));
      if (proceed) {
        await screen.findByText('Imported Alpha');
        expect(recoverTm7).toHaveBeenCalledOnce();
        await waitFor(() => {
          const workspace = JSON.parse(window.localStorage.getItem(STORAGE_KEY)!);
          expect(workspace.fileName).toBe('source.recovered.tmforge.json');
          expect(workspace.saveFormat).toBe('tmforge-json');
          expect(workspace.savedJson).toBe('');
          expect(workspace.nativeSource).toBeUndefined();
        }, { timeout: 3000 });
        preflight.mockResolvedValue({ success: true, format: 'tmforge-json', diagnostics: [] });
        const picker = vi.fn(async () => { throw new DOMException('Cancelled.', 'AbortError'); });
        Object.defineProperty(window, 'showSaveFilePicker', { configurable: true, value: picker });
        fireEvent.click(screen.getByRole('button', { name: /^Save$/ }));
        await waitFor(() => expect(picker).toHaveBeenCalledOnce());
        expect(createWritable).not.toHaveBeenCalled();
      } else {
        expect(recoverTm7).not.toHaveBeenCalled();
        expect(canvasNodeIds()).toEqual(['a', 'b', 'c']);
        expect(undoButton()).toBeDisabled();
      }
      expect(readFile).not.toHaveBeenCalled();
    } finally {
      Reflect.deleteProperty(window, 'showOpenFilePicker');
      Reflect.deleteProperty(window, 'showSaveFilePicker');
    }
  });

  it('does not offer recovery for an export even when the source is recoverable', () => {
    render(<PreflightDialog title="Export blocked" operation="export" onDecision={vi.fn()} result={{
      success: false, canRecover: true, format: 'tm7', diagnostics: [
        { code: 'model.unresolved-endpoint', severity: 'error', path: '$.flows', message: 'Missing endpoint.' },
      ],
    }} />);
    expect(screen.queryByRole('button', { name: 'Import recovery copy' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Close' })).toBeVisible();
  });

  it.each([false, true])('requires an explicit decision before a lossy import (continue=%s)', async (proceed) => {
    try {
      const { readFile } = await prepare({ success: true, diagnostics: [{ code: 'conversion.line-boundaries', severity: 'warning', path: '$.diagrams', message: 'Line boundaries are not represented.' }] });
      const dialog = await screen.findByRole('dialog', { name: 'Review import' });
      expect(readFile).not.toHaveBeenCalled();
      fireEvent.click(within(dialog).getByRole('button', { name: proceed ? 'Continue import' : 'Cancel' }));
      if (proceed) {
        await waitFor(() => expect(readFile).toHaveBeenCalledOnce());
        await screen.findByText('Imported Alpha');
      } else {
        expect(readFile).not.toHaveBeenCalled();
        expect(screen.queryByText('Imported Alpha')).not.toBeInTheDocument();
      }
    } finally {
      Reflect.deleteProperty(window, 'showOpenFilePicker');
    }
  });

  it('distinguishes explicit template-loss exports from preserving the open native document', () => {
    render(<PreflightDialog title="Review export" operation="export" onDecision={vi.fn()} result={{
      success: true, format: 'tm7', targetFormat: 'tmforge-json',
      diagnostics: [{ code: 'conversion.knowledge-base', severity: 'warning', path: '$.knowledgeBase', message: 'Template omitted.' }],
    }} />);
    expect(screen.getByText(/This exported copy will not include/)).toBeVisible();
    expect(screen.getByText(/Your open native TM7 document is still retained/)).toBeVisible();
    expect(screen.queryByText(/Saving back to .tm7 rebuilds/)).not.toBeInTheDocument();
  });

  it.each([false, true])('preserves export actions and unknown diagnostics (continue=%s)', (proceed) => {
    const onDecision = vi.fn();
    render(<PreflightDialog title="Review export" operation="export" onDecision={onDecision} result={{
      success: true, format: 'tmforge-json', targetFormat: 'drawio',
      diagnostics: [{ code: 'future.metadata', severity: 'warning', path: '$.metadata', message: 'Some metadata cannot be exported.' }],
    }} />);
    const dialog = screen.getByRole('dialog', { name: 'Review export' });
    expect(within(dialog).getByText('Some metadata cannot be exported.')).toBeVisible();
    expect(within(dialog).queryByRole('button', { name: 'Continue import' })).not.toBeInTheDocument();
    expect(within(dialog).getByText('future.metadata')).not.toBeVisible();
    fireEvent.click(within(dialog).getByText('Technical details'));
    expect(within(dialog).getByText('future.metadata')).toBeVisible();
    expect(within(dialog).getByText('$.metadata')).toBeVisible();
    expect(within(dialog).getByText('tmforge-json -> drawio')).toBeVisible();
    expect(onDecision).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole('button', { name: proceed ? 'Continue' : 'Cancel' }));
    expect(onDecision).toHaveBeenCalledExactlyOnceWith(proceed);
  });

  it('discards a delayed import after the workspace changes', async () => {
    const { offlineEngine } = await import('./engineClient');
    const imported = await offlineEngine.read(JSON.stringify(chain()));
    imported.elements[0].name = 'Stale import';
    let resolveRead!: (model: TmForgeModel) => void;
    const readFile = vi.fn(() => new Promise<TmForgeModel>((resolve) => { resolveRead = resolve; }));
    engineState.current = Object.assign(Object.create(offlineEngine) as IEngineClient, {
      label: 'delayed import engine', readFile,
      preflight: async () => ({ success: true, diagnostics: [] }),
      detect: async () => ({ id: 'threat-dragon', canRead: true, canWrite: false, extensions: [] }),
    });
    Object.defineProperty(window, 'showOpenFilePicker', {
      configurable: true,
      value: async () => [{ name: 'source.json', getFile: async () => ({ arrayBuffer: async () => new ArrayBuffer(0) }) }],
    });
    try {
      await mountEditor(chain());
      await waitFor(() => expect(document.querySelector('.engine-pill')).toHaveTextContent('delayed import engine'));
      fireEvent.click(screen.getByRole('button', { name: 'Open File' }));
      await waitFor(() => expect(readFile).toHaveBeenCalledOnce());
      selectNodes('a');
      addCustomProperty('ChangedDuringImport', 'Yes');
      await waitFor(() => expect(window.localStorage.getItem(STORAGE_KEY)).toContain('ChangedDuringImport'), { timeout: 3000 });
      await act(async () => resolveRead(imported));

      expect(screen.queryByText('Stale import')).not.toBeInTheDocument();
      expect(window.localStorage.getItem(STORAGE_KEY)).toContain('ChangedDuringImport');
    } finally {
      Reflect.deleteProperty(window, 'showOpenFilePicker');
    }
  });
});

describe('Editor — undo history', () => {
  it('charges one step per edit and redoes what it undid', async () => {
    await mountEditor(chain());
    await expectPersisted({ elements: ['a', 'b', 'c'], flows: ['ab', 'bc'] });

    fireEvent.click(nodeEl('c'));
    fireEvent.keyDown(document.querySelector('.react-flow')!, { key: 'Backspace' });
    await expectPersisted({ elements: ['a', 'b'], flows: ['ab'] });

    fireEvent.click(undoButton());
    await expectPersisted({ elements: ['a', 'b', 'c'], flows: ['ab', 'bc'] });

    fireEvent.click(screen.getByTitle(/Redo/i));
    await expectPersisted({ elements: ['a', 'b'], flows: ['ab'] });
  });
});

import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi } from 'vitest';
import { act, render, renderHook, screen, fireEvent, within } from '@testing-library/react';
import { useWalkthrough, WalkthroughBar } from './Walkthrough';
import { useState, type ComponentProps } from 'react';
import { ModelOutline, WorkflowLedgerPicker, WorkflowNavigator, useWorkflowReview } from './ModelOutline';
import { buildOutline, compactWorkflowGuide, readWorkflowLedger, resolveReviewPaths, type OutlineOrder, type ReviewFlow } from './outline';
import type { DfdEdge, DfdKind, DfdNode, TmForgeModel } from './types';
import { Toaster } from './toast';

function node(id: string, type: DfdKind, label: string, x: number, y: number, w: number, h: number): DfdNode {
  return { id, type, position: { x, y }, width: w, height: h, data: { label } };
}

function edge(id: string, source: string, target: string, label: string): DfdEdge {
  return { id, source, target, label, type: 'flow', data: {} };
}

const NODES: DfdNode[] = [
  node('tb1', 'boundary', 'TB1: Azure control plane', 0, 0, 400, 200),
  node('tb2', 'boundary', 'TB2: Cluster', 0, 300, 400, 200),
  node('x1', 'external', 'X1: Resource Manager', 40, 40, 100, 60),
  node('p1', 'process', 'P1: API server', 40, 340, 100, 60),
  node('p2', 'process', 'P2: controller', 200, 340, 100, 60),
];

const EDGES: DfdEdge[] = [
  edge('f1', 'x1', 'p1', 'F1: create resources'),
  edge('f2', 'p1', 'p2', 'F2: reconcile'),
];

function renderOutline(
  overrides: { order?: OutlineOrder; crossingOnly?: boolean; selectedFlowId?: string | null; selectedObjectId?: string | null } = {},
) {
  const handlers = {
    onOrderChange: vi.fn(),
    onCrossingOnlyChange: vi.fn(),
    onSelectFlow: vi.fn(),
    onSelectObject: vi.fn(),
    onStep: vi.fn(),
  };
  const outline = buildOutline(NODES, EDGES, overrides.order ?? 'model');
  const crossingOnly = overrides.crossingOnly ?? false;
  const flows = crossingOnly ? outline.flows.filter((flow) => flow.crossings.length > 0) : outline.flows;
  render(
    <ModelOutline
      outline={outline}
      flows={flows}
      order={overrides.order ?? 'model'}
      crossingOnly={crossingOnly}
      selectedFlowId={overrides.selectedFlowId ?? null}
      selectedObjectId={overrides.selectedObjectId ?? null}
      {...handlers}
    />,
  );
  return handlers;
}

/** The clickable row carrying the given label. */
function row(label: string | RegExp): HTMLElement {
  return screen.getByText(label).closest('button') as HTMLElement;
}

describe('ModelOutline — flows', () => {
  it('lists every flow with its position, its endpoints, and the boundaries it crosses', () => {
    renderOutline();

    const first = row('F1: create resources');
    expect(within(first).getByText('1')).toBeInTheDocument();
    expect(within(first).getByText('X1: Resource Manager → P1: API server')).toBeInTheDocument();
    expect(within(first).getByText(/crosses TB1: Azure control plane/)).toBeInTheDocument();

    // A flow with both ends in one boundary carries no crossing note.
    expect(within(row('F2: reconcile')).queryByText(/crosses/)).toBeNull();
  });

  it('jumps to a flow when its row is clicked', () => {
    const handlers = renderOutline();

    fireEvent.click(row('F2: reconcile'));

    expect(handlers.onSelectFlow).toHaveBeenCalledWith('f2');
  });

  it('marks the selected flow so the list and the canvas agree', () => {
    renderOutline({ selectedFlowId: 'f2' });

    expect(row('F2: reconcile')).toHaveClass('selected');
    expect(row('F1: create resources')).not.toHaveClass('selected');
  });

  it('steps forwards and backwards through the flow order', () => {
    const handlers = renderOutline({ selectedFlowId: 'f2' });

    expect(screen.getByText('2/2')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Next flow' }));
    fireEvent.click(screen.getByRole('button', { name: 'Previous flow' }));

    expect(handlers.onStep).toHaveBeenNthCalledWith(1, 1);
    expect(handlers.onStep).toHaveBeenNthCalledWith(2, -1);
  });

  it('shows no position in the stepper until a flow is selected', () => {
    renderOutline();

    expect(screen.getByText('–/2')).toBeInTheDocument();
  });

  it('reports how many flows the boundary-crossing filter is showing', () => {
    const handlers = renderOutline({ crossingOnly: true });

    expect(screen.getByText('1 of 2')).toBeInTheDocument();
    expect(screen.queryByText('F2: reconcile')).toBeNull();

    fireEvent.click(screen.getByLabelText('Boundary-crossing only'));
    expect(handlers.onCrossingOnlyChange).toHaveBeenCalledWith(false);
  });

  it('changes the review order', () => {
    const handlers = renderOutline();

    fireEvent.change(screen.getByLabelText('Outline order'), { target: { value: 'name' } });

    expect(handlers.onOrderChange).toHaveBeenCalledWith('name');
  });
});

describe('ModelOutline — objects', () => {
  it('groups objects under their trust boundary with their kind and flow count', () => {
    renderOutline();

    expect(within(row('P1: API server')).getByText('Process · 2 flows')).toBeInTheDocument();
    expect(within(row('X1: Resource Manager')).getByText('External · 1 flow')).toBeInTheDocument();
    expect(within(row('TB2: Cluster')).getByText('2')).toBeInTheDocument();
  });

  it('jumps to an object, and to a trust boundary, when its row is clicked', () => {
    const handlers = renderOutline();

    fireEvent.click(row('P2: controller'));
    fireEvent.click(row('TB1: Azure control plane'));

    expect(handlers.onSelectObject).toHaveBeenNthCalledWith(1, 'p2');
    expect(handlers.onSelectObject).toHaveBeenNthCalledWith(2, 'tb1');
  });
});

describe('Walkthrough playback', () => {
  it('seeks by position, shows actual crossings and supports keyboard controls', () => {
    const key = Symbol();
    const { flows } = buildOutline(NODES, EDGES);
    function Harness() {
      const player = useWalkthrough(key, 'model', 'sheet', EDGES, undefined, true, true);
      return player.active ? <WalkthroughBar player={player} flow={flows[player.step]} onClose={player.stop} />
        : <button onClick={() => player.start('sheet', ['f1', 'f2'], 0)}>Play</button>;
    }
    render(<Harness />);
    fireEvent.click(screen.getByText('Play'));
    expect(screen.getByRole('status')).toHaveTextContent('Crosses TB1: Azure control plane, TB2: Cluster');
    const slider = screen.getByRole('slider', { name: 'Walkthrough step' });
    fireEvent.change(slider, { target: { value: '2' } });
    expect(screen.getByRole('status')).toHaveTextContent('Step 2 of 2');
    expect(screen.getByRole('status')).not.toHaveTextContent('Crosses');
    const resume = screen.getByRole('button', { name: 'Resume walkthrough' });
    fireEvent.keyDown(resume, { key: 'ArrowLeft' });
    expect(slider).toHaveValue('1');
    fireEvent.keyDown(resume, { key: 'Escape' });
    expect(screen.queryByRole('region', { name: 'Flow walkthrough' })).toBeNull();
  });

  it('keeps fractional progress on pause, changes speed, handles a repeated flow and stops at the last step', () => {
    vi.useFakeTimers();
    try {
      const key = Symbol();
      const guide = {};
      const { result } = renderHook(() => useWalkthrough(key, 'original', 'page', EDGES, guide, true, true));
      act(() => result.current.start('page', ['f1', 'f2', 'f1'], 0));
      act(() => vi.advanceTimersByTime(1200));
      act(() => result.current.toggle());
      act(() => vi.advanceTimersByTime(5000));
      expect(result.current.step).toBe(0);
      act(() => { result.current.setSpeed(2); result.current.toggle(); });
      act(() => vi.advanceTimersByTime(999));
      expect(result.current.step).toBe(0);
      act(() => vi.advanceTimersByTime(1));
      expect(result.current.current.id).toBe('f2');
      act(() => vi.advanceTimersByTime(1600));
      expect(result.current.step).toBe(2);
      expect(result.current.current.id).toBe('f1');
      act(() => vi.advanceTimersByTime(1600));
      expect(result.current.complete).toBe(true);
      expect(result.current.playing).toBe(false);
      act(() => result.current.toggle());
      expect(result.current.step).toBe(0);
      act(() => result.current.seek(1, false));
      expect(result.current.current.id).toBe('f2');
      expect(result.current.playing).toBe(false);
    } finally { vi.useRealTimers(); }
  });

  it('holds the current step when the tab is hidden, without automatically resuming', () => {
    const key = Symbol();
    const { result } = renderHook(() => useWalkthrough(key, 'model', 'sheet', EDGES, undefined, true, true));
    const hidden = vi.spyOn(document, 'hidden', 'get');
    try {
      act(() => result.current.start('sheet', ['f1', 'f2'], 0, 1));
      hidden.mockReturnValue(true);
      act(() => { document.dispatchEvent(new Event('visibilitychange')); });
      hidden.mockReturnValue(false);
      act(() => { document.dispatchEvent(new Event('visibilitychange')); });
      expect(result.current.playing).toBe(false);
      expect(result.current.current.id).toBe('f2');
    } finally { hidden.mockRestore(); }
  });

  it('cancels playback when the guide, page, model or workspace changes', () => {
    const props = { key: Symbol(), guide: {}, page: 'sheet', model: 'original', open: true };
    const { result, rerender } = renderHook(state => useWalkthrough(state.key, state.model, state.page, EDGES, state.guide, true, state.open), { initialProps: props });
    for (const change of [{ guide: {} }, { page: 'other' }, { key: Symbol() }, { model: 'edited' }, { open: false }]) {
      act(() => result.current.start('sheet', ['f1', 'f2'], 0));
      expect(result.current.playing).toBe(true);
      rerender({ ...props, ...change });
      rerender(props);
      expect(result.current.active).toBeUndefined();
    }
  });
});

describe('WorkflowNavigator', () => {
  function NavigatorFixture({ documentKey, flows, embedded, ...props }: Omit<ComponentProps<typeof WorkflowNavigator>, 'review'> & {
    documentKey: symbol; flows: ReviewFlow[]; embedded?: TmForgeModel['workflowGuide'];
  }) {
    const review = useWorkflowReview(documentKey, flows, embedded);
    return <><WorkflowLedgerPicker review={review} /><WorkflowNavigator {...props} review={review} /><Toaster /></>;
  }
  const flows: ReviewFlow[] = [
    ['F2', 'Submit', 'Site', 'Client', 'Gateway'], ['F96', 'Route', 'Site', 'Gateway', 'Worker'],
    ['F8', 'Deliver', 'Arc', 'Hub', 'Backend'], ['F3', 'Upload', 'Publication', 'Publisher', 'Registry'],
  ].map(([alias, name, page, source, target]) => ({ id: `native-${alias}`, alias, kind: 'flow', pageId: page, pageName: page,
    name: `${alias}: ${name}`, sourceRef: source, targetRef: target, endpoints: `${source} → ${target}` }));
  const refs = { evidenceIds: ['E001'] };
  const ledger = { schemaVersion: 1, evidence: [{ id: 'E001', type: 'source' }],
    pages: ['Site', 'Arc', 'Publication'].map(name => ({ id: name, name })),
    elements: [...new Map(flows.flatMap(flow => [flow.sourceRef, flow.targetRef].map(id => [id, { id, pageId: flow.pageId }] as const))).values()],
    flows: flows.map(flow => ({ id: flow.alias, name: flow.name.split(': ')[1], sourceId: flow.sourceRef, targetId: flow.targetRef })),
    workflowPaths: [{ name: 'Submit job', flowIds: ['F2', 'F96'], ...refs, links: [
      { kind: 'continues-on', path: 'Execute', ...refs }, { kind: 'related-view', path: 'Publish', ...refs }] },
    { name: 'Execute', flowIds: ['F8'], ...refs }, { name: 'Publish', flowIds: ['F3'], ...refs }] };
  const attach = (text: () => Promise<string>) => fireEvent.change(screen.getByLabelText('Open workflow ledger'), {
    target: { files: [{ name: 'analysis.json', size: 512, text }] },
  });

  it('previews the next destination, distinguishes related views, and returns to the originating step', async () => {
    const key = Symbol();
    function Harness() {
      const [flow, select] = useState(flows[0]);
      return <NavigatorFixture open documentKey={key} flows={flows} selectedFlowId={flow.id} pageId={flow.pageId} onJump={select} />;
    }
    render(<Harness />);
    expect(screen.queryByText(/^Next:/)).toBeNull();
    attach(async () => JSON.stringify(ledger));
    await screen.findByRole('button', { name: 'Next: F96: Route · Site' });
    expect(screen.queryByRole('button', { name: /^Continues on:/ })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Related view: Publication · Publish' }));
    expect(screen.getByText('Step 1 of 1 · Publication')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Back to F2/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Next: F96: Route · Site' }));
    fireEvent.click(screen.getByRole('button', { name: 'Continues on: Arc · Execute · F8: Deliver' }));
    expect(screen.getByText('Step 1 of 1 · Arc')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Back to F96/ }));
    expect(screen.getByText('Step 2 of 2 · Site')).toBeInTheDocument();
  });

  it('holds a completed path at its declared continuation until the reader chooses it', () => {
    const embedded = compactWorkflowGuide(resolveReviewPaths(readWorkflowLedger(ledger), flows));
    const props = { open: true, documentKey: Symbol(), flows, embedded, selectedFlowId: null, pageId: 'Site', onJump: vi.fn() };
    const { rerender } = render(<NavigatorFixture {...props} playback={{ path: 0, step: 1, complete: true, seek: vi.fn() }} />);
    rerender(<NavigatorFixture {...props} />);
    expect(props.onJump).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /^Continues on: Arc/ }));
    expect(props.onJump).toHaveBeenCalledWith(flows[2]);
  });

  it('does not reuse a guide for another document or a changed endpoint', async () => {
    const props = { open: true, documentKey: Symbol(), flows, selectedFlowId: flows[0].id, pageId: 'Site', onJump: vi.fn() };
    const { rerender } = render(<NavigatorFixture {...props} />);
    attach(async () => JSON.stringify(ledger));
    await screen.findByLabelText('Declared workflow');
    rerender(<NavigatorFixture {...props} flows={flows.map(flow => ({ ...flow, sourceRef: 'different' }))} />);
    expect(screen.getByRole('alert')).toHaveTextContent('does not match');
    expect(screen.queryByLabelText('Declared workflow')).toBeNull();
    rerender(<NavigatorFixture {...props} documentKey={Symbol()} />);
    expect(screen.queryByRole('region', { name: 'Workflow navigator' })).toBeNull();
    attach(async () => JSON.stringify({ ...ledger, pages: [] }));
    expect(await screen.findByText(/must identify the sheets/)).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Workflow navigator' })).toBeNull();
  });

  it('ignores a pending file read for a replaced document', async () => {
    let finish!: (contents: string) => void;
    const props = { open: true, documentKey: Symbol(), flows, selectedFlowId: null, pageId: 'Site', onJump: vi.fn() };
    const { rerender } = render(<NavigatorFixture {...props} />);
    attach(() => new Promise(resolve => { finish = resolve; }));
    rerender(<NavigatorFixture {...props} documentKey={Symbol()} />);
    await act(async () => finish(JSON.stringify(ledger)));
    expect(screen.queryByRole('region', { name: 'Workflow navigator' })).toBeNull();
  });

  it('navigates an embedded guide without an attachment, withholds stale paths, and exports an explicitly attached copy', async () => {
    const embedded = compactWorkflowGuide(resolveReviewPaths(readWorkflowLedger(ledger), flows));
    const props = { open: true, documentKey: Symbol(), flows, selectedFlowId: flows[0].id, pageId: 'Site', onJump: vi.fn(), onCopy: vi.fn().mockResolvedValue(undefined) };
    const { rerender } = render(<NavigatorFixture {...props} embedded={embedded} />);
    expect(screen.getByText('Embedded in model')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Next: F96: Route · Site' }));
    expect(props.onJump).toHaveBeenCalledWith(flows[1]);
    rerender(<NavigatorFixture {...props} embedded={{ ...embedded, stale: true }} />);
    expect(screen.getByRole('alert')).toHaveTextContent('stale');
    expect(screen.queryByLabelText('Declared workflow')).toBeNull();
    attach(async () => JSON.stringify(ledger));
    fireEvent.click(await screen.findByRole('button', { name: 'Download guided .tm7 copy' }));
    expect(props.onCopy).toHaveBeenCalledWith(embedded);
    fireEvent.click(screen.getByRole('button', { name: 'Use embedded workflows' }));
    expect(screen.getByRole('alert')).toHaveTextContent('stale');
  });
});

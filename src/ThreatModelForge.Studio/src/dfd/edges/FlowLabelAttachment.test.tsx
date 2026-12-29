import { useRef, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DfdActionsContext, DfdReadOnlyContext } from '../editorContext';
import { flowLaneOffsets } from '../mapping';
import { Position } from '@xyflow/react';
import { FlowEdge, FlowLabelAttachment, FlowLanesContext } from './FlowEdge';

vi.mock('@xyflow/react', async importOriginal => ({ ...await importOriginal<typeof import('@xyflow/react')>(),
  EdgeLabelRenderer: ({ children }: { children: ReactNode }) => createPortal(children, document.body),
  useStore: () => 2,
  useReactFlow: () => ({ getZoom: () => 2, screenToFlowPosition: ({ x, y }: { x: number; y: number }, options: { snapToGrid: boolean }) => {
    expect(options.snapToGrid).toBe(false);
    return { x: x / 2, y: y / 2 };
  } }),
}));

const commit = vi.fn();
const actions = { beginEdit: vi.fn(), renameNode: vi.fn(), renameEdge: vi.fn(), selectFlow: vi.fn(), setEdgeLabelOffset: vi.fn(), setEdgeLabelAnchor: commit, setEdgeBend: vi.fn(), setEdgeWaypoints: vi.fn() };

function Fixture({ width = 100, value, editable = true }: { width?: number; value?: number; editable?: boolean }) {
  const pathGroup = useRef<SVGGElement>(null);
  const labelBox = useRef<HTMLDivElement>(null);
  const route = `M0 0 H${width} V100`;
  return <DfdActionsContext.Provider value={actions}><div ref={labelBox}>Transfer</div><svg>
    <g ref={pathGroup}><path d={route} className="react-flow__edge-path" ref={path => {
      if (path) Object.assign(path, { getTotalLength: () => width + 100,
        getPointAtLength: (length: number) => ({ x: Math.min(width, length), y: Math.max(0, length - width) }) });
    }} /></g>
    <FlowLabelAttachment id="flow1" name="Transfer" route={route} pathGroup={pathGroup} labelBox={labelBox}
      autoX={50} autoY={0} textX={50} textY={-35} value={value} editable={editable} />
  </svg></DfdActionsContext.Provider>;
}

beforeEach(() => {
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} });
  vi.clearAllMocks();
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

function grip() {
  const handle = screen.getByRole('slider', { name: 'Label attachment for Transfer' });
  Object.assign(handle, { setPointerCapture: vi.fn() });
  return handle;
}

const start = { pointerId: 7, button: 0, clientX: 100, clientY: 0 };
const end = { ...start, clientX: 207, clientY: 100 };

function LabelFixture({ text = 'Transfer' }: { text?: string }) {
  return <DfdActionsContext.Provider value={actions}><svg><FlowEdge id="flow1" source="a" target="b" label={text}
    sourceX={0} sourceY={0} targetX={100} targetY={100} sourcePosition={Position.Right} targetPosition={Position.Left}
    data={{ labelOffset: { x: -40, y: 30 }, labelAnchor: 0.7 }} /></svg></DfdActionsContext.Provider>;
}

function renderLabel() {
  render(<LabelFixture />);
  const label = screen.getByRole('button', { name: 'Transfer' });
  Object.assign(label, { setPointerCapture: vi.fn() });
  return label;
}

describe('Flow text box', () => {
  it('selects on activation but not on the click following a drag', () => {
    const label = renderLabel();
    fireEvent.click(label, { detail: 1, metaKey: true });
    expect(actions.beginEdit).not.toHaveBeenCalled();
    fireEvent.pointerDown(label, start);
    fireEvent.pointerUp(label, end);
    fireEvent.click(label, { detail: 1 });
    fireEvent.click(label, { detail: 0 });
    expect(actions.selectFlow.mock.calls).toEqual([['flow1', true], ['flow1', false]]);
  });

  it('previews a bend at zoom, cancels without editing, and commits only the releasing pointer', () => {
    const edge = (selected: boolean) => <DfdActionsContext.Provider value={actions}><svg><FlowEdge id="flow1" source="a" target="b"
      label="Submit" sourceX={20} sourceY={40} targetX={220} targetY={40} sourcePosition={Position.Right} targetPosition={Position.Left}
      selected={selected} /></svg></DfdActionsContext.Provider>;
    const view = render(edge(true));
    const handle = screen.getByRole('button', { name: 'Adjust bend for Submit' });
    Object.assign(handle, { setPointerCapture: vi.fn() });
    const path = view.container.querySelector('.react-flow__edge-path')!, original = path.getAttribute('d');
    const finish = { ...start, clientX: 140, clientY: 60 };
    for (const abort of [() => fireEvent.pointerCancel(handle, finish), () => fireEvent.lostPointerCapture(handle, finish),
      () => fireEvent.keyDown(handle, { key: 'Escape' }), () => fireEvent.pointerUp(handle, start)]) {
      fireEvent.pointerDown(handle, start); fireEvent.pointerMove(handle, finish);
      expect(path.getAttribute('d')).toBe('M 20,40 Q 160,100 220,40');
      abort(); fireEvent.pointerUp(handle, finish);
      expect(path.getAttribute('d')).toBe(original);
    }
    fireEvent.pointerDown(handle, start); fireEvent.pointerMove(handle, finish);
    fireEvent.pointerUp(handle, { ...finish, pointerId: 8 });
    expect(actions.setEdgeBend).not.toHaveBeenCalled();
    fireEvent.pointerUp(handle, finish);
    expect(actions.setEdgeBend.mock.calls).toEqual([['flow1', { x: 20, y: 30 }]]);
    fireEvent.keyDown(handle, { key: 'ArrowLeft', shiftKey: true });
    fireEvent.keyDown(handle, { key: 'Home' });
    expect(actions.setEdgeBend.mock.calls.slice(1)).toEqual([['flow1', { x: -10, y: 0 }], ['flow1', undefined]]);
    fireEvent.pointerDown(handle, start); fireEvent.pointerMove(handle, finish); view.rerender(edge(false)); view.rerender(edge(true));
    expect(path.getAttribute('d')).toBe(original);
    expect(actions.setEdgeLabelOffset).not.toHaveBeenCalled(); expect(commit).not.toHaveBeenCalled();
  });

  it('draws an authored bend through its midpoint without changing either endpoint or the label nudge', () => {
    const view = render(<svg><FlowEdge id="flow1" source="a" target="b" label="Submit" markerEnd="url(#arrow)"
      sourceX={20} sourceY={40} targetX={220} targetY={40} sourcePosition={Position.Right} targetPosition={Position.Left}
      data={{ bendOffset: { x: 24, y: 32 }, labelOffset: { x: 0, y: -12 } }} /></svg>);
    const path = view.container.querySelector('.react-flow__edge-path')!;
    expect(path.getAttribute('d')).toBe('M 20,40 Q 168,104 220,40');
    expect(path.getAttribute('marker-end')).toBe('url(#arrow)');
    expect(screen.getByText('Submit').parentElement!.style.transform).toContain('144px, 60px');
  });

  it('draws ordered waypoints as one directed flow and anchors the label halfway along the route', () => {
    const view = render(<svg><FlowEdge id="flow1" source="a" target="b" label="Submit" markerEnd="url(#arrow)"
      sourceX={20} sourceY={40} targetX={220} targetY={40} sourcePosition={Position.Right} targetPosition={Position.Left}
      data={{ waypoints: [{ x: 20, y: 100 }, { x: 220, y: 100 }], labelOffset: { x: 0, y: -12 } }} /></svg>);
    const path = view.container.querySelector('.react-flow__edge-path')!;
    expect(path.getAttribute('d')).toBe('M 20,40 L 20,100 L 220,100 L 220,40');
    expect(path.getAttribute('marker-end')).toBe('url(#arrow)');
    expect(screen.getByText('Submit').parentElement!.style.transform).toContain('120px, 88px');
  });

  it('inserts in segment order, previews and cancels corner drags, and removes only the focused point', () => {
    const points = [{ x: 20, y: 100 }, { x: 220, y: 100 }];
    const svg = (readOnly: boolean) => <DfdReadOnlyContext.Provider value={readOnly}><DfdActionsContext.Provider value={actions}><svg>
      <FlowEdge id="flow1" source="a" target="b" label="Submit" selected sourceX={20} sourceY={40} targetX={220} targetY={40}
        sourcePosition={Position.Right} targetPosition={Position.Left} data={{ waypoints: points }} /></svg></DfdActionsContext.Provider></DfdReadOnlyContext.Provider>;
    const view = render(svg(false));
    const path = view.container.querySelector('.react-flow__edge-path')!;
    fireEvent.doubleClick(path, { clientX: 40, clientY: 80 });
    expect(actions.setEdgeWaypoints).not.toHaveBeenCalled();
    fireEvent.doubleClick(path, { clientX: 240, clientY: 200 });
    expect(actions.setEdgeWaypoints).toHaveBeenLastCalledWith('flow1', [points[0], { x: 120, y: 100 }, points[1]]);
    const corner = screen.getByRole('button', { name: 'Waypoint 2 for Submit' });
    Object.assign(corner, { setPointerCapture: vi.fn() });
    const finish = { ...start, clientX: 140, clientY: 60 };
    fireEvent.pointerDown(corner, start); fireEvent.pointerMove(corner, finish);
    expect(path.getAttribute('d')).toContain('L 240,130');
    fireEvent.keyDown(corner, { key: 'Escape' }); fireEvent.pointerUp(corner, finish);
    expect(path.getAttribute('d')).toContain('L 220,100');
    expect(actions.setEdgeWaypoints).toHaveBeenCalledTimes(1);
    fireEvent.pointerDown(corner, start); fireEvent.pointerMove(corner, finish); fireEvent.pointerUp(corner, finish);
    expect(actions.setEdgeWaypoints).toHaveBeenLastCalledWith('flow1', [points[0], { x: 240, y: 130 }]);
    fireEvent.keyDown(corner, { key: 'ArrowDown', shiftKey: true });
    expect(actions.setEdgeWaypoints).toHaveBeenLastCalledWith('flow1', [points[0], { x: 220, y: 110 }]);
    fireEvent.keyDown(corner, { key: 'Delete' });
    expect(actions.setEdgeWaypoints).toHaveBeenLastCalledWith('flow1', [points[0]]);
    view.rerender(svg(true));
    expect(screen.queryByRole('button', { name: /Waypoint/ })).toBeNull();
    fireEvent.doubleClick(path); expect(actions.setEdgeWaypoints).toHaveBeenCalledTimes(4);
  });

  it.each([false, true])('draws each transfer on its own directed path (read-only: %s)', readOnly => {
    const edges = [
      { id: 'F1', source: 'a', target: 'b', label: 'Submit' },
      { id: 'F2', source: 'a', target: 'b', label: 'Cancel' },
      { id: 'F3', source: 'b', target: 'a', label: 'Receipt' },
    ];
    const lanes = flowLaneOffsets(edges);
    expect(flowLaneOffsets([...edges].reverse())).toEqual(lanes);
    expect(flowLaneOffsets([edges[0]]).size).toBe(0);
    const screenView = render(<DfdReadOnlyContext.Provider value={readOnly}><FlowLanesContext.Provider value={lanes}>
      <svg>{edges.map(edge => <FlowEdge key={edge.id} {...edge} markerEnd="url(#arrow)"
        sourceX={edge.source === 'a' ? 100 : 400} targetX={edge.target === 'b' ? 400 : 100} sourceY={100} targetY={100}
        sourcePosition={edge.source === 'a' ? Position.Right : Position.Left} targetPosition={edge.target === 'b' ? Position.Left : Position.Right} />)}</svg>
    </FlowLanesContext.Provider></DfdReadOnlyContext.Provider>);
    const paths = [...screenView.container.querySelectorAll('.react-flow__edge-path')];
    expect(paths.map(path => path.getAttribute('marker-end'))).toEqual(Array(3).fill('url(#arrow)'));
    for (const [index, path] of paths.entries()) {
      const arrow = path.getAttribute('d')!;
      expect(arrow.match(/^M\s*([\d.]+)[, ]+([\d.]+)/)?.slice(1)).toEqual([index === 2 ? '400' : '100', '100']);
      expect(arrow).toMatch(index === 2 ? /100[, ]+100$/ : /400[, ]+100$/);
      const labelY = [64, 100, 136][index];
      expect(arrow).toContain(`250 ${labelY}`);
      expect(screen.getByText(edges[index].label).parentElement!.style.transform).toContain(`250px, ${labelY}px`);
    }
  });

  it('discards canceled drags and zero-net movement without recording history', () => {
    const label = renderLabel();
    const original = label.parentElement!.style.transform;
    for (const abort of [() => fireEvent.pointerCancel(label, end), () => fireEvent.lostPointerCapture(label, end), () => fireEvent.keyDown(label, { key: 'Escape' }), () => fireEvent.pointerUp(label, start)]) {
      fireEvent.pointerDown(label, start); fireEvent.pointerMove(label, end);
      expect(label.parentElement!.style.transform).not.toBe(original);
      abort(); fireEvent.pointerUp(label, end);
      expect(label.parentElement!.style.transform).toBe(original);
    }
    expect(actions.beginEdit).not.toHaveBeenCalled();
    expect(actions.setEdgeLabelOffset).not.toHaveBeenCalled();
    expect(commit).not.toHaveBeenCalled();
  });

  it('commits only the initiating pointer release once at the final position', () => {
    const label = renderLabel();
    fireEvent.pointerDown(label, start); fireEvent.pointerMove(label, end);
    fireEvent.pointerUp(label, { ...end, pointerId: 8 });
    expect(actions.beginEdit).not.toHaveBeenCalled();
    fireEvent.pointerUp(label, { ...end, clientX: 200 }); fireEvent.lostPointerCapture(label, end);
    expect(actions.setEdgeLabelOffset.mock.calls).toEqual([['flow1', { x: 10, y: 80 }]]);
    expect(actions.beginEdit).toHaveBeenCalledTimes(1);
    expect(commit).not.toHaveBeenCalled();
  });

  it('records only a changed inline rename, not Escape, untouched blur or a second blur after Enter', () => {
    renderLabel();
    const edit = () => { fireEvent.doubleClick(screen.getByRole('button', { name: 'Transfer' })); return screen.getByRole('textbox'); };
    const canceled = edit(); fireEvent.change(canceled, { target: { value: 'Draft' } }); fireEvent.keyDown(canceled, { key: 'Escape' }); fireEvent.blur(canceled);
    fireEvent.blur(edit());
    expect(actions.beginEdit).not.toHaveBeenCalled();
    expect(actions.renameEdge).not.toHaveBeenCalled();
    const renamed = edit(); fireEvent.change(renamed, { target: { value: '  Signed request  ' } }); fireEvent.keyDown(renamed, { key: 'Enter' }); fireEvent.blur(renamed);
    expect(actions.beginEdit).toHaveBeenCalledTimes(1);
    expect(actions.renameEdge.mock.calls).toEqual([['flow1', 'Signed request']]);
  });

  it('does not overwrite a newer host label when an untouched draft loses focus', () => {
    const view = render(<LabelFixture />);
    fireEvent.doubleClick(screen.getByRole('button', { name: 'Transfer' }));
    view.rerender(<LabelFixture text="Renamed in source" />);
    fireEvent.blur(screen.getByRole('textbox'));
    expect(screen.getByRole('button', { name: 'Renamed in source' })).toBeDefined();
    expect(actions.renameEdge).not.toHaveBeenCalled();
    expect(actions.beginEdit).not.toHaveBeenCalled();
  });
});

describe('Flow label attachment', () => {
  it('projects onto a bent route at non-unit zoom, commits once on release and never moves the label', () => {
    render(<Fixture />);
    const handle = grip();
    expect(handle.getAttribute('aria-valuetext')).toBe('Automatic, 25% from source');
    expect(handle.style.transform).toContain('scale(0.5)');
    fireEvent.pointerDown(handle, start);
    fireEvent.pointerMove(handle, end);
    expect(document.querySelector('.edge-leader')?.getAttribute('d')).toBe('M100,50 L50,-35');
    expect(commit).not.toHaveBeenCalled();
    fireEvent.pointerUp(handle, end);
    expect(commit.mock.calls).toEqual([['flow1', 0.75]]);
    expect(actions.setEdgeLabelOffset).not.toHaveBeenCalled();
  });

  it('does not commit a click, pointer cancellation, lost capture, Escape or selection loss', () => {
    const view = render(<Fixture />);
    const handle = grip();
    fireEvent.pointerDown(handle, start); fireEvent.pointerUp(handle, start);
    for (const abort of [() => fireEvent.pointerCancel(handle, end), () => fireEvent.lostPointerCapture(handle, end), () => fireEvent.keyDown(handle, { key: 'Escape' })]) {
      fireEvent.pointerDown(handle, start); fireEvent.pointerMove(handle, end);
      expect(handle.getAttribute('aria-valuenow')).toBe('75');
      abort(); fireEvent.pointerUp(handle, end);
      expect(handle.getAttribute('aria-valuenow')).toBe('25');
    }
    fireEvent.pointerDown(handle, start); fireEvent.pointerMove(handle, end);
    view.rerender(<Fixture editable={false} />); view.rerender(<Fixture />);
    expect(grip().getAttribute('aria-valuenow')).toBe('25');
    expect(commit).not.toHaveBeenCalled();
  });

  it('supports both keyboard endpoints and fine/coarse adjustments without stepping beyond an endpoint', () => {
    const view = render(<Fixture />);
    const handle = grip();
    for (const key of ['Home', 'End', 'ArrowRight', 'ArrowDown']) fireEvent.keyDown(handle, { key });
    fireEvent.keyDown(handle, { key: 'ArrowUp', shiftKey: true });
    expect(commit.mock.calls.map(call => call[1])).toEqual([0, 1, 0.26, 0.24, 0.35]);
    view.rerender(<Fixture value={0} />);
    fireEvent.keyDown(handle, { key: 'ArrowLeft' });
    expect(commit).toHaveBeenCalledTimes(5);
  });

  it.each([[0, 0, 0], [1, 100, 100]])('keeps the handle clear of the actual port at %s', (value, x, y) => {
    render(<Fixture value={value} />);
    const handle = grip();
    expect(Math.hypot(parseFloat(handle.style.left) - x, parseFloat(handle.style.top) - y) * 2).toBeGreaterThan(24);
    expect(document.querySelector('.edge-leader')?.getAttribute('d')).toBe(`M${x},${y} L50,-35`);
  });

  it('renders a saved fraction on the new route in a read-only view without editing controls', () => {
    const view = render(<Fixture value={0.75} editable={false} />);
    expect(screen.queryByRole('slider')).toBeNull();
    expect(document.querySelector('.edge-leader')?.getAttribute('d')).toBe('M100,50 L50,-35');
    view.rerender(<Fixture width={200} value={0.75} editable={false} />);
    expect(document.querySelector('.edge-leader')?.getAttribute('d')).toBe('M200,25 L50,-35');
  });
});

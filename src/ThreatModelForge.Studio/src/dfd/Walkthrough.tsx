import { createContext, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState, type RefObject } from 'react';
import { useStore } from '@xyflow/react';
import { rectOf } from './autosize';
import { StudioIcon } from './icons';
import type { ModelOutline, OutlineFlow } from './outline';
import type { DfdEdge, DfdNode } from './types';

const STEP_MS = 3200;
const MOTION_QUERY = '(prefers-reduced-motion: reduce)';

interface Run {
  key: symbol;
  model: string;
  guide?: object;
  pageId: string;
  path?: number;
  ids: string[];
  position: { step: number };
  status: 'playing' | 'paused' | 'complete';
}

interface Clock {
  elapsed: number;
  paint?: (fraction: number) => void;
}

export interface Trace {
  id: string;
  flowId: string;
  name: string;
  source: string;
  target: string;
  endpoints: ReadonlySet<string>;
  phases: Map<string, 'active' | 'past' | 'upcoming'>;
  reverse: boolean;
  reduced: boolean;
  clock: RefObject<Clock>;
}

export const TraceContext = createContext<Trace | null>(null);

export function routeBounds(nodes: DfdNode[], edges: DfdEdge[], route: DfdEdge[], directions?: ReadonlyMap<string, { id: string }>) {
  const boxes = new Map(nodes.map(node => [node.id, rectOf(node)]));
  const visible = new Map(edges.map(edge => [edge.id, edge]));
  let left = Infinity, top = Infinity, right = -Infinity, bottom = -Infinity;
  for (const step of route) {
    const edge = visible.get(directions?.get(step.id)?.id ?? step.id);
    if (!edge) continue;
    const bend = edge.data?.bendOffset;
    for (const id of [edge.source, edge.target]) {
      const box = boxes.get(id);
      if (!box) continue;
      left = Math.min(left, box.x + Math.min(0, bend?.x ?? 0));
      top = Math.min(top, box.y + Math.min(0, bend?.y ?? 0));
      right = Math.max(right, box.x + box.w + Math.max(0, bend?.x ?? 0));
      bottom = Math.max(bottom, box.y + box.h + Math.max(0, bend?.y ?? 0));
    }
    for (const point of edge.data?.waypoints ?? []) {
      left = Math.min(left, point.x);
      top = Math.min(top, point.y);
      right = Math.max(right, point.x);
      bottom = Math.max(bottom, point.y);
    }
  }
  return Number.isFinite(left) ? { x: left, y: top, width: right - left, height: bottom - top } : undefined;
}

export function routeScene(nodes: DfdNode[], edges: DfdEdge[], outline: ModelOutline, endpoints: ReadonlySet<string>, route: DfdEdge[]) {
  const parents = new Map(outline.groups.map(group => [group.id, group.parentId]));
  const zones = new Set<string>();
  for (const group of outline.groups) {
    if (!group.objects.some(object => endpoints.has(object.id))) continue;
    for (let id: string | undefined = group.id; id !== undefined && !zones.has(id); id = parents.get(id)) zones.add(id);
  }
  const ids = new Set(route.map(edge => edge.id));
  return {
    nodes: nodes.filter(node => node.type === 'boundary' ? zones.has(node.id) : endpoints.has(node.id)),
    edges: edges.filter(edge => ids.has(edge.id)),
    outline: { ...outline, groups: outline.groups.filter(group => zones.has(group.id)).map(group => ({ ...group,
      objects: group.objects.filter(object => endpoints.has(object.id)) })) },
  };
}

export function useWalkRole(id: string) {
  const trace = useContext(TraceContext);
  if (!trace) return undefined;
  if (id === trace.source) return 'source';
  if (id === trace.target) return 'target';
  return trace.endpoints.has(id) ? 'route' : 'other';
}

export function traceRoute(player: ReturnType<typeof useWalkthrough>, flow: OutlineFlow | undefined,
  directions?: ReadonlyMap<string, { id: string; reverse: boolean }>): Trace | null {
  if (!flow) return null;
  const active = directions?.get(flow.id) ?? { id: flow.id, reverse: false };
  const phases: Trace['phases'] = new Map();
  player.route.forEach((edge, index) => {
    const id = directions?.get(edge.id)?.id ?? edge.id;
    if (!phases.has(id)) phases.set(id, index < player.step ? 'past' : 'upcoming');
  });
  phases.set(active.id, 'active');
  return { ...active, phases, flowId: flow.id, name: flow.name, clock: player.clock, reduced: player.reduced,
    source: player.current.source, target: player.current.target, endpoints: player.endpoints };
}

export function useWalkthrough(key: symbol, model: string, pageId: string, edges: DfdEdge[], guide: object | undefined,
  enabled: boolean, workflowsOpen: boolean) {
  const [run, setRun] = useState<Run>();
  const [speed, setSpeed] = useState(1);
  const [follow, setFollow] = useState(false);
  const [focus, setFocus] = useState(false);
  const [reduced, setReduced] = useState(() => window.matchMedia?.(MOTION_QUERY)?.matches ?? false);
  const clock = useRef<Clock>({ elapsed: 0 });
  const active = run && enabled && run.key === key && run.pageId === pageId && run.model === model
    && (run.path === undefined || (workflowsOpen && run.guide === guide)) ? run : undefined;
  const route = useMemo(() => {
    if (!active?.ids) return [];
    const byId = new Map(edges.map(edge => [edge.id, edge]));
    return active.ids.flatMap(id => byId.get(id) ?? []);
  }, [edges, active?.ids]);
  const endpoints = useMemo(() => new Set(route.flatMap(edge => [edge.source, edge.target])), [route]);
  const step = active?.position.step ?? 0;
  const current = route[step];
  const playing = active?.status === 'playing';
  const complete = active?.status === 'complete';

  useLayoutEffect(() => {
    if (run && (!active || route.length !== run.ids.length)) setRun(undefined);
  }, [run, active, route.length]);

  useEffect(() => {
    const media = window.matchMedia?.(MOTION_QUERY);
    const changed = () => setReduced(Boolean(media?.matches));
    media?.addEventListener?.('change', changed);
    return () => media?.removeEventListener?.('change', changed);
  }, []);

  useLayoutEffect(() => {
    clock.current.elapsed = 0;
    clock.current.paint?.(0);
  }, [active?.position]);

  useLayoutEffect(() => {
    if (!playing) return;
    const timeline = clock.current;
    const before = timeline.elapsed;
    const started = performance.now();
    const elapsed = () => Math.min(STEP_MS, before + (performance.now() - started) * speed);
    let frame = 0;
    const paint = () => {
      timeline.elapsed = elapsed();
      timeline.paint?.(timeline.elapsed / STEP_MS);
      frame = requestAnimationFrame(paint);
    };
    if (!reduced) paint();
    const timer = window.setTimeout(() => {
      timeline.paint?.(1);
      setRun(previous => {
        if (!previous || previous.status !== 'playing') return previous;
        const next = previous.position.step + 1;
        return next < previous.ids.length ? { ...previous, position: { step: next } } : { ...previous, status: 'complete' };
      });
    }, (STEP_MS - before) / speed);
    const pauseHidden = () => {
      if (document.hidden) setRun(previous => previous && { ...previous, status: 'paused' });
    };
    document.addEventListener('visibilitychange', pauseHidden);
    return () => {
      window.clearTimeout(timer);
      cancelAnimationFrame(frame);
      timeline.elapsed = elapsed();
      document.removeEventListener('visibilitychange', pauseHidden);
    };
  }, [playing, active?.position, speed, reduced]);

  function start(sheet: string, ids: string[], path?: number, first = 0) {
    if (!ids[first]) return;
    setRun({ key, model, guide, pageId: sheet, path, ids, position: { step: first }, status: 'playing' });
  }
  function seek(index: number, play = playing) {
    if (active && route[index]) setRun({ ...active, position: { step: index }, status: play ? 'playing' : 'paused' });
  }
  function toggle() {
    if (complete) seek(0, true);
    else if (active) setRun({ ...active, status: playing ? 'paused' : 'playing' });
  }
  return { active, route, endpoints, step, current, playing, complete, clock, reduced, speed, setSpeed, follow, setFollow, focus, setFocus,
    start, seek, toggle, stop: () => setRun(undefined) };
}

export function FlowTrace({ path, trace }: { path: string; trace: Trace }) {
  const line = useRef<SVGPathElement>(null);
  const packet = useRef<SVGCircleElement>(null);
  const unit = useStore(state => 1 / state.transform[2]);
  const { reverse, reduced, clock } = trace;
  useLayoutEffect(() => {
    const stroke = line.current, marker = packet.current;
    if (reduced || !stroke?.getTotalLength || !marker) return;
    const length = stroke.getTotalLength();
    const timeline = clock.current;
    const draw = (fraction: number) => {
      const travel = Math.min(1, fraction / 0.8);
      const point = stroke.getPointAtLength(length * (reverse ? 1 - travel : travel));
      stroke.style.strokeDashoffset = String((reverse ? -1 : 1) * (1 - travel));
      marker.setAttribute('transform', `translate(${point.x} ${point.y})`);
    };
    timeline.paint = draw;
    draw(timeline.elapsed / STEP_MS);
    return () => { if (timeline.paint === draw) timeline.paint = undefined; };
  }, [path, reverse, reduced, clock]);
  return <g className="walk-trace" aria-hidden="true" pointerEvents="none" data-step-flow={trace.flowId} data-direction={reverse ? 'reverse' : 'forward'}>
    <path className="walk-track" d={path} strokeWidth={unit * 9} />
    <path ref={line} className="walk-trail" d={path} strokeWidth={unit * 3} pathLength={1} strokeDasharray={reduced ? undefined : '1 1'} />
    {!reduced && <circle ref={packet} className="walk-packet" r={unit * 5.5} strokeWidth={unit * 2} />}
  </g>;
}

export function WalkthroughBar({ player, flow, onClose }: {
  player: ReturnType<typeof useWalkthrough>;
  flow: OutlineFlow;
  onClose: () => void;
}) {
  const { step, route, current, playing, complete, speed, follow, seek, toggle } = player;
  const playButton = useRef<HTMLButtonElement>(null);
  useEffect(() => { playButton.current?.focus({ preventScroll: true }); }, []);
  const command = complete ? 'Replay walkthrough' : playing ? 'Pause walkthrough' : 'Resume walkthrough';
  const note = current.data?.properties?.ReviewContext;
  const endpoints = `${flow.source} \u2192 ${flow.target}`;
  const crossing = flow.crossings.length ? `Crosses ${flow.crossings.join(', ')}` : '';
  const position = `Step ${step + 1} of ${route.length}`;
  return <section className="walkthrough" aria-label="Flow walkthrough" data-status={player.active?.status}
    onKeyDown={event => {
      if (event.key === 'Escape') { event.stopPropagation(); onClose(); return; }
      if (event.altKey || event.metaKey || event.ctrlKey || (event.target as Element).matches('input, select')) return;
      if (event.key === 'ArrowLeft') seek(step - 1);
      else if (event.key === 'ArrowRight') seek(step + 1);
      else if (event.key === 'Home') seek(0);
      else if (event.key === 'End') seek(route.length - 1);
      else return;
      event.preventDefault(); event.stopPropagation();
    }}>
    <div className="walk-transport">
      {route.length > 1 && <button type="button" aria-label="Previous walkthrough step" title="Previous step" disabled={!step}
        onClick={() => seek(step - 1)}><StudioIcon name="previous" /></button>}
      <button type="button" ref={playButton} className="walk-play" aria-label={command} title={command} onClick={toggle}>
        <StudioIcon name={complete ? 'replay' : playing ? 'pause' : 'play'} />
      </button>
      {route.length > 1 && <button type="button" aria-label="Next walkthrough step" title="Next step" disabled={step === route.length - 1}
        onClick={() => seek(step + 1)}><StudioIcon name="next" /></button>}
    </div>
    <div className="walk-caption" role="status" aria-atomic="true">
      <div><span>{complete ? 'Complete' : position}</span><strong title={flow.name}>{flow.name}</strong></div>
      <div className="walk-endpoints" title={[endpoints, crossing].filter(Boolean).join(' · ')}>{endpoints}
        {crossing && <span> · {crossing}</span>}
      </div>
    </div>
    <div className="walk-actions">
      {player.active?.path !== undefined && <button type="button" aria-label="Focus path" aria-pressed={player.focus}
        title={player.focus ? 'Show all components' : 'Focus path'} onClick={() => player.setFocus(!player.focus)}><StudioIcon name="branch" /></button>}
      {route.length > 1 && <button type="button" aria-label="Follow active step" aria-pressed={follow}
        title={follow ? 'Show full route' : 'Follow active step'} onClick={() => player.setFollow(!follow)}><StudioIcon name="follow" /></button>}
      <select aria-label="Playback speed" title="Playback speed" value={speed} onChange={event => player.setSpeed(Number(event.target.value))}>
        {[0.5, 1, 1.5, 2].map(value => <option key={value} value={value}>{value}&times;</option>)}
      </select>
      <button type="button" aria-label="Close walkthrough" title="Close walkthrough" onClick={onClose}>&times;</button>
    </div>
    {route.length > 1 && <input type="range" min={1} max={route.length} value={step + 1} aria-label="Walkthrough step"
      style={{ backgroundSize: `${100 * step / (route.length - 1)}% 4px, 100% 4px` }}
      aria-valuetext={`${position}: ${flow.name}`} onChange={event => seek(event.target.valueAsNumber - 1, false)} />}
    {note && <div className="walk-note" tabIndex={0}>{note}</div>}
  </section>;
}

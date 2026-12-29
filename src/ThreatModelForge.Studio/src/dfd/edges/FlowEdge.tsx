import { createContext, useCallback, useContext, useId, useLayoutEffect, useRef, useState } from 'react';
import type { PointerEvent as ReactPointerEvent, RefObject } from 'react';
import { BaseEdge, EdgeLabelRenderer, getSmoothStepPath, Position, useReactFlow, useStore, type EdgeProps, type XYPosition } from '@xyflow/react';
import { DfdActionsContext, DfdReadOnlyContext, useInlineLabelEdit } from '../editorContext';
import { DetailContext } from '../DiagramDetail';
import { lensAttributes } from '../lens';
import { FlowTrace, TraceContext } from '../Walkthrough';
import { insertWaypoint, laneMidpoint, polylineMidpoint } from '../mapping';
import type { DfdEdge } from '../types';

export const FlowLanesContext = createContext<ReadonlyMap<string, number>>(new Map());

export interface FlowRecording {
  choices: ReadonlySet<string>;
  positions: ReadonlyMap<string, number[]>;
  highlighted?: string;
  destination?: string;
  add: (id: string) => void;
}
export const FlowRecordingContext = createContext<FlowRecording | undefined>(undefined);

function flowRoute(ports: Parameters<typeof getSmoothStepPath>[0], offset = 0, bend?: XYPosition, waypoints?: XYPosition[]): [string, number, number] {
  if (waypoints?.length) {
    const vertices = [{ x: ports.sourceX, y: ports.sourceY }, ...waypoints, { x: ports.targetX, y: ports.targetY }];
    const path = vertices.map((point, index) => `${index ? 'L' : 'M'} ${point.x},${point.y}`).join(' ');
    const middle = polylineMidpoint(vertices);
    return [path, middle.x, middle.y];
  }
  if (bend) {
    const middleX = (ports.sourceX + ports.targetX) / 2, middleY = (ports.sourceY + ports.targetY) / 2;
    return [`M ${ports.sourceX},${ports.sourceY} Q ${middleX + 2 * bend.x},${middleY + 2 * bend.y} ${ports.targetX},${ports.targetY}`,
      middleX + bend.x, middleY + bend.y];
  }
  if (!offset) {
    const [path, baseX, baseY] = getSmoothStepPath(ports);
    return [path, baseX, baseY];
  }
  const deltaX = ports.targetX - ports.sourceX, deltaY = ports.targetY - ports.sourceY;
  const { x: middleX, y: middleY } = laneMidpoint(ports.sourceX, ports.sourceY, ports.targetX, ports.targetY, offset);
  const [ahead, behind] = Math.abs(deltaX) >= Math.abs(deltaY)
    ? (deltaX >= 0 ? [Position.Right, Position.Left] : [Position.Left, Position.Right])
    : (deltaY >= 0 ? [Position.Bottom, Position.Top] : [Position.Top, Position.Bottom]);
  const [first] = getSmoothStepPath({ ...ports, targetX: middleX, targetY: middleY, targetPosition: behind });
  const [last] = getSmoothStepPath({ ...ports, sourceX: middleX, sourceY: middleY, sourcePosition: ahead });
  return [`${first} ${last.replace(/^M/, 'L')}`, middleX, middleY];
}

/** A directed flow with a draggable label independent of its route and arrowhead. */
export function FlowEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  label,
  markerStart,
  markerEnd,
  style,
  data,
  selected,
}: EdgeProps<DfdEdge>) {
  const [previewBend, setPreviewBend] = useState<XYPosition>();
  const [previewPoint, setPreviewPoint] = useState<{ index: number; point: XYPosition }>();
  const previewWaypoint = useCallback((point: XYPosition | undefined, index?: number) => {
    setPreviewPoint(point && index !== undefined ? { index, point } : undefined);
  }, []);
  const points = selected && previewPoint ? data?.waypoints?.map((point, index) => index === previewPoint.index ? previewPoint.point : point) : data?.waypoints;
  const [edgePath, labelX, labelY] = flowRoute({
    sourceX,
    sourceY,
    targetX,
    targetY,
    sourcePosition,
    targetPosition,
  }, useContext(FlowLanesContext).get(id), (selected ? previewBend : undefined) ?? data?.bendOffset, points);
  const actions = useContext(DfdActionsContext);
  const readOnly = useContext(DfdReadOnlyContext);
  const detail = useContext(DetailContext);
  const recording = useContext(FlowRecordingContext);
  const available = recording?.choices.has(id);
  const visits = recording?.positions.get(id);
  const recordState = recording && (recording.highlighted === id ? 'focused' : available ? 'next' : visits ? 'recorded' : 'other');
  const walkthrough = useContext(TraceContext);
  const trace = walkthrough?.id === id ? walkthrough : null;
  const phase = walkthrough?.phases.get(id);
  const reached = detail?.traversed?.has(id) || undefined;
  const crossings = detail?.crossings?.get(id);
  const crossingText = crossings?.length ? `Crosses ${crossings.join(', ')}` : undefined;
  const mark = detail?.lens?.edges.get(id);
  const reviewPathId = useId();
  const pathGroup = useRef<SVGGElement>(null);
  const labelBox = useRef<HTMLDivElement>(null);
  const { getZoom, screenToFlowPosition } = useReactFlow();
  const text = typeof label === 'string' ? label : '';
  const rename = useInlineLabelEdit(text, value => actions.renameEdge(id, value), 'data flow');

  // Keep the text relative to the router's label point, independent of the leader attachment.
  const committed = data?.labelOffset ?? { x: 0, y: 0 };
  const [drag, setDrag] = useState<{ x: number; y: number } | null>(null);
  const dragRef = useRef<{ pointer: number; startX: number; startY: number } | null>(null);
  const movedLabel = useRef(false);
  const offsetX = committed.x + (drag?.x ?? 0);
  const offsetY = committed.y + (drag?.y ?? 0);
  const moved = offsetX !== 0 || offsetY !== 0;

  const onLabelPointerDown = (event: ReactPointerEvent<HTMLButtonElement>) => {
    if (rename.editing || event.button !== 0 || dragRef.current) {
      return;
    }
    event.stopPropagation();
    event.currentTarget.focus({ preventScroll: true });
    movedLabel.current = false;
    dragRef.current = { pointer: event.pointerId, startX: event.clientX, startY: event.clientY };
    event.currentTarget.setPointerCapture(event.pointerId);
  };

  const labelDelta = (event: ReactPointerEvent<HTMLButtonElement>) => {
    const state = dragRef.current;
    if (!state || state.pointer !== event.pointerId) return null;
    const dx = event.clientX - state.startX, dy = event.clientY - state.startY;
    if (Math.hypot(dx, dy) < 3) return null;
    const zoom = getZoom() || 1;
    return { x: dx / zoom, y: dy / zoom };
  };

  const cancelDrag = (button: HTMLButtonElement) => {
    const pointer = dragRef.current?.pointer;
    dragRef.current = null;
    setDrag(null);
    if (pointer !== undefined && button.hasPointerCapture?.(pointer)) button.releasePointerCapture(pointer);
  };

  const onLabelPointerUp = (event: ReactPointerEvent<HTMLButtonElement>) => {
    if (dragRef.current?.pointer !== event.pointerId) return;
    const delta = labelDelta(event);
    movedLabel.current = !!delta;
    cancelDrag(event.currentTarget);
    if (delta) {
      const offset = { x: Math.round(committed.x + delta.x), y: Math.round(committed.y + delta.y) };
      if (offset.x !== Math.round(committed.x) || offset.y !== Math.round(committed.y)) {
        actions.beginEdit();
        actions.setEdgeLabelOffset(id, offset);
      }
    }
  };
  const onLabelCancel = (event: ReactPointerEvent<HTMLButtonElement>) => {
    if (dragRef.current?.pointer === event.pointerId) cancelDrag(event.currentTarget);
  };

  return (
    <>
      <g ref={pathGroup} {...lensAttributes(mark)} data-record={recordState} data-walk={phase} data-reached={reached} onDoubleClick={event => {
        if (!selected || readOnly) return;
        event.preventDefault(); event.stopPropagation();
        const point = screenToFlowPosition({ x: event.clientX, y: event.clientY }, { snapToGrid: false });
        const existing = data?.waypoints ?? [];
        const next = insertWaypoint({ x: sourceX, y: sourceY }, { x: targetX, y: targetY }, existing, point);
        if (next !== existing) actions.setEdgeWaypoints(id, next);
      }}>
        <BaseEdge id={readOnly ? reviewPathId : id} path={edgePath} markerStart={trace && !trace.reverse ? undefined : markerStart}
          markerEnd={trace?.reverse ? undefined : markerEnd} style={style} />
        {trace && <FlowTrace path={edgePath} trace={trace} />}
      </g>
      <EdgeLabelRenderer>
        <div
          ref={labelBox}
          className="edge-label-wrap nodrag nopan"
          {...lensAttributes(mark)}
          data-record={recordState}
          data-flow-id={id} data-label-x={labelX} data-label-y={labelY} data-walk={phase} data-reached={reached}
          style={{ transform: `translate(-50%, -50%) translate(${labelX + offsetX}px, ${labelY + offsetY}px)` }}
        >
          {walkthrough ? (
            <span className="edge-label">{trace?.name || text || 'data flow'}</span>
          ) : recording ? (
            <button type="button" className="edge-label" disabled={!available} onClick={() => recording.add(id)}
              aria-label={`${available ? 'Add step' : 'Flow'}: ${text || 'data flow'}`}
              title={visits ? `Steps ${visits.join(', ')}` : text}>
              {text || 'data flow'}
              {visits && <span className="record-visit" aria-hidden="true">{visits.length > 2 ? `${visits[0]} +${visits.length - 1}` : visits.join(', ')}</span>}
            </button>
          ) : readOnly && detail ? (
            <button type="button" className="edge-label" aria-haspopup={detail.cards ? 'dialog' : undefined}
              title={mark?.description ?? crossingText} aria-description={mark?.description ?? crossingText}
              data-crossings={crossings?.length || undefined} onClick={() => detail.cards ? detail.inspect({ kind: 'flow', id }) : detail.select(id)}>
              {text || 'data flow'}
            </button>
          ) : readOnly ? (
            <span className="edge-label">{text || 'data flow'}</span>
          ) : rename.editing ? (
            <input className="edge-label-input" autoFocus {...rename.input} />
          ) : (
            <button
              className={`edge-label${drag ? ' dragging' : ''}`}
              aria-pressed={Boolean(selected)}
              onClick={event => {
                if (!event.detail || !movedLabel.current) actions.selectFlow?.(id, event.ctrlKey || event.metaKey);
              }}
              onDoubleClick={rename.start}
              onPointerDown={onLabelPointerDown}
              onPointerMove={event => { if (dragRef.current?.pointer === event.pointerId) setDrag(labelDelta(event)); }}
              onPointerUp={onLabelPointerUp}
              onPointerCancel={onLabelCancel}
              onLostPointerCapture={onLabelCancel}
              onKeyDown={event => {
                if (event.key === 'Escape' && dragRef.current) {
                  event.preventDefault(); event.stopPropagation(); cancelDrag(event.currentTarget);
                }
              }}
              title={mark?.description ?? 'Drag to move · double-click to rename'} aria-description={mark?.description}
            >
              {text || 'data flow'}
            </button>
          )}
        </div>
      </EdgeLabelRenderer>
      {(moved || data?.labelAnchor !== undefined || (selected && !readOnly)) &&
        <FlowLabelAttachment id={id} name={text || 'data flow'} route={edgePath} pathGroup={pathGroup} labelBox={labelBox}
          autoX={labelX} autoY={labelY} textX={labelX + offsetX} textY={labelY + offsetY}
          bend={points?.length ? undefined : { x: labelX - (sourceX + targetX) / 2, y: labelY - (sourceY + targetY) / 2 }} onPreviewBend={setPreviewBend}
          waypoints={points} onPreviewWaypoint={previewWaypoint}
          value={data?.labelAnchor} editable={Boolean(selected && !readOnly && !rename.editing)} />}
    </>
  );
}

type Track = { path: SVGPathElement; length: number; samples: XYPosition[] };

function fraction(value: number): number {
  return Math.max(0, Math.min(1, Math.round(value * 10000) / 10000));
}

function nearest(track: Track, point: XYPosition): number {
  const distance = (other: XYPosition) => (other.x - point.x) ** 2 + (other.y - point.y) ** 2;
  const intervals = track.samples.length - 1;
  let best = 0;
  let closest = Infinity;
  track.samples.forEach((sample, index) => {
    const squared = distance(sample);
    if (squared < closest) { closest = squared; best = index / intervals; }
  });
  for (let step = 0.5 / intervals; step * track.length > 0.025; step /= 2) {
    for (const candidate of [Math.max(0, best - step), Math.min(1, best + step)]) {
      const squared = distance(track.path.getPointAtLength(candidate * track.length));
      if (squared < closest) { closest = squared; best = candidate; }
    }
  }
  return fraction(best);
}

function clearPort(point: XYPosition, samples: XYPosition[] | undefined, zoom: number): XYPosition {
  if (!samples || samples.length < 2) return point;
  const last = samples.length - 1;
  const distance = (other: XYPosition) => Math.hypot(point.x - other.x, point.y - other.y);
  const atSource = distance(samples[0]) < distance(samples[last]);
  const port = samples[atSource ? 0 : last];
  if (distance(port) > 18 / zoom) return point;
  const inside = samples[atSource ? 1 : last - 1];
  const dx = inside.x - port.x, dy = inside.y - port.y;
  const along = Math.max(22 / zoom, 12 + 12 / zoom);
  return Math.abs(dx) >= Math.abs(dy)
    ? { x: port.x + Math.sign(dx) * along, y: port.y - 16 / zoom }
    : { x: port.x + 16 / zoom, y: port.y + Math.sign(dy) * along };
}

interface AttachmentProps {
  id: string;
  name: string;
  route: string;
  pathGroup: RefObject<SVGGElement | null>;
  labelBox: RefObject<HTMLDivElement | null>;
  autoX: number;
  autoY: number;
  textX: number;
  textY: number;
  value?: number;
  editable: boolean;
  bend?: XYPosition;
  onPreviewBend?: (offset: XYPosition | undefined) => void;
  waypoints?: XYPosition[];
  onPreviewWaypoint?: (point: XYPosition | undefined, index?: number) => void;
}

export function FlowLabelAttachment({ id, name, route, pathGroup, labelBox, autoX, autoY, textX, textY, value, editable, bend, onPreviewBend, waypoints, onPreviewWaypoint }: AttachmentProps) {
  const { setEdgeLabelAnchor, setEdgeBend, setEdgeWaypoints } = useContext(DfdActionsContext);
  const { screenToFlowPosition } = useReactFlow();
  const zoom = useStore(state => editable ? state.transform[2] : 1);
  const [geometry, setGeometry] = useState<{ route: string; track: Track; automatic: number }>();
  const [box, setBox] = useState({ width: 0, height: 0 });
  const [preview, setPreview] = useState<number>();
  const drag = useRef<{ pointer: number; x: number; y: number; moved: boolean } | null>(null);
  const measured = editable || value !== undefined;
  useLayoutEffect(() => {
    const path = pathGroup.current?.querySelector<SVGPathElement>('.react-flow__edge-path');
    const length = measured ? path?.getTotalLength?.() : 0;
    if (!path || !length || !Number.isFinite(length)) { setGeometry(undefined); return; }
    const count = editable ? Math.min(128, Math.max(16, Math.ceil(length / 12))) : 0;
    const samples = count ? Array.from({ length: count + 1 }, (_, index) => path.getPointAtLength(length * index / count)) : [];
    const track = { path, length, samples };
    setGeometry({ route, track, automatic: editable ? nearest(track, { x: autoX, y: autoY }) : 0 });
  }, [pathGroup, route, autoX, autoY, measured, editable]);
  useLayoutEffect(() => {
    const label = labelBox.current;
    if (!editable || !label) { drag.current = null; setPreview(undefined); return; }
    const measure = () => setBox({ width: label.offsetWidth, height: label.offsetHeight });
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(label);
    return () => observer.disconnect();
  }, [labelBox, editable]);

  const current = geometry?.route === route ? geometry : undefined;
  const ends = current?.track.samples;
  const nearLabel = (point: XYPosition) => Math.abs(point.x - textX) <= box.width / 2 + 24 / zoom && Math.abs(point.y - textY) <= box.height / 2 + 24 / zoom;
  const labelClearOfPorts = !!ends?.length && !nearLabel(ends[0]) && !nearLabel(ends[ends.length - 1]);
  useLayoutEffect(() => {
    const label = labelBox.current;
    if (!editable || !label || !labelClearOfPorts) return;
    label.classList.add('edge-label-foreground');
    return () => label.classList.remove('edge-label-foreground');
  }, [labelBox, editable, labelClearOfPorts]);
  const position = preview ?? value;
  const anchor = current && position !== undefined ? current.track.path.getPointAtLength(position * current.track.length) : { x: autoX, y: autoY };
  const percentage = Math.round((position ?? current?.automatic ?? 0.5) * 100);
  const grip = clearPort(anchor, current?.track.samples, zoom);
  const covered = Math.abs(grip.x - textX) < box.width / 2 + 8 / zoom && Math.abs(grip.y - textY) < box.height / 2 + 8 / zoom;
  const gripY = covered ? textY - box.height / 2 - 12 / zoom : grip.y;
  const bendGrip = clearPort({ x: autoX, y: autoY }, current?.track.samples, zoom);
  if (Math.abs(bendGrip.x - textX) < box.width / 2 + 12 / zoom && Math.abs(bendGrip.y - textY) < box.height / 2 + 12 / zoom) {
    bendGrip.y = textY + box.height / 2 + 14 / zoom;
  }
  if (Math.hypot(bendGrip.x - grip.x, bendGrip.y - gripY) < 26 / zoom) bendGrip.y = gripY + 26 / zoom;
  const project = (event: ReactPointerEvent<HTMLButtonElement>) => {
    const state = drag.current;
    if (!current || !state || state.pointer !== event.pointerId) return undefined;
    if (!state.moved && Math.hypot(event.clientX - state.x, event.clientY - state.y) < 3) return undefined;
    state.moved = true;
    return nearest(current.track, screenToFlowPosition({ x: event.clientX, y: event.clientY }, { snapToGrid: false }));
  };
  const cancel = () => { drag.current = null; setPreview(undefined); };

  return <>
    {(Math.abs(anchor.x - textX) > 0.01 || Math.abs(anchor.y - textY) > 0.01) &&
      <path className="edge-leader" d={`M${anchor.x},${anchor.y} L${textX},${textY}`} />}
    {editable && <>
      {bend && onPreviewBend && <>
        <path className="edge-anchor-stem" d={`M${autoX},${autoY} L${bendGrip.x},${bendGrip.y}`} />
        <RouteGrip id={id} name={name} at={bendGrip} zoom={zoom} value={bend} onPreview={onPreviewBend}
          onCommit={point => setEdgeBend(id, point)} onReset={() => setEdgeBend(id, undefined)} />
      </>}
      {onPreviewWaypoint && waypoints?.map((point, index) => {
        let at = clearPort(point, current?.track.samples, zoom);
        if (Math.abs(at.x - textX) < box.width / 2 + 12 / zoom && Math.abs(at.y - textY) < box.height / 2 + 12 / zoom) at = { x: at.x, y: textY + box.height / 2 + 14 / zoom };
        if (Math.hypot(at.x - grip.x, at.y - gripY) < 24 / zoom) at = { x: at.x, y: gripY + 26 / zoom };
        return <g key={index}>
          {(at.x !== point.x || at.y !== point.y) && <path className="edge-anchor-stem" d={`M${point.x},${point.y} L${at.x},${at.y}`} />}
          <RouteGrip id={id} name={name} index={index} at={at} zoom={zoom} value={point} onPreview={onPreviewWaypoint}
            onCommit={next => setEdgeWaypoints(id, waypoints.map((prior, position) => position === index ? next : prior))}
            onReset={() => setEdgeWaypoints(id, waypoints.filter((_, position) => position !== index))} />
        </g>;
      })}
      {(grip.x !== anchor.x || gripY !== anchor.y) && <path className="edge-anchor-stem" d={`M${anchor.x},${anchor.y} L${grip.x},${gripY}`} />}
      <EdgeLabelRenderer><button type="button" role="slider" className="edge-anchor-grip nodrag nopan nokey"
        style={{ left: grip.x, top: gripY, transform: `translate(-50%, -50%) scale(${1 / zoom})` }}
        aria-label={`Label attachment for ${name}`} aria-valuemin={0} aria-valuemax={100}
        aria-valuenow={percentage} aria-valuetext={`${position === undefined ? 'Automatic, ' : ''}${percentage}% from source`}
        title="Move label attachment along connector" onClick={event => event.stopPropagation()} onDoubleClick={event => event.stopPropagation()}
        onPointerDown={event => {
          if (event.button !== 0 || drag.current) return;
          event.stopPropagation(); event.preventDefault(); event.currentTarget.focus({ preventScroll: true });
          event.currentTarget.setPointerCapture(event.pointerId);
          drag.current = { pointer: event.pointerId, x: event.clientX, y: event.clientY, moved: false };
        }} onPointerMove={event => { const next = project(event); if (next !== undefined) setPreview(next); }}
        onPointerUp={event => {
          if (drag.current?.pointer !== event.pointerId) return;
          const next = project(event);
          cancel();
          if (next !== undefined && next !== (value ?? current?.automatic)) setEdgeLabelAnchor(id, next);
        }} onPointerCancel={event => { if (drag.current?.pointer === event.pointerId) cancel(); }}
        onLostPointerCapture={event => { if (drag.current?.pointer === event.pointerId) cancel(); }}
        onKeyDown={event => {
          if (event.metaKey || event.ctrlKey || event.altKey) return;
          const base = value ?? current?.automatic ?? 0.5;
          const step = event.shiftKey ? 0.1 : 0.01;
          const next = event.key === 'Home' ? 0 : event.key === 'End' ? 1
            : ['ArrowRight', 'ArrowUp'].includes(event.key) ? fraction(base + step)
            : ['ArrowLeft', 'ArrowDown'].includes(event.key) ? fraction(base - step) : undefined;
          if (next === undefined && !['Escape', 'Delete', 'Backspace', ' ', 'Enter'].includes(event.key)) return;
          event.preventDefault(); event.stopPropagation();
          if (event.key === 'Escape') cancel();
          else if (next !== undefined && !drag.current && next !== base) setEdgeLabelAnchor(id, next);
        }} /></EdgeLabelRenderer>
    </>}
  </>;
}

function RouteGrip({ id, name, index, at, zoom, value, onPreview, onCommit, onReset }: {
  id: string; name: string; index?: number; at: XYPosition; zoom: number; value: XYPosition;
  onPreview: (point: XYPosition | undefined, index?: number) => void; onCommit: (point: XYPosition) => void; onReset: () => void;
}) {
  const { screenToFlowPosition } = useReactFlow();
  const gesture = useRef<{ pointer: number; start: XYPosition; offset: XYPosition } | null>(null);
  useLayoutEffect(() => () => { gesture.current = null; onPreview(undefined); }, [id, onPreview]);
  const position = (event: ReactPointerEvent<HTMLButtonElement>) => screenToFlowPosition(
    { x: event.clientX, y: event.clientY }, { snapToGrid: false });
  const nextOffset = (event: ReactPointerEvent<HTMLButtonElement>) => {
    const state = gesture.current;
    if (!state || state.pointer !== event.pointerId) return undefined;
    const point = position(event), dx = point.x - state.start.x, dy = point.y - state.start.y;
    if (Math.hypot(dx, dy) * zoom < 3) return undefined;
    return { x: Math.round(state.offset.x + dx), y: Math.round(state.offset.y + dy) };
  };
  const cancel = () => { gesture.current = null; onPreview(undefined); };
  return <EdgeLabelRenderer><button type="button" className={`edge-bend-grip nodrag nopan nokey${index === undefined ? '' : ' edge-waypoint-grip'}`}
    style={{ left: at.x, top: at.y, transform: `translate(-50%, -50%) scale(${1 / zoom})` }}
    aria-label={index === undefined ? `Adjust bend for ${name}` : `Waypoint ${index + 1} for ${name}`}
    title={index === undefined ? 'Drag to bend; arrow keys nudge; double-click or Home resets the route' : 'Drag waypoint; arrow keys nudge; double-click or Delete removes it'}
    onClick={event => event.stopPropagation()} onDoubleClick={event => { event.stopPropagation(); cancel(); onReset(); }}
    onPointerDown={event => {
      if (event.button !== 0 || gesture.current) return;
      event.preventDefault(); event.stopPropagation(); event.currentTarget.focus({ preventScroll: true });
      gesture.current = { pointer: event.pointerId, start: position(event), offset: value };
      event.currentTarget.setPointerCapture(event.pointerId);
    }} onPointerMove={event => { if (gesture.current?.pointer === event.pointerId) onPreview(nextOffset(event), index); }}
    onPointerUp={event => {
      if (gesture.current?.pointer !== event.pointerId) return;
      const next = nextOffset(event);
      cancel();
      if (next) onCommit(next);
    }} onPointerCancel={event => { if (gesture.current?.pointer === event.pointerId) cancel(); }}
    onLostPointerCapture={event => { if (gesture.current?.pointer === event.pointerId) cancel(); }}
    onKeyDown={event => {
      if (event.metaKey || event.ctrlKey || event.altKey) return;
      const steps: Record<string, XYPosition> = { ArrowLeft: { x: -1, y: 0 }, ArrowRight: { x: 1, y: 0 },
        ArrowUp: { x: 0, y: -1 }, ArrowDown: { x: 0, y: 1 } };
      const step = steps[event.key];
      if (!step && !['Escape', 'Home', 'Delete', 'Backspace', 'Enter', ' '].includes(event.key)) return;
      event.preventDefault(); event.stopPropagation();
      if (event.key === 'Escape') cancel();
      else if (!gesture.current && (index === undefined ? event.key === 'Home' : ['Delete', 'Backspace'].includes(event.key))) onReset();
      else if (!gesture.current && step) {
        const distance = event.shiftKey ? 10 : 1;
        onCommit({ x: Math.round(value.x + step.x * distance), y: Math.round(value.y + step.y * distance) });
      }
    }} /></EdgeLabelRenderer>;
}

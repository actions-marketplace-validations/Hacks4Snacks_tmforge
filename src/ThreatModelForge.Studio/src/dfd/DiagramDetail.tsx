import { createContext, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { useStore, type NodeProps } from '@xyflow/react';
import { atLevel, LEVELS, projectDetail, setZoneLevel, zoneMembers, type Detail, type Level, type Summary, type ZoneLevel } from './detail';
import { StencilIcon, StudioIcon } from './icons';
import { lensAttributes, type buildLens } from './lens';
import { ShapeNode, ShapePorts } from './nodes/ShapeNode';
import { useWalkRole } from './Walkthrough';
import { zoneTree, type componentConnections, type ModelOutline, type Zone } from './outline';
import type { DfdEdge, DfdKind, DfdNode } from './types';

type Target = { kind: 'zone' | 'card' | 'flow'; id: string };
interface DetailActions {
  lens?: ReturnType<typeof buildLens>;
  cards?: Map<string, Summary>;
  crossings?: Map<string, string[]>;
  distance?: ReadonlyMap<string, number>;
  peer?: string;
  traversed?: ReadonlySet<string>;
  inspect: (target: Target) => void;
  select: (id: string) => void;
}
export const DetailContext = createContext<DetailActions | null>(null);

export function useDiagramDetail(documentKey: symbol, pageId: string, outline: ModelOutline, nodes: DfdNode[], edges: DfdEdge[], portrait: boolean,
  walkthrough?: ReadonlySet<string>, connections?: ReturnType<typeof componentConnections>) {
  const grouped = outline.groups.some(group => group.objects.some(object => object.service));
  const enabled = grouped || outline.groups.some(group => group.id);
  const start: Level = grouped ? 'Services' : 'Components';
  const [view, setView] = useState(() => ({ documentKey, pageId, detail: atLevel(start) }));
  const [target, inspect] = useState<Target>();
  if (view.pageId !== pageId || view.documentKey !== documentKey) {
    setView({ documentKey, pageId, detail: atLevel(start) });
    inspect(undefined);
  }
  const detail = view.detail;
  const projection = useMemo(() => {
    if (!enabled || (detail.level === 'Components' && !detail.zones.size)) return null;
    const reveal = new Set(walkthrough ?? connections?.distance.keys());
    if (!walkthrough && !connections) {
      for (const node of nodes) if (node.selected) reveal.add(node.id);
      for (const edge of edges) if (edge.selected) { reveal.add(edge.source); reveal.add(edge.target); }
    }
    const graph = projectDetail(nodes, edges, outline.groups, detail, reveal, portrait);
    const names = new Map(outline.flows.map(flow => [flow.id, flow.crossings]));
    const crossings = new Map<string, string[]>();
    for (const [id, bundle] of graph.members) {
      crossings.set(id, [...new Set(bundle.flatMap(flow => names.get(flow.id) ?? []))]);
    }
    return { ...graph, crossings };
  }, [enabled, nodes, edges, outline, detail, portrait, walkthrough, connections]);
  const [peer, previewPeer] = useState<string>();
  const trail = peer ? connections?.traceTo(peer) : undefined;
  const ink = trail ?? connections;
  const traversed = useMemo(() => ink && projection
    ? new Set([...ink.traversed].map(id => projection.directions.get(id)?.id ?? id))
    : ink?.traversed, [ink, projection]);
  const change = (next: Detail) => { inspect(undefined); setView({ documentKey, pageId, detail: next }); };
  return { detail, start, enabled, projection, target, inspect, change, traversed, distance: ink?.distance, peer: trail && peer, previewPeer };
}

function HopBadge({ hops, active }: { hops: number; active: boolean }) {
  const scale = useStore(state => 1 / state.transform[2]);
  return <span className="explorer-hop" data-peer={active || undefined} style={{ transform: `translate(50%, -50%) scale(${scale})` }}
    aria-label={`${hops} ${hops === 1 ? 'hop' : 'hops'} away`}>{hops}</span>;
}

export function DiagramNode(props: NodeProps<DfdNode>) {
  const actions = useContext(DetailContext);
  const role = useWalkRole(props.id);
  const hops = actions?.distance?.get(props.id);
  const badge = hops ? <HopBadge hops={hops} active={actions?.peer === props.id} /> : null;
  const mark = actions?.lens?.nodes.get(props.id);
  if (!actions?.cards) return <><ShapeNode {...props} mark={mark} />{badge}</>;
  const { id, data, type, selected } = props;
  const card = actions.cards.get(id);
  const color = card?.zone.color;
  const kind = card ? card.service ? 'Service' : 'Trust zone' : type === 'datastore' ? 'Data store' : type === 'external' ? 'External' : 'Process';
  const caption = card ? `${card.members.length} components` : data.properties?.ServiceGroup || kind;
  return <>
    <ShapePorts />
    <button type="button" className="detail-card nodrag nopan" data-summary={card ? kind : undefined} data-walk-node={role}
      style={{ color: color ? `var(--zone-${color})` : `var(--${type})` }}
      {...lensAttributes(mark)} title={mark?.description ?? `${data.label} · ${caption}`} aria-pressed={card ? undefined : Boolean(selected)}
      onClick={() => card ? actions.inspect({ kind: 'card', id }) : actions.select(id)}>
      {card ? <StudioIcon name={card.service ? 'network' : 'branch'} /> : <StencilIcon base={type as DfdKind} id={data.stencilType} />}
      <strong>{data.label}</strong><small>{caption}</small>
    </button>
    {badge}
  </>;
}

export function findZone(zones: Zone[], id: string): Zone | undefined {
  for (const zone of zones) {
    const match = zone.id === id ? zone : findZone(zone.children, id);
    if (match) return match;
  }
}

export function DiagramDetail({ view, outline, edges, onChange, onSelect, children }: {
  children?: ReactNode;
  view: ReturnType<typeof useDiagramDetail>;
  outline: ModelOutline;
  edges: DfdEdge[];
  onChange: (detail: Detail, reset?: boolean) => void;
  onSelect: (id: string) => void;
}) {
  const { detail, projection, target, inspect } = view;
  const mixed = Boolean(detail.zones.size || detail.open.size);
  const panel = useRef<HTMLDivElement>(null);
  const overview = useRef<HTMLButtonElement>(null);
  const card = target?.kind === 'card' ? projection?.cards.get(target.id) : undefined;
  const zone = target?.kind === 'zone' ? findZone(zoneTree(outline.groups), target.id) : card?.zone;
  const links = target?.kind === 'flow' ? projection?.members.get(target.id) : undefined;
  const members = card?.members ?? (zone ? zoneMembers(zone) : []);
  const memberIds = new Set(members.map(member => member.id));
  const flowIds = new Set((links ?? (zone ? edges.filter(edge => memberIds.has(edge.source) || memberIds.has(edge.target)) : [])).map(edge => edge.id));
  const name = card?.name ?? zone?.name ?? (links ? links.length === 1 ? 'Data flow' : `${links.length} flows` : '');
  useEffect(() => {
    if (!target) return;
    const opener = document.activeElement;
    panel.current?.querySelector('button')?.focus({ preventScroll: true });
    const dismiss = (event: PointerEvent) => {
      if (!panel.current?.contains(event.target as Node)) inspect(undefined);
    };
    const escape = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return;
      inspect(undefined);
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus({ preventScroll: true });
      else overview.current?.focus();
    };
    document.addEventListener('pointerdown', dismiss);
    document.addEventListener('keydown', escape);
    return () => { document.removeEventListener('pointerdown', dismiss); document.removeEventListener('keydown', escape); };
  }, [target, inspect]);
  const choose = (next: Detail) => {
    if (target) overview.current?.focus();
    onChange(next, [...next.zones].some(([id, level]) => level === 'One card' && detail.zones.get(id) !== 'One card'));
  };
  const select = (id: string) => {
    inspect(undefined);
    onSelect(id);
  };
  const zoneLevels: readonly ZoneLevel[] = zone?.children.length ? ['One card', ...LEVELS] : LEVELS;
  return <>
    <div className="diagram-detail">
      <div className="diagram-scale" role="group" aria-label="Diagram detail">
        <button ref={overview} type="button" aria-label="Overview" title="Reset detail, selection and zoom" onClick={() => onChange(atLevel(view.start), true)}>
          <StudioIcon name="network" /><span>Overview</span>
        </button>
        {view.enabled && <>
          <div className="detail-levels" role="group" aria-label="Detail level">
            {LEVELS.map(level => <button key={level} type="button" aria-pressed={!mixed && detail.level === level}
              onClick={() => choose(atLevel(level))}>{level}</button>)}
          </div>
          <select aria-label="Detail level" value={mixed ? 'Mixed' : detail.level} onChange={event => choose(atLevel(event.target.value as Level))}>
            {mixed && <option disabled>Mixed</option>}
            {LEVELS.map(level => <option key={level}>{level}</option>)}
          </select>
          {mixed && <span className="detail-mixed">Mixed</span>}
        </>}
      </div>
      {children}
    </div>
    {name && <div className="detail-panel" ref={panel} role="dialog" aria-label={name}>
      <header><strong>{name}</strong><button type="button" className="rail-button" title="Close details" aria-label="Close details"
        onClick={() => { inspect(undefined); overview.current?.focus(); }}>&times;</button></header>
      {zone && <>
        <p>{card?.service ? `Service in ${zone.name}` : zone.children.length ? `Outer trust boundary · ${zone.children.length} ${zone.children.length === 1 ? 'zone' : 'zones'}` : 'Trust boundary'} · {members.length} {members.length === 1 ? 'component' : 'components'}</p>
        {card?.service ? <button type="button" className="btn" onClick={() => choose({ ...detail, open: new Set(detail.open).add(card.service!) })}>Show its components</button>
          : <div role="group" className="detail-levels" aria-label={`Detail for ${zone.name}`}>
            {zoneLevels.map(level => <button key={level} type="button" aria-pressed={(detail.zones.get(zone.id) ?? detail.level) === level}
              disabled={level === 'One card' && !zone.count} onClick={() => choose(setZoneLevel(detail, zone, level))}>{level}</button>)}
          </div>}
        {!card?.service && <button type="button" className="detail-row" onClick={() => select(zone.id)}>Inspect boundary</button>}
        {members.map(member => <button type="button" key={member.id} className="detail-row" onClick={() => select(member.id)}>
          {member.name}{member.service && <small>{member.service}</small>}
        </button>)}
      </>}
      {zone && flowIds.size > 0 && <strong className="detail-caption">Flows · {flowIds.size}</strong>}
      {outline.flows.filter(flow => flowIds.has(flow.id)).map(flow => <button type="button" key={flow.id} className="detail-row" onClick={() => select(flow.id)}>
        {flow.name}<small>{flow.source} &rarr; {flow.target}</small>
        {flow.crossings.length > 0 && <small className="outline-crossing">Crosses {flow.crossings.join(' · ')}</small>}
      </button>)}
    </div>}
  </>;
}

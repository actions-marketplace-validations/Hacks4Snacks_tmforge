import { MarkerType, Position } from '@xyflow/react';
import { boundaryTitleRect, rectOf, routeEdges, type Rect } from './autosize';
import { styleBoundaries, zoneTree, type OutlineGroup, type OutlineObject, type Zone } from './outline';
import type { DfdEdge, DfdNode } from './types';

export const LEVELS = ['Zones', 'Services', 'Components'] as const;
export type Level = typeof LEVELS[number];
export type ZoneLevel = Level | 'One card';
export interface Detail {
  level: Level;
  zones: Map<string, ZoneLevel>;
  open: Set<string>;
}

export function atLevel(level: Level): Detail {
  return { level, zones: new Map(), open: new Set() };
}

export function serviceKey(zone: string, name: string) {
  return JSON.stringify([zone, name]);
}

export function setZoneLevel(detail: Detail, zone: Zone, level: ZoneLevel): Detail {
  const zones = new Map(detail.zones), open = new Set(detail.open);
  function set(current: Zone) {
    if (level === detail.level) zones.delete(current.id);
    else zones.set(current.id, level);
    for (const object of current.objects) if (object.service) open.delete(serviceKey(current.id, object.service));
    if (level !== 'One card') current.children.forEach(set);
  }
  set(zone);
  return { level: detail.level, zones, open };
}

export interface Summary {
  zone: Zone;
  name: string;
  service?: string;
  members: OutlineObject[];
}

export function zoneMembers(zone: Zone): OutlineObject[] {
  return [...zone.objects, ...zone.children.flatMap(zoneMembers)];
}

interface Block {
  left: number;
  top: number;
  width: number;
  height: number;
  nodes: DfdNode[];
}

function place(block: Block, left: number, top: number) {
  for (const node of block.nodes) {
    node.position.x += left;
    node.position.y += top;
  }
}

function pack(blocks: Block[], portrait: boolean) {
  const columns: Block[][] = [];
  for (const block of blocks.sort((left, right) => left.left - right.left || left.top - right.top)) {
    const column = columns.at(-1);
    if (!column || (portrait ? column.length >= 5 : block.left - column[0].left > 100)) columns.push([block]);
    else column.push(block);
  }
  const gap = portrait ? 40 : 60;
  const heights = columns.map(column => column.reduce((sum, block) => sum + block.height + gap, -gap));
  const height = Math.max(0, ...heights);
  let width = 0;
  for (const [index, column] of columns.entries()) {
    const columnWidth = Math.max(...column.map(block => block.width));
    let top = (height - heights[index]) / 2;
    if (width) width += 104;
    if (!portrait) column.sort((left, right) => left.top - right.top);
    for (const block of column) {
      place(block, width + (columnWidth - block.width) / 2, top);
      top += block.height + gap;
    }
    width += columnWidth;
  }
  return { width, height, nodes: blocks.flatMap(block => block.nodes) };
}

function bundleFlows(edges: DfdEdge[], aliases: Map<string, string>) {
  const links = new Map<string, DfdEdge>();
  const members = new Map<string, DfdEdge[]>();
  const directions = new Map<string, { id: string; reverse: boolean }>();
  for (const edge of edges) {
    const source = aliases.get(edge.source) ?? edge.source, target = aliases.get(edge.target) ?? edge.target;
    if (source === target && aliases.has(edge.source)) continue;
    const pair = JSON.stringify([source, target].sort());
    const existing = links.get(pair);
    directions.set(edge.id, { id: existing?.id ?? edge.id, reverse: existing !== undefined && source !== existing.source });
    if (existing) {
      const originals = members.get(existing.id)!;
      originals.push(edge);
      existing.label = `${originals.length} flows`;
      if (source !== existing.source) existing.markerStart = { type: MarkerType.ArrowClosed, orient: 'auto-start-reverse', color: 'context-stroke' };
      if (edge.selected) existing.selected = true;
      if (edge.className) existing.className = edge.className;
    } else {
      members.set(edge.id, [edge]);
      links.set(pair, { id: edge.id, type: 'flow', source, target, label: edge.label, className: edge.className,
        selected: edge.selected, markerEnd: { type: MarkerType.ArrowClosed, color: 'context-stroke' }, data: {} });
    }
  }
  return { edges: [...links.values()], members, directions };
}

function clearCardRoute(edge: DfdEdge, cards: Map<string, Rect>): DfdEdge {
  const source = cards.get(edge.source), target = cards.get(edge.target);
  if (!source || !target || source === target) return edge;
  const horizontal = edge.sourceHandle === 'r' || edge.sourceHandle === 'l';
  const along = (box: Rect) => horizontal ? box.x + box.w / 2 : box.y + box.h / 2;
  const near = (box: Rect) => horizontal ? box.y : box.x;
  const far = (box: Rect) => near(box) + (horizontal ? box.h : box.w);
  const start = Math.min(along(source), along(target)), end = Math.max(along(source), along(target));
  const span = horizontal ? source.w / 2 : source.h / 2;
  const crossing = [...cards.values()].filter(box => box !== source && box !== target
    && along(box) + span > start && along(box) - span < end);
  const low = Math.min(near(source), near(target)), high = Math.max(far(source), far(target));
  if (!crossing.some(box => far(box) > low && near(box) < high)) return edge;
  for (const lane of [low - 16, high + 16]) {
    const side = horizontal ? lane < low ? 't' : 'b' : lane < low ? 'l' : 'r';
    const blocked = crossing.some(box => {
      if (near(box) - 6 < lane && far(box) + 6 > lane) return true;
      return [source, target].some(endpoint => Math.abs(along(box) - along(endpoint)) < span + 6
        && (lane < low ? far(box) > lane && near(box) < near(endpoint) : near(box) < lane && far(box) > far(endpoint)));
    });
    if (!blocked) return { ...edge, sourceHandle: side, targetHandle: side, data: { ...edge.data,
      waypoints: [source, target].map(box => horizontal ? { x: along(box), y: lane } : { x: lane, y: along(box) }) } };
  }
  return edge;
}

export function projectDetail(nodes: DfdNode[], edges: DfdEdge[], groups: OutlineGroup[], detail: Detail,
  reveal: ReadonlySet<string> = new Set(), portrait = false) {
  const originals = new Map(nodes.map(node => [node.id, node]));
  const aliases = new Map<string, string>(), cards = new Map<string, Summary>();
  const parents = new Map(groups.map(group => [group.id, group.parentId]));
  const revealedZones = new Set<string>();
  for (const group of groups) {
    if (!reveal.has(group.id) && !group.objects.some(object => reveal.has(object.id))) continue;
    for (let id: string | undefined = group.id; id; id = parents.get(id)) revealedZones.add(id);
  }
  let sequence = 0;
  function card(original: DfdNode, summary?: Summary): Block {
    const { x: left, y: top } = rectOf(original);
    const width = 184, height = 80;
    let id = original.id;
    if (summary) {
      do { id = `summary-${sequence++}`; } while (originals.has(id));
      cards.set(id, summary);
      for (const member of summary.members) aliases.set(member.id, id);
    }
    const node: DfdNode = { id, type: summary ? 'process' : original.type, position: { x: 0, y: 0 }, width, height, zIndex: 1,
      measured: { width, height },
      handles: [
        { id: 't', type: 'source', position: Position.Top, x: width / 2, y: 0 },
        { id: 'r', type: 'source', position: Position.Right, x: width, y: height / 2 },
        { id: 'b', type: 'source', position: Position.Bottom, x: width / 2, y: height },
        { id: 'l', type: 'source', position: Position.Left, x: 0, y: height / 2 },
      ],
      style: { width, height }, data: summary ? { label: summary.name } : original.data,
      selected: !summary && original.selected, className: summary?.members.some(member => originals.get(member.id)?.className === 'flagged')
        ? 'flagged' : original.className };
    return { left, top, width, height, nodes: [node] };
  }

  function contents(zone: Zone): Block[] {
    const original = originals.get(zone.id);
    const level = detail.zones.get(zone.id) ?? detail.level;
    if (original && level === 'One card' && zone.count && !revealedZones.has(zone.id)) {
      return [card(original, { zone, name: zone.name, members: zoneMembers(zone) })];
    }
    const blocks = zone.children.flatMap(contents);
    if (original && level === 'Zones' && zone.objects.length > 1 && !reveal.has(zone.id) && !zone.objects.some(member => reveal.has(member.id))) {
      const summary = card(original, { zone, name: zone.name, members: zone.objects });
      if (!zone.children.length) return [summary];
      blocks.push(summary);
    } else {
      const services = new Map<string, OutlineObject[]>();
      for (const object of zone.objects) {
        if (level !== 'Components' && object.service) {
          const members = services.get(object.service) ?? [];
          members.push(object);
          services.set(object.service, members);
        } else blocks.push(card(originals.get(object.id)!));
      }
      for (const [name, members] of services) {
        const service = serviceKey(zone.id, name);
        if (members.length > 1 && !detail.open.has(service) && !members.some(member => reveal.has(member.id))) {
          blocks.push(card(originals.get(members[0].id)!, { zone, name, service, members }));
        } else blocks.push(...members.map(member => card(originals.get(member.id)!)));
      }
    }
    if (!original) return blocks;
    const inner = pack(blocks, portrait);
    const width = Math.max(224, inner.width + 40);
    const header = boundaryTitleRect({ x: 0, y: 0, w: width, h: 0 }, zone.name).h + 30;
    const height = Math.max(86, header + inner.height + 20);
    const region = { ...original, width, height, measured: { width, height }, position: { x: 0, y: 0 }, style: { width, height } };
    const block = { ...inner, left: original.position.x, top: original.position.y, width, height };
    place(block, 20, header);
    block.nodes.unshift(region);
    return [block];
  }

  const packed = pack(zoneTree(groups).flatMap(contents), portrait);
  const visible = styleBoundaries(packed.nodes, groups);
  const links = bundleFlows(edges, aliases);
  const rects = new Map(visible.filter(node => node.type !== 'boundary').map(node => [node.id, rectOf(node)]));
  const routed = routeEdges(visible, links.edges).map(edge => reveal.has(edge.source) && reveal.has(edge.target)
    ? clearCardRoute(edge, rects) : edge);
  return { nodes: visible, edges: routed, cards, members: links.members, directions: links.directions };
}

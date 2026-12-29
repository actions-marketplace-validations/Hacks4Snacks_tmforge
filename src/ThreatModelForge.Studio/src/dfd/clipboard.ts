import type { DfdEdge, DfdNode } from './types';
import { declaredBoundary, resolveBoundary } from './autosize';

/** A copied selection of canvas elements, held in the editor's in-memory clipboard. */
export interface Clipboard {
  nodes: DfdNode[];
  edges: DfdEdge[];
}

export function selectedSubgraph(nodes: DfdNode[], edges: DfdEdge[]): Clipboard {
  const selected = nodes.filter(node => node.selected);
  const ids = new Set(selected.map(node => node.id));
  return { nodes: selected, edges: edges.filter(edge => ids.has(edge.source) && ids.has(edge.target)) };
}

/**
 * Clones a selection of nodes (and the edges wholly within it) with fresh ids, offset positions, and
 * a selected state, for paste / duplicate. Every node gets a new id; edges are remapped onto the new
 * node ids and any edge with an endpoint outside the selection is dropped (a pasted flow that dangled
 * to an un-copied node would be meaningless). Mutable payloads (`data`, `properties`) are copied so
 * editing a paste never mutates its source. The `flagged` analysis class is cleared — a fresh copy
 * has not been analyzed.
 *
 * @param nodes The nodes to clone.
 * @param edges The edges to consider (only those fully inside {@link nodes} are cloned).
 * @param offset The px offset added to each cloned node's position.
 * @param newId Produces a fresh element id (defaults to `crypto.randomUUID`; injectable for tests).
 * @returns The cloned nodes and edges, all marked selected.
 */
export function cloneGraph(
  nodes: DfdNode[],
  edges: DfdEdge[],
  offset: { x: number; y: number },
  newId: () => string = () => crypto.randomUUID(),
): Clipboard {
  const idMap = new Map(nodes.map(node => [node.id, newId()]));
  const boundaries = nodes.filter(node => node.type === 'boundary');
  const clonedNodes: DfdNode[] = nodes.map((node) => {
    const id = idMap.get(node.id)!;
    const properties = node.data.properties ? { ...node.data.properties } : undefined;
    const parent = resolveBoundary(boundaries, declaredBoundary(node));
    if (properties && parent) properties.Boundary = idMap.get(parent.id)!;
    return {
      ...node,
      id,
      position: { x: node.position.x + offset.x, y: node.position.y + offset.y },
      selected: true,
      className: undefined,
      data: {
        ...node.data,
        properties,
      },
    };
  });

  const clonedEdges: DfdEdge[] = [];
  for (const edge of edges) {
    const source = idMap.get(edge.source);
    const target = idMap.get(edge.target);
    if (!source || !target) {
      continue;
    }
    clonedEdges.push({
      ...edge,
      id: newId(),
      source,
      target,
      selected: true,
      className: undefined,
      data: edge.data
        ? { ...edge.data, properties: edge.data.properties ? { ...edge.data.properties } : undefined,
          waypoints: edge.data.waypoints?.map(point => ({ x: point.x + offset.x, y: point.y + offset.y })) }
        : edge.data,
    });
  }

  return { nodes: clonedNodes, edges: clonedEdges };
}

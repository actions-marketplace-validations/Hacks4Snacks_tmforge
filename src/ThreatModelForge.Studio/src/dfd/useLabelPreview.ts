import { useLayoutEffect, useState, type RefObject } from 'react';
import type { XYPosition } from '@xyflow/react';
import { deconflictEdgeLabels } from './autosize';
import type { DfdEdge, DfdNode } from './types';

export function useLabelPreview(pane: RefObject<HTMLElement | null>, nodes: DfdNode[], edges: DfdEdge[], summary = false) {
  const [enabled, setEnabled] = useState(true);
  const [offsets, setOffsets] = useState(new Map<string, XYPosition>());
  useLayoutEffect(() => { setOffsets(previous => previous.size ? new Map() : previous); }, [summary]);

  useLayoutEffect(() => {
    const layer = pane.current?.querySelector('.react-flow__edgelabel-renderer');
    if ((!enabled && !summary) || !layer || !edges.length || nodes.length > 512 || edges.length > 1024) {
      setOffsets(previous => previous.size ? new Map() : previous);
      return;
    }
    if (nodes.some(node => node.dragging || node.resizing)) return;
    let frame = 0;
    const measure = () => {
      frame = 0;
      const boxes = new Map<string, { x: number; y: number; w: number; h: number }>();
      for (const label of layer.querySelectorAll<HTMLElement>('[data-flow-id]')) {
        const width = label.offsetWidth, height = label.offsetHeight;
        if (!width || !height || label.querySelector('input')) return;
        boxes.set(label.dataset.flowId!, {
          x: Number(label.dataset.labelX) - width / 2, y: Number(label.dataset.labelY) - height / 2, w: width, h: height,
        });
      }
      if (boxes.size !== edges.length) return;
      const next = new Map<string, XYPosition>();
      for (const edge of deconflictEdgeLabels(nodes, edges, 'preview', boxes)) {
        if (edge.data?.labelOffsetOrigin === 'preview' && edge.data.labelOffset) next.set(edge.id, edge.data.labelOffset);
      }
      setOffsets(previous => previous.size === next.size && [...next].every(([id, point]) =>
        previous.get(id)?.x === point.x && previous.get(id)?.y === point.y) ? previous : next);
    };
    const schedule = () => { if (!frame) frame = requestAnimationFrame(measure); };
    const observer = new MutationObserver(schedule);
    observer.observe(layer, { childList: true, subtree: true, attributeFilter: ['data-label-x', 'data-label-y'] });
    document.fonts?.addEventListener('loadingdone', schedule);
    schedule();
    return () => {
      cancelAnimationFrame(frame);
      observer.disconnect();
      document.fonts?.removeEventListener('loadingdone', schedule);
    };
  }, [pane, nodes, edges, enabled, summary]);

  const apply = (edge: DfdEdge, origin: 'preview' | 'tidy') => {
    const offset = (summary || enabled) && !edge.data?.labelOffset && edge.data?.labelAnchor == null && offsets.get(edge.id);
    return offset ? { ...edge, data: { ...edge.data, labelOffset: offset, labelOffsetOrigin: origin } } : edge;
  };
  return { enabled, setEnabled, offsets, apply };
}

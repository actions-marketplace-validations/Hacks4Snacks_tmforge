import { useCallback, useRef, useState } from 'react';
import type { Dispatch, SetStateAction } from 'react';
import type { DfdEdge, DfdNode } from './types';

interface Snapshot<DocumentState> {
  nodes: DfdNode[];
  edges: DfdEdge[];
  document?: DocumentState;
}

interface HistoryEntry<DocumentState> {
  before: Snapshot<DocumentState>;
  after?: Snapshot<DocumentState>;
}

const MAX_HISTORY = 50;

/**
 * A minimal command-stack undo/redo over the React Flow graph. `takeSnapshot()` is called at the
 * start of each discrete edit (add / connect / delete / rename / property change / load); undo and
 * redo swap whole graph snapshots. Snapshots are read through refs so the callbacks never close
 * over stale state.
 */
export function useUndoRedo<DocumentState = undefined>(
  nodes: DfdNode[],
  edges: DfdEdge[],
  setNodes: Dispatch<SetStateAction<DfdNode[]>>,
  setEdges: Dispatch<SetStateAction<DfdEdge[]>>,
  document?: { value: DocumentState; restore: (value: DocumentState) => void; initialUndo?: () => Snapshot<DocumentState> | undefined },
) {
  const nodesRef = useRef(nodes);
  const edgesRef = useRef(edges);
  nodesRef.current = nodes;
  edgesRef.current = edges;
  const documentRef = useRef(document);
  documentRef.current = document;

  const [initialPast] = useState(() => {
    const snapshot = document?.initialUndo?.();
    return snapshot ? [{ before: snapshot }] : [];
  });
  const past = useRef<HistoryEntry<DocumentState>[]>(initialPast);
  const future = useRef<Required<HistoryEntry<DocumentState>>[]>([]);
  const [canUndo, setCanUndo] = useState(initialPast.length > 0);
  const [canRedo, setCanRedo] = useState(false);

  const refresh = useCallback(() => {
    setCanUndo(past.current.length > 0);
    setCanRedo(future.current.length > 0);
  }, []);

  const capture = useCallback(() => ({ nodes: nodesRef.current, edges: edgesRef.current, document: documentRef.current?.value }), []);
  const restore = useCallback((snapshot: Snapshot<DocumentState>) => {
    setNodes(snapshot.nodes);
    setEdges(snapshot.edges);
    if (snapshot.document !== undefined) documentRef.current?.restore(snapshot.document);
  }, [setNodes, setEdges]);

  const beforePageVisit = useCallback(() => {
    const last = past.current.at(-1);
    if (last && !last.after) last.after = capture();
  }, [capture]);

  const takeSnapshot = useCallback(() => {
    past.current.push({ before: capture() });
    if (past.current.length > MAX_HISTORY) {
      past.current.shift();
    }
    future.current = [];
    refresh();
  }, [capture, refresh]);

  const undo = useCallback(() => {
    const previous = past.current.pop();
    if (!previous) {
      return;
    }
    future.current.push({ before: previous.before, after: previous.after ?? capture() });
    restore(previous.before);
    refresh();
  }, [capture, restore, refresh]);

  const redo = useCallback(() => {
    const next = future.current.pop();
    if (!next) {
      return;
    }
    past.current.push(next);
    restore(next.after);
    refresh();
  }, [restore, refresh]);

  const reset = useCallback(() => {
    past.current = [];
    future.current = [];
    refresh();
  }, [refresh]);

  return { takeSnapshot, beforePageVisit, undo, redo, canUndo, canRedo, reset };
}

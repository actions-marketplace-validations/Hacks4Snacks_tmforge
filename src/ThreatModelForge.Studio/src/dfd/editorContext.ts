import { createContext, useContext, useRef, useState, type ChangeEvent, type KeyboardEvent } from 'react';
import type { IEngineClient } from './engineClient';
import type { CopilotStore, Evidence } from './assistant';
import type { TmForgeModel } from './types';

export const DfdReadOnlyContext = createContext(false);

export const copilotAccessStates = ['ready', 'signedOut', 'noAccess', 'modelsUnavailable', 'missingGh',
  'missingRuntime', 'missingSdk', 'missingPython', 'denied', 'expired', 'loginFailed'] as const;

export interface CopilotAccess {
  status: typeof copilotAccessStates[number];
  login?: string;
}

export class CopilotAccessError extends Error {
  readonly access: CopilotAccess;
  constructor(access: CopilotAccess) {
    super('Copilot access changed.');
    this.access = access;
  }
}

export interface AskCopilot {
  (prompt: string, onText: (text: string) => void, signal: AbortSignal): Promise<void>;
  access?(action: 'status' | 'login', onCode: (code: string) => void, signal: AbortSignal): Promise<CopilotAccess>;
}

export interface EditorHost {
  askCopilot?: AskCopilot;
  copilotStore?: CopilotStore;
  pickEvidence?(): Promise<Evidence[]>;
  model: TmForgeModel;
  engine: IEngineClient;
  fileName: string;
  dirty: boolean;
  theme: 'light' | 'dark';
  onChange(previous: TmForgeModel, model: TmForgeModel): void;
  save(): Promise<void>;
  open(): Promise<{ name: string; bytes: Uint8Array } | undefined>;
  create(model: TmForgeModel, name: string): Promise<void>;
  download(blob: Blob, name: string): Promise<void>;
  readNative?(): Promise<Uint8Array>;
  confirm(message: string): Promise<boolean>;
  undo(): void;
  redo(): void;
  chooseTheme(): void;
}

/**
 * Editor actions shared with the custom node/edge components so they can rename in place.
 * `beginEdit` takes one undo snapshot at the start of an edit; `rename*` commit the new label.
 */
export interface DfdActions {
  beginEdit: () => void;
  renameNode: (id: string, label: string) => void;
  renameEdge: (id: string, label: string) => void;
  selectFlow?: (id: string, extend: boolean) => void;
  /** Persist a label's drag offset (px, in flow coordinates) so parallel-flow labels can be separated. */
  setEdgeLabelOffset: (id: string, offset: { x: number; y: number }) => void;
  setEdgeLabelAnchor: (id: string, fraction: number | undefined) => void;
  setEdgeBend: (id: string, offset: { x: number; y: number } | undefined) => void;
  setEdgeWaypoints: (id: string, points: { x: number; y: number }[]) => void;
}

export const DfdActionsContext = createContext<DfdActions>({
  beginEdit: () => {},
  renameNode: () => {},
  renameEdge: () => {},
  setEdgeLabelOffset: () => {},
  setEdgeLabelAnchor: () => {},
  setEdgeBend: () => {},
  setEdgeWaypoints: () => {},
});

export function useInlineLabelEdit(label: string, rename: (value: string) => void, emptyLabel = label) {
  const { beginEdit } = useContext(DfdActionsContext);
  const readOnly = useContext(DfdReadOnlyContext);
  const [draft, setDraft] = useState<string | null>(null);
  const original = useRef<string | null>(null);
  const start = () => {
    if (readOnly || original.current !== null) return;
    original.current = label;
    setDraft(label);
  };
  const finish = (accept: boolean) => {
    const before = original.current;
    if (before === null) return;
    original.current = null;
    setDraft(null);
    const next = draft?.trim() || emptyLabel;
    if (accept && !readOnly && draft !== before && next !== before && next !== label) {
      beginEdit();
      rename(next);
    }
  };
  return { start, editing: draft !== null, input: {
    value: draft ?? '',
    onChange: (event: ChangeEvent<HTMLInputElement>) => setDraft(event.currentTarget.value),
    onBlur: () => finish(true),
    onKeyDown: (event: KeyboardEvent<HTMLInputElement>) => {
      if (event.nativeEvent.isComposing || (event.key !== 'Enter' && event.key !== 'Escape')) return;
      event.preventDefault(); event.stopPropagation();
      finish(event.key === 'Enter');
    },
  } };
}

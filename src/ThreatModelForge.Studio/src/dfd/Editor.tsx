import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import {
  ReactFlow,
  Background,
  BackgroundVariant,
  Controls,
  ControlButton,
  MiniMap,
  getNodesBounds as boundsOfNodes,
  getViewportForBounds,
  applyEdgeChanges as applyEdgeChangesToGraph,
  useNodesState,
  useEdgesState,
  useReactFlow,
  useStore,
  ConnectionMode,
  MarkerType,
  type Connection,
  type NodeTypes,
  type EdgeTypes,
  type DefaultEdgeOptions,
  type EdgeChange,
  type OnNodeDrag,
  type Rect,
  type XYPosition,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import type { DragEvent as ReactDragEvent } from 'react';
import { TrustBoundaryNode } from './nodes/TrustBoundaryNode';
import { Palette } from './Palette';
import { INTERACTIVE_EXPORT, Toolbar } from './Toolbar';
import { interactiveHtml, interactiveSnapshot } from './interactive';
import { Inspector } from './Inspector';
import { ComponentExplorer, type ExploreOptions } from './ComponentExplorer';
import { MapIcon, RailIcon, StencilIcon, StudioIcon } from './icons';
import { AnalysisSettings } from './AnalysisSettings';
import { FALLBACK_PACKS, FALLBACK_STENCILS } from './stencils';
import { createHttpEngine, fromBase64, loadWasmEngine, looksLikeManifest, offlineEngine, probeEngine, toBase64, WasmEngineClient, type AnalysisReportFormat, type Finding, type FormatInfo, type IEngineClient, type PackInfo, type PreflightResult, type PropertyDescriptorInfo, type RuleBundle, type RuleInfo, type RulePackInfo, type RuleSource, type StencilInfo, type Threat } from './engineClient';
import { ThreatsPanel, type NewThreatDraft, type ThreatDraftAction, type ThreatEdit, type ThreatScopeOption } from './ThreatsPanel';
import { CanvasSearch, type SearchItem } from './CanvasSearch';
import { ModelOutline, WorkflowLedgerPicker, WorkflowNavigator, useWorkflowReview } from './ModelOutline';
import { WorkflowAuthor, type WorkflowCommit, type WorkflowStart } from './WorkflowAuthor';
import { TraceContext, WalkthroughBar, routeBounds, routeScene, traceRoute, useWalkthrough } from './Walkthrough';
import { DetailContext, DiagramDetail, DiagramNode, useDiagramDetail } from './DiagramDetail';
import { LensPicker, useDiagramLens } from './DiagramLens';
import { atLevel, type Detail } from './detail';
import { buildOutline, buildReviewIndex, compactWorkflowGuide, componentConnections, isWorkflowGuideWarning, resolveEmbeddedPaths, styleBoundaries, workflowDiagnostics, zoneTree, type OutlineOrder, type Zone } from './outline';
import { DEFAULT_NODE_SIZE, analysisModelJson, analysisScope, flowLaneOffsets, implicitPage, modelFromPages, pagesFromModel, scopeKey, threatTargets, toModel, type PageGraph } from './mapping';
import { applyLayoutGeometry, nextRouteWaypoints, rectOf, tidyGraph, tidyLabels } from './autosize';
import { cloneGraph, selectedSubgraph, type Clipboard } from './clipboard';
import { useUndoRedo } from './useUndoRedo';
import { useLabelPreview } from './useLabelPreview';
import { FlowEdge, FlowLanesContext } from './edges/FlowEdge';
import { PageTabs } from './PageTabs';
import { MergeResolveModal } from './MergeResolveModal';
import { CompareReview } from './CompareReview';
import type { ModelCompareResult } from './engineClient';
import { webshopReview, type WebshopReview } from './webshop';
import { PreflightDialog } from './PreflightDialog';
import { ShareDialog, type ShareRequest } from './ShareDialog';
import { SHARE_PREFIX } from './shareLink';
import { DfdActionsContext, DfdReadOnlyContext, type AskCopilot, type DfdActions, type EditorHost } from './editorContext';
import { CopilotPanel } from './CopilotPanel';
import { draftPage, editGraph, tabChat, type AssistantTarget, type Proposal } from './assistant';
import { Toaster, toast } from './toast';
import type { DfdEdge, DfdKind, DfdNode, ThreatTriage, TmForgeModel, TmForgeAnalysis, TmForgeExpectedRulePack } from './types';

const nodeTypes: NodeTypes = {
  process: DiagramNode,
  datastore: DiagramNode,
  external: DiagramNode,
  boundary: TrustBoundaryNode,
};

const noLanes = new Map<string, number>();
const ignoreProjectionChange = () => {};

const edgeTypes: EdgeTypes = {
  flow: FlowEdge,
};

const defaultEdgeOptions: DefaultEdgeOptions = {
  type: 'flow',
  markerEnd: { type: MarkerType.ArrowClosed },
};

type AnalysisPanel = 'rules' | 'results';
type AnalysisVisit = { from: AnalysisPanel; key: string; ruleId: string; scrollTop: number };

const KIND_COLOR: Record<DfdKind, string> = {
  process: 'var(--process)',
  datastore: 'var(--datastore)',
  external: 'var(--external)',
  boundary: 'var(--boundary)',
};

function minimapColor(node: { type?: string }) {
  return KIND_COLOR[node.type as DfdKind] ?? 'var(--external)';
}

function SheetReadout({ components, flows, boundaries, trace }: {
  components: number; flows: number; boundaries: number;
  trace?: { root: string; peer: string; hops: number };
}) {
  const zoom = useStore(state => Math.round(state.transform[2] * 100));
  const { zoomTo } = useReactFlow();
  return <div className="sheet-readout" role="group" aria-label="Sheet totals and zoom">
    {trace ? <div className="sheet-trace">
      <strong title={trace.root}>{trace.root}</strong>
      <span>{trace.hops} {trace.hops === 1 ? 'hop' : 'hops'}</span>
      <strong title={trace.peer}>{trace.peer}</strong>
    </div> : <>
      <span title="Components"><StudioIcon name="network" />{components}<span>{components === 1 ? 'component' : 'components'}</span></span>
      <span title="Data flows"><StudioIcon name="forward" />{flows}<span>{flows === 1 ? 'flow' : 'flows'}</span></span>
      <span title="Trust boundaries"><StencilIcon base="boundary" size={15} />{boundaries}<span>{boundaries === 1 ? 'boundary' : 'boundaries'}</span></span>
    </>}
    <button type="button" aria-label={`Zoom ${zoom}%, reset to 100%`} title="Reset zoom to 100%" onClick={() => void zoomTo(1)}>{zoom}%</button>
  </div>;
}

export const STORAGE_KEY = 'tmforge.studio.workspace.v2';
export const LEGACY_MODEL_KEY = 'tmforge.studio.model.v1';
export const THEME_KEY = 'tmforge.studio.theme';
export const RECENTS_KEY = 'tmforge.studio.recentStencils.v1';
/** How many recently used stencils to remember. */
export const RECENTS_MAX = 6;
/** Canvas grid pitch (px). Shared by the dotted background and snap-to-grid so they line up. */
const GRID_SIZE = 16;
const PAGE_FIT = { padding: 0.25, maxZoom: 1.15 };
const REVIEW_MIN_ZOOM = 0.05;
const DELETE_KEYS = ['Backspace', 'Delete'];
/** Offset (px) applied to pasted/duplicated elements so a copy is visibly distinct from its source. */
const PASTE_OFFSET = { x: GRID_SIZE * 2, y: GRID_SIZE * 2 };
const PACKS_DISABLED_KEY = 'tmforge.studio.disabledPacks.v1';
const FAVORITES_KEY = 'tmforge.studio.favoriteStencils.v1';
export const OUTLINE_ORDER_KEY = 'tmforge.studio.outlineOrder.v1';
const RAIL_PIN_KEY = 'tmforge.studio.inspectorPinned.v1';
const STENCILS_COLLAPSED_KEY = 'tmforge.studio.stencilsCollapsed.v1';

/** The saved outline order, defaulting to the order the model stores. */
export function loadOutlineOrder(): OutlineOrder {
  try {
    return window.localStorage.getItem(OUTLINE_ORDER_KEY) === 'name' ? 'name' : 'model';
  } catch {
    return 'model';
  }
}

type Theme = 'light' | 'dark';

/** The initial theme: a saved choice if present, else the OS preference. */
export function initialTheme(): Theme {
  try {
    const saved = window.localStorage.getItem(THEME_KEY);
    if (saved === 'light' || saved === 'dark') {
      return saved;
    }
  } catch {
    /* storage unavailable */
  }
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

interface NativeSource {
  contentBase64: string;
  fileName: string;
  saved?: { model: string; contentBase64: string };
}

interface ClearRecovery {
  model: TmForgeModel;
  copilotSessionId?: string;
  activePageId: string;
  savedJson: string;
  fileName: string | null;
  saveFormat: string;
  nativeSource?: NativeSource;
}

const EMPTY_MODEL_JSON = JSON.stringify(modelFromPages([]));

interface StoredWorkspace {
  pages: PageGraph[];
  copilotSessionId?: string;
  activePageId: string;
  analysis?: TmForgeAnalysis;
  threats?: ThreatTriage[];
  metadata?: TmForgeModel['metadata'];
  notes?: TmForgeModel['notes'];
  workflowGuide?: TmForgeModel['workflowGuide'];
  nativeSource?: NativeSource;
  savedJson?: string;
  fileName?: string;
  saveFormat?: string;
  beforeClear?: ClearRecovery;
}

/** Reads the saved multi-page workspace (v2), migrating a legacy single-page model (v1) when present. */
export function loadStoredWorkspace(): StoredWorkspace | null {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as { v?: number; model?: TmForgeModel; activePageId?: string; nativeSource?: NativeSource; savedJson?: string; fileName?: string; saveFormat?: string; beforeClear?: ClearRecovery };
      if (parsed?.model?.schema === 'tmforge-json') {
        if (parsed.nativeSource && (typeof parsed.nativeSource.contentBase64 !== 'string'
          || typeof parsed.nativeSource.fileName !== 'string' || parsed.nativeSource.contentBase64.length > 11184812)) return null;
        if (parsed.nativeSource) fromBase64(parsed.nativeSource.contentBase64);
        const pages = pagesFromModel(parsed.model);
        const activePageId = pages.some((p) => p.id === parsed.activePageId) ? parsed.activePageId! : pages[0].id;
        return { pages, activePageId, analysis: parsed.model.analysis, threats: parsed.model.threats, metadata: parsed.model.metadata, notes: parsed.model.notes, workflowGuide: parsed.model.workflowGuide,
          copilotSessionId: 'copilotSessionId' in parsed && typeof parsed.copilotSessionId === 'string' && /^[\da-f-]{36}$/i.test(parsed.copilotSessionId) ? parsed.copilotSessionId : undefined,
          nativeSource: parsed.nativeSource, savedJson: parsed.savedJson ?? (parsed.v === 2 && !parsed.fileName && !parsed.nativeSource ? EMPTY_MODEL_JSON : undefined),
          beforeClear: parsed.beforeClear?.model?.schema === 'tmforge-json' && JSON.stringify(parsed.model) === EMPTY_MODEL_JSON ? parsed.beforeClear : undefined,
          fileName: typeof parsed.fileName === 'string' ? parsed.fileName : undefined,
          saveFormat: typeof parsed.saveFormat === 'string' ? parsed.saveFormat : undefined };
      }
    }
  } catch {
    /* fall through to legacy / empty */
  }
  try {
    const raw = window.localStorage.getItem(LEGACY_MODEL_KEY);
    if (raw) {
      const model = JSON.parse(raw) as TmForgeModel;
      if (model?.schema === 'tmforge-json') {
        const pages = pagesFromModel(model);
        return { pages, activePageId: pages[0].id, analysis: model.analysis, threats: model.threats, metadata: model.metadata, notes: model.notes, workflowGuide: model.workflowGuide };
      }
    }
  } catch {
    /* fall through to empty */
  }
  return null;
}

/** A fresh workspace with a single empty page. */
export function emptyWorkspace(): StoredWorkspace {
  const page = implicitPage();
  return { pages: [page], activePageId: page.id };
}

/** Reads the recently used stencil ids from browser storage (most recent first). */
export function loadRecentStencilIds(): string[] {
  try {
    const raw = window.localStorage.getItem(RECENTS_KEY);
    if (!raw) {
      return [];
    }
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed)
      ? parsed.filter((x): x is string => typeof x === 'string').slice(0, RECENTS_MAX)
      : [];
  } catch {
    return [];
  }
}

/** Reads a persisted list of string ids from browser storage. */
export function loadStringList(key: string): string[] {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) {
      return [];
    }
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

/** Persists a list of string ids to browser storage, ignoring storage failures. */
export function persistStringList(key: string, value: string[]): void {
  try {
    window.localStorage.setItem(key, JSON.stringify(value));
  } catch {
    /* storage unavailable */
  }
}

// Restore the last saved workspace on load, else start from a single empty page.
const INITIAL_WORKSPACE = loadStoredWorkspace() ?? emptyWorkspace();

/** Minimal shape of the File System Access API used to open and overwrite files (Chromium). */
interface WritableFileHandle {
  readonly name: string;
  getFile(): Promise<File>;
  isSameEntry?(other: WritableFileHandle): Promise<boolean>;
  createWritable(): Promise<{ write(data: BlobPart): Promise<void>; close(): Promise<void> }>;
}

interface FilePickerWindow {
  showOpenFilePicker?: () => Promise<WritableFileHandle[]>;
  showSaveFilePicker?: (options?: { suggestedName?: string }) => Promise<WritableFileHandle>;
}

/** Builds a browser-compatible accept list, including the terminal suffix of compound extensions. */
export function buildFileAccept(formats: FormatInfo[]): string {
  const extensions = formats
    .filter((format) => format.canRead)
    .flatMap((format) => format.extensions)
    .flatMap((extension) => {
      const terminalDot = extension.lastIndexOf('.');
      return terminalDot > 0 ? [extension, extension.slice(terminalDot)] : [extension];
    });

  return [...new Set(extensions.length > 0 ? extensions : ['.json', '.tm7', '.drawio', '.vsdx'])].join(',');
}

/** True when a file-picker promise rejected because the user cancelled the dialog. */
export function isAbortError(err: unknown): boolean {
  return err instanceof DOMException && err.name === 'AbortError';
}

/** Suffixes stripped from a manifest's file name before the model extension is appended. */
const MANIFEST_NAME_SUFFIXES = [/\.json$/i, /\.(manifest|tm)$/i];

/** A document resolved by the Open/Import path, and how the resulting model may be saved. */
interface OpenedDocument {
  model: TmForgeModel;
  nativeSource?: NativeSource;
  recovered?: boolean;
  /** The format Save writes in: the source format when it is writable, else tmforge-json. */
  saveFormat: string;
  /** The name to bind, using a new name for manifests and read-only source formats. */
  fileName: string;
  /** Whether Save may overwrite the source. False for manifests and read-only formats. */
  bindable: boolean;
}

type WorkspaceReplacement = { kind: 'clear' } | { kind: 'open' | 'merge'; opened: OpenedDocument; handle?: WritableFileHandle };
interface PendingReplacement {
  action: WorkspaceReplacement;
  key: symbol;
  json: string;
  phase: 'confirm' | 'saving' | 'saved';
}

/**
 * The name to bind after opening an authoring manifest. The manifest's own name is deliberately not
 * reused: Save falls back to Save As, which offers the bound name, and accepting that would replace
 * the reviewable manifest source with the model built from it.
 */
export function modelNameForManifest(sourceName: string): string {
  let base = sourceName;
  for (const suffix of MANIFEST_NAME_SUFFIXES) {
    base = base.replace(suffix, '');
  }
  return `${base || sourceName}.tmforge.json`;
}

function suggestedModelName(stem: string, formatId: string, formats: FormatInfo[]): string {
  const suffix = formats.find(format => format.id === formatId)?.extensions[0]
    ?? (formatId === 'tmforge-json' ? '.tmforge.json' : formatId === 'tm7' ? '.tm7' : '');
  return `${stem}${suffix}`;
}

function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

/** Builds the analysis-rule selection from the current toggles, or undefined when nothing is selected. */
export function buildAnalysis(
  disabledPacks: string[],
  disabledRuleIds: string[],
  expectedPacks: TmForgeExpectedRulePack[] = [],
): TmForgeAnalysis | undefined {
  const analysis: TmForgeAnalysis = {};
  if (disabledPacks.length > 0) {
    analysis.disabledPacks = disabledPacks;
  }
  if (disabledRuleIds.length > 0) {
    analysis.disabledRuleIds = disabledRuleIds;
  }
  if (expectedPacks.length > 0) {
    analysis.expectedPacks = expectedPacks;
  }
  return analysis.disabledPacks || analysis.disabledRuleIds || analysis.expectedPacks ? analysis : undefined;
}

/**
 * Runs one analysis action against the engine and shapes it for the panel. This is a single engine
 * request on purpose: findings and threats are the same detection, so asking for them separately
 * makes the engine evaluate every enabled rule twice for one click.
 *
 * The presentation rule lives here too: threat-bearing rules are already shown as threats, so their
 * findings are dropped from "Other findings" — while `flaggedIds` still spans every finding, so the
 * canvas overlay marks everything the analysis touched.
 *
 * @param engine The engine client to analyze with.
 * @param model The model to analyze.
 * @returns The threats, the non-threat findings, the ids to flag, and the rule evidence.
 */
export async function analyzeModel(
  engine: IEngineClient,
  model: TmForgeModel,
): Promise<{
  threats: Threat[];
  otherFindings: Finding[];
  flaggedIds: Set<string>;
  ruleBundle: RuleBundle;
}> {
  const result = await engine.runAnalysis(model);
  const threatRuleIds = new Set(result.threats.map((t) => t.ruleId));
  return {
    threats: result.threats,
    otherFindings: result.findings.filter((f) => !f.ruleId || !threatRuleIds.has(f.ruleId)),
    flaggedIds: new Set([
      ...result.threats.flatMap((t) => t.elementIds),
      ...result.findings.flatMap((f) => f.elementIds),
    ]),
    ruleBundle: { rulePacks: result.rulePacks, diagnostics: result.diagnostics },
  };
}

/**
 * Maps a Report menu choice to the engine call and download name behind it. Threat-model reports
 * describe the model; `analysis` reports are the findings evidence, rendered by a different engine
 * operation. The file names match what the CLI writes, so a download drops into a review folder.
 */
export const REPORT_DOWNLOADS: Record<string, { format: string; fileName: string; analysis: boolean }> = {
  html: { format: 'html', fileName: 'threat-model-report.html', analysis: false },
  svg: { format: 'svg', fileName: 'threat-model-diagram.svg', analysis: false },
  'findings-html': { format: 'html', fileName: 'findings.html', analysis: true },
  'findings-sarif': { format: 'sarif', fileName: 'findings.sarif', analysis: true },
  'findings-json': { format: 'json', fileName: 'findings.json', analysis: true },
};

/** Returns copies of the graph with the `flagged` class applied to elements a finding referenced. */
export function applyFlags(
  nodes: DfdNode[],
  edges: DfdEdge[],
  flagged: ReadonlySet<string>,
): { nodes: DfdNode[]; edges: DfdEdge[] } {
  return {
    nodes: nodes.map((n) => ({ ...n, className: flagged.has(n.id) ? 'flagged' : undefined })),
    edges: edges.map((e) => ({ ...e, className: flagged.has(e.id) ? 'flagged' : undefined })),
  };
}

/**
 * The ids to light up when one object or flow is picked (from the outline, or the search box). A
 * flow highlights with both of its endpoints, so picking it answers what it connects — the same set
 * a finding about that flow highlights.
 */
export function highlightForFocus(id: string, endpoints?: { source: string; target: string }): Set<string> {
  return endpoints ? new Set([id, endpoints.source, endpoints.target]) : new Set([id]);
}

type ScreenBox = Pick<DOMRect, 'left' | 'right' | 'top' | 'bottom'>;

export function visibleSubjectViewport(bounds: Rect, pane: ScreenBox, overlays: ScreenBox[], padding = 0.15, minZoom = 0.2) {
  let spaces = [{ left: pane.left, right: pane.right, top: pane.top, bottom: pane.bottom }];
  for (const overlay of overlays) {
    spaces = spaces.flatMap(space => {
      if (overlay.left >= space.right || overlay.right <= space.left || overlay.top >= space.bottom || overlay.bottom <= space.top) return [space];
      return [{ ...space, right: overlay.left }, { ...space, left: overlay.right },
        { ...space, bottom: overlay.top }, { ...space, top: overlay.bottom }].filter(box => box.right > box.left && box.bottom > box.top);
    });
  }
  const scale = (box: ScreenBox) => Math.min((box.right - box.left) / bounds.width, (box.bottom - box.top) / bounds.height);
  const space = spaces.reduce<ScreenBox | undefined>((best, box) => !best || scale(box) > scale(best) ? box : best, undefined) ?? pane;
  const viewport = getViewportForBounds(bounds, space.right - space.left, space.bottom - space.top, minZoom, 1.4, padding);
  return { ...viewport, x: viewport.x + space.left - pane.left, y: viewport.y + space.top - pane.top };
}

/**
 * Applies React Flow edge changes without letting controlled-prop synchronization discard Tidy's
 * geometry. React Flow can emit `replace` copies after an unrelated canvas edit; those copies do
 * not carry Studio-only handles, routes, or label offsets. Preserve that state when the endpoints
 * are unchanged. A real reconnect changes an endpoint and intentionally receives fresh geometry.
 */
export function applyCanvasEdgeChanges(changes: EdgeChange<DfdEdge>[], current: DfdEdge[]): DfdEdge[] {
  const byId = new Map(current.map((edge) => [edge.id, edge]));
  const geometrySafe = changes.map((change): EdgeChange<DfdEdge> => {
    if (change.type !== 'replace') {
      return change;
    }
    const existing = byId.get(change.id);
    if (!existing) return change;
    const replacement = { ...change.item, markerEnd: existing.markerEnd, reconnectable: existing.reconnectable };
    if (replacement.data?.labelOffsetOrigin === 'preview') {
      replacement.data = { ...replacement.data, labelOffset: existing.data?.labelOffset, labelOffsetOrigin: existing.data?.labelOffsetOrigin };
    }
    if (existing.source !== replacement.source || existing.target !== replacement.target) {
      return { ...change, item: replacement };
    }
    return {
      ...change,
      item: {
        ...replacement,
        sourceHandle: replacement.sourceHandle ?? existing.sourceHandle,
        targetHandle: replacement.targetHandle ?? existing.targetHandle,
        data:
          existing.data || replacement.data
            ? { ...existing.data, ...replacement.data }
            : undefined,
      },
    };
  });
  return applyEdgeChangesToGraph(geometrySafe, current);
}

export function connectFlow(edges: DfdEdge[], connection: Connection, previous?: DfdEdge): DfdEdge[] {
  if (!connection.source || !connection.target) return edges;
  if (previous) return edges.map(edge => edge.id === previous.id ? { ...edge, ...connection } : edge);
  return [...edges, { ...connection, id: crypto.randomUUID(), type: 'flow', label: 'data flow',
    markerEnd: { type: MarkerType.ArrowClosed }, data: { properties: {} } }];
}

/** True when two id lists hold the same ids in the same order. */
export function sameIds(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((id, index) => id === b[index]);
}

/**
 * The graph left after deleting a selection. Deleting an element takes its flows with it, because a
 * flow with a missing endpoint is not a model — so a selection of elements removes more edges than
 * the ones the author selected.
 */
export function deleteFromGraph(
  nodes: DfdNode[],
  edges: DfdEdge[],
  doomedNodeIds: readonly string[],
  doomedEdgeIds: readonly string[],
): { nodes: DfdNode[]; edges: DfdEdge[] } {
  const doomedNodes = new Set(doomedNodeIds);
  const doomedEdges = new Set(doomedEdgeIds);
  return {
    nodes: nodes.filter((n) => !doomedNodes.has(n.id)),
    edges: edges.filter(
      (e) => !doomedEdges.has(e.id) && !doomedNodes.has(e.source) && !doomedNodes.has(e.target),
    ),
  };
}

export async function threatIdsForDeletedObjects(
  threats: readonly Pick<ThreatTriage, 'id' | 'manual' | 'elementIds'>[],
  objectIds: readonly string[],
  pageId?: string,
): Promise<Set<string>> {
  if (threats.length === 0) return new Set();
  const scopes = await analysisScope(objectIds, pageId);
  return new Set(threats.filter(threat => threatTargets(threat).some(id => scopes.has(scopeKey(id)))).map(threat => threat.id));
}

export function Editor({ host, assistant }: { host?: EditorHost; assistant?: AskCopilot } = {}) {
  const askCopilot = host ? host.askCopilot : assistant;
  const [chat, setChat] = useState<{ document: symbol; open: boolean; selection: string; target?: AssistantTarget }>();
  const [copilotMenu, setCopilotMenu] = useState<{ left: number; top: number; ids: string[] }>();
  const copilotButton = useRef<HTMLButtonElement>(null);
  const hideCopilot = () => setChat(current => current && { ...current, open: false });
  const [initialWorkspace] = useState<StoredWorkspace>(() => {
    if (!host) return INITIAL_WORKSPACE;
    const initialPages = pagesFromModel(host.model);
    return { pages: initialPages, activePageId: initialPages[0].id, analysis: host.model.analysis, threats: host.model.threats, metadata: host.model.metadata, notes: host.model.notes, workflowGuide: host.model.workflowGuide };
  });
  const [copilotSessionId, setCopilotSessionId] = useState(() => !host && assistant ? initialWorkspace.copilotSessionId ?? crypto.randomUUID() : undefined);
  const copilotStore = useMemo(() => copilotSessionId ? tabChat(copilotSessionId) : host?.copilotStore, [copilotSessionId, host?.copilotStore]);
  const initialActive = initialWorkspace.pages.find(page => page.id === initialWorkspace.activePageId) ?? initialWorkspace.pages[0];
  const [pages, setPages] = useState<PageGraph[]>(initialWorkspace.pages);
  const [activePageId, setActivePageId] = useState<string>(initialActive.id);
  const [nodes, setNodes, onNodesChange] = useNodesState<DfdNode>(initialActive.nodes);
  const [edges, setEdges] = useEdgesState<DfdEdge>(initialActive.edges);
  const canvasLanes = useMemo(() => flowLaneOffsets(edges), [edges]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [threats, setThreats] = useState<Threat[]>([]);
  const [threatTriage, setThreatTriage] = useState<ThreatTriage[]>(initialWorkspace.threats ?? []);
  const [metadata, setMetadata] = useState<TmForgeModel['metadata']>(initialWorkspace.metadata);
  const [notes, setNotes] = useState<TmForgeModel['notes']>(initialWorkspace.notes);
  const [workflowGuide, setWorkflowGuide] = useState<TmForgeModel['workflowGuide']>(initialWorkspace.workflowGuide);
  const [nativeSource, setNativeSource] = useState<NativeSource | undefined>(initialWorkspace.nativeSource);
  const nativeSourceRef = useRef(nativeSource);
  nativeSourceRef.current = nativeSource;
  const flaggedIdsRef = useRef<ReadonlySet<string>>(new Set());
  const [engine, setEngine] = useState<IEngineClient>(host?.engine ?? offlineEngine);
  const [engineOnline, setEngineOnline] = useState(Boolean(host));
  const [formats, setFormats] = useState<FormatInfo[]>([]);
  // The whole selection, not just its first member: the Inspector edits every selected element, and
  // a bulk delete has to take the connected flows with it.
  const [selection, setSelection] = useState<{ nodes: string[]; edges: string[] }>({ nodes: [], edges: [] });
  const [placedNameId, setPlacedNameId] = useState<string>();
  const [stencils, setStencils] = useState<StencilInfo[]>(FALLBACK_STENCILS);
  const [recentStencilIds, setRecentStencilIds] = useState<string[]>(loadRecentStencilIds);
  const [packs, setPacks] = useState<PackInfo[]>(FALLBACK_PACKS);
  const [disabledPacks, setDisabledPacks] = useState<string[]>(() => loadStringList(PACKS_DISABLED_KEY));
  const [favoriteIds, setFavoriteIds] = useState<string[]>(() => loadStringList(FAVORITES_KEY));
  const [rules, setRules] = useState<RuleInfo[]>([]);
  const [rulePacks, setRulePacks] = useState<RulePackInfo[]>([]);
  const [disabledRulePacks, setDisabledRulePacks] = useState<string[]>(() => initialWorkspace.analysis?.disabledPacks ?? []);
  const [disabledRuleIds, setDisabledRuleIds] = useState<string[]>(() => initialWorkspace.analysis?.disabledRuleIds ?? []);
  const [expectedPacks, setExpectedPacks] = useState<TmForgeExpectedRulePack[]>(() => initialWorkspace.analysis?.expectedPacks ?? []);
  const [ruleBundle, setRuleBundle] = useState<RuleBundle>({ rulePacks: [], diagnostics: [] });
  const [ruleCatalogToken, setRuleCatalogToken] = useState(0);
  const ruleRequest = useRef(0);
  const ruleWrites = useRef(Promise.resolve());
  const acceptedRuleSources = useRef(new WeakMap<IEngineClient, RuleSource[]>());
  useEffect(() => () => { ruleRequest.current++; }, [engine]);
  const [analysisPanel, setAnalysisPanel] = useState<AnalysisPanel | null>(null);
  const [analysisTrail, setAnalysisTrail] = useState<AnalysisVisit[]>([]);
  const previousVisit = analysisTrail.at(-1);
  const linkedRuleId = previousVisit?.ruleId;
  const restoringVisit = useRef<AnalysisVisit | null>(null);
  const analysisScroll = useRef({ rules: 0, results: 0 });
  const [reviewView, setReviewView] = useState<'list' | 'diagram' | 'properties'>('list');
  const [rulesVisited, setRulesVisited] = useState(false);
  const analysisPanelChoice = useRef(0);
  const analysisId = useId();
  const rulesId = `${analysisId}-rules`, resultsId = `${analysisId}-results`;
  const showRules = analysisPanel === 'rules';
  const resultsExpanded = analysisPanel === 'results';
  const ruleQueue = useRef<HTMLDivElement>(null);
  const resultQueue = useRef<HTMLDivElement>(null);
  const reviewInspect = useRef<HTMLButtonElement>(null);
  const focusTabOnOpen = useRef(false);
  const rememberAnalysisScroll = (event: React.UIEvent<HTMLDivElement>) => {
    const list = event.target;
    if (analysisPanel && !linkedRuleId && !event.currentTarget.hidden && list instanceof HTMLElement && list.matches('.val-settings, .threats')) {
      analysisScroll.current[analysisPanel] = list.scrollTop;
    }
  };
  useLayoutEffect(() => {
    if (!analysisPanel) return;
    if (focusTabOnOpen.current) {
      focusTabOnOpen.current = false;
      document.getElementById(`${analysisId}-${analysisPanel}-tab`)?.focus();
    }
    const rail = showRules ? ruleQueue.current : resultQueue.current;
    const list = rail?.querySelector<HTMLElement>('.val-settings, .threats');
    const visit = restoringVisit.current;
    restoringVisit.current = null;
    if (list) list.scrollTop = visit?.scrollTop ?? (linkedRuleId ? 0 : analysisScroll.current[analysisPanel]);
    if (visit && list) {
      const row = [...list.querySelectorAll<HTMLElement>('[data-analysis-key]')].find(item => item.dataset.analysisKey === visit.key);
      const target = row?.querySelector<HTMLElement>('.register-rule-link, .val-rule-actions .threat-action')
        ?? row?.querySelector<HTMLElement>('.threat-head, .val-rule input:enabled, .val-rule-help')
        ?? list.querySelector<HTMLElement>('.queue-search:enabled, .threat-head')
        ?? rail?.querySelector<HTMLElement>('.analysis-linked button');
      target?.focus({ preventScroll: true });
      if (!row) target?.scrollIntoView?.({ block: 'nearest' });
      return;
    }
    if (!linkedRuleId) return;
    const target = list?.querySelector<HTMLElement>(showRules ? '.val-rule-item' : '.threat-head')
      ?? rail?.querySelector<HTMLElement>('.analysis-linked button');
    target?.focus({ preventScroll: true });
    target?.scrollIntoView?.({ block: 'nearest' });
  }, [analysisPanel, linkedRuleId, showRules]);
  const returnToQueue = () => {
    setReviewView('list');
    requestAnimationFrame(() => {
      if (showRules) {
        ruleQueue.current?.focus({ preventScroll: true });
        return;
      }
      const list = resultQueue.current;
      const target = list?.querySelector<HTMLElement>('.threat-head[aria-current="true"]') ?? list?.querySelector<HTMLElement>('.queue-search, .analysis-linked button');
      target?.focus({ preventScroll: true });
      target?.scrollIntoView?.({ block: 'nearest' });
    });
  };
  const openAnalysisPanel = useCallback((panel: AnalysisPanel | null) => {
    analysisPanelChoice.current++;
    if (panel === 'rules') setRulesVisited(true);
    setReviewView('list');
    setAnalysisPanel(panel);
  }, []);
  const selectAnalysisPanel = (panel: AnalysisPanel | null) => {
    setAnalysisTrail([]);
    openAnalysisPanel(panel);
    const tab = panel && document.getElementById(`${analysisId}-${panel}-tab`);
    focusTabOnOpen.current = Boolean(panel && !tab);
    tab?.focus();
  };
  const followAnalysisLink = useCallback((from: AnalysisPanel, ruleId: string, key: string) => {
    const rail = from === 'rules' ? ruleQueue.current : resultQueue.current;
    const scrollTop = rail?.querySelector('.val-settings, .threats')?.scrollTop ?? 0;
    setAnalysisTrail(trail => [...trail.slice(-31), { from, ruleId, key, scrollTop }]);
    openAnalysisPanel(from === 'rules' ? 'results' : 'rules');
  }, [openAnalysisPanel]);
  const backToOrigin = () => {
    if (!previousVisit) return;
    restoringVisit.current = previousVisit;
    setAnalysisTrail(trail => trail.slice(0, -1));
    openAnalysisPanel(previousVisit.from);
  };
  const chooseAnalysisTab = (panel: AnalysisPanel) => {
    if (panel === analysisPanel && reviewView !== 'list') returnToQueue();
    else selectAnalysisPanel(panel);
  };
  const [compactPanel, setCompactPanel] = useState<'canvas' | 'stencils' | 'inspector'>('canvas');
  const [explore, setExplore] = useState<ExploreOptions>();
  const [reviewPanel, setReviewPanel] = useState<'outline' | 'workflows' | null>(null);
  const outlineTrigger = useRef<HTMLButtonElement>(null);
  const [stencilsCollapsed, setStencilsCollapsed] = useState(() => {
    try { return window.localStorage.getItem(STENCILS_COLLAPSED_KEY) === 'true'; } catch { return false; }
  });
  const stencilRail = stencilsCollapsed && compactPanel !== 'stencils';
  const [railPinned, setRailPinned] = useState(() => {
    try { return window.localStorage.getItem(RAIL_PIN_KEY) === 'true'; } catch { return false; }
  });
  const [railOverride, setRailOverride] = useState<{ key: string; open: boolean; notes?: boolean } | null>(null);
  const [showMinimap, setShowMinimap] = useState(true);
  const railKey = JSON.stringify([activePageId, selection.nodes, selection.edges]);
  const railVisible = railOverride?.key === railKey ? railOverride.open : Boolean(railPinned || selection.nodes.length || selection.edges.length || notes?.length);
  const railTrigger = useRef<HTMLButtonElement>(null);
  const railCollapse = useRef<HTMLButtonElement>(null);
  const focusOpenedRail = useRef(false);
  const restoreRailFocus = useRef(false);
  const placementToFrame = useRef<string | null>(null);
  const canvasTab = useRef<HTMLButtonElement>(null);
  const notesView = railOverride?.key === railKey && railOverride.notes;
  const openRail = (showNotes = false) => {
    hideCopilot();
    focusOpenedRail.current = true;
    if (analysisPanel) setReviewView('properties');
    if (canvasTab.current?.getClientRects().length) setReviewPanel(null);
    setRailOverride({ key: railKey, open: true, notes: showNotes }); setCompactPanel('inspector');
  };
  const collapseRail = () => {
    if (analysisPanel) {
      setRailOverride({ key: railKey, open: false });
      setCompactPanel('canvas');
      returnToQueue();
      return;
    }
    restoreRailFocus.current = true;
    setRailOverride({ key: railKey, open: false }); setCompactPanel('canvas');
  };
  useLayoutEffect(() => {
    if (railOverride && railOverride.key !== railKey) setRailOverride(null);
    if (railVisible && focusOpenedRail.current) { focusOpenedRail.current = false; railCollapse.current?.focus({ preventScroll: true }); }
    if (!restoreRailFocus.current || railVisible) return;
    restoreRailFocus.current = false;
    (canvasTab.current?.getClientRects().length ? canvasTab : railTrigger).current?.focus();
  }, [railKey, railOverride, railVisible]);
  const canvasPane = useRef<HTMLDivElement>(null);
  const stencilSearch = useRef<HTMLInputElement>(null);
  const openStencils = () => {
    hideCopilot();
    setExplore(undefined);
    if (projection) changeDetail(atLevel('Components'));
    if (analysisPanel) selectAnalysisPanel(null);
    setReviewPanel(null);
    setCompactPanel('stencils');
    stencilSearch.current?.focus();
  };
  useLayoutEffect(() => { if (compactPanel === 'stencils') stencilSearch.current?.focus(); }, [compactPanel]);
  const closeCompactPanel = () => {
    hideCopilot();
    setExplore(undefined);
    setReviewPanel(null);
    setCompactPanel('canvas');
    canvasTab.current?.focus();
  };
  const [showMerge, setShowMerge] = useState(false);
  const mergeOpener = useRef<HTMLElement | null>(null);
  const [replacement, setReplacement] = useState<PendingReplacement | null>(null);
  const replacementOpener = useRef<HTMLElement | null>(null);
  const [clearRecovery, setClearRecovery] = useState(initialWorkspace.beforeClear);
  const documentKey = useRef(Symbol());
  const [compareSnapshot, setCompareSnapshot] = useState<{ model: TmForgeModel; name: string | null; example?: WebshopReview } | null>(null);
  const [comparison, setComparison] = useState<{ baseline: string; result: ModelCompareResult; json: string; engine: IEngineClient; rules: number }>();
  const [recording, setRecording] = useState<{ start: WorkflowStart; page: PageGraph; json: string; ledger: ReturnType<typeof useWorkflowReview>['ledger'] }>();
  const [authored, setAuthored] = useState<{ guide: WorkflowCommit['guide']; index: number }>();
  const authorOpener = useRef<HTMLElement | null>(null);
  const [loadingExample, setLoadingExample] = useState(false);
  const [shareRequest, setShareRequest] = useState<ShareRequest | null>(null);
  const [pendingShare, setPendingShare] = useState<string | null>(null);
  const shareBaselineRef = useRef('');
  const reviewActiveRef = useRef(false);
  const reviewVersionRef = useRef(0);
  const [preflightReview, setPreflightReview] = useState<{ title: string; result: PreflightResult; operation: 'import' | 'export' } | null>(null);
  const editorBlocked = Boolean(recording || compareSnapshot || shareRequest || replacement || showMerge || preflightReview);
  reviewActiveRef.current = editorBlocked;
  useLayoutEffect(() => {
    if (!editorBlocked && mergeOpener.current) {
      mergeOpener.current.focus();
      mergeOpener.current = null;
    }
  }, [editorBlocked]);
  useLayoutEffect(() => {
    if (!replacement && replacementOpener.current) {
      replacementOpener.current.focus();
      replacementOpener.current = null;
    }
  }, [replacement]);
  const preflightDecision = useRef<((proceed: boolean) => void) | undefined>(undefined);
  const preflightVersion = useRef(0);
  const reviewDocumentKey = documentKey.current;
  const chatOpen = Boolean(askCopilot && chat?.document === reviewDocumentKey && chat.open);
  const dismissCopilotNotice = useRef<(() => void) | undefined>(undefined);
  const openCopilot = (target?: AssistantTarget) => {
    dismissCopilotNotice.current?.();
    dismissCopilotNotice.current = undefined;
    setCopilotMenu(undefined);
    setChat({ document: reviewDocumentKey, open: true, selection: railKey, target });
  };
  const showCopilotMenu = (event: React.MouseEvent, ids: string[]) => {
    event.preventDefault();
    setCopilotMenu({ left: Math.max(4, Math.min(event.clientX, window.innerWidth - 140)),
      top: Math.max(4, Math.min(event.clientY, window.innerHeight - 44)), ids });
  };
  useEffect(() => {
    if (!askCopilot) setChat(undefined);
    setCopilotMenu(undefined);
  }, [askCopilot, reviewDocumentKey]);
  useLayoutEffect(() => {
    setReviewPanel(null);
    setComparison(undefined);
    setRecording(undefined);
    setAuthored(undefined);
  }, [reviewDocumentKey]);
  const hasOutline = nodes.length > 0 || edges.length > 0;
  const showOutline = hasOutline && reviewPanel === 'outline';
  useEffect(() => {
    if (!hasOutline) setReviewPanel(current => current === 'outline' ? null : current);
  }, [hasOutline]);
  const [outlineOrder, setOutlineOrder] = useState<OutlineOrder>(loadOutlineOrder);
  const [outlineCrossingOnly, setOutlineCrossingOnly] = useState(false);
  const outline = useMemo(() => buildOutline(nodes, edges, outlineOrder), [nodes, edges, outlineOrder]);
  const component = railVisible && !notesView && selection.nodes.length === 1 && !selection.edges.length && selection.nodes[0] !== placedNameId
    ? nodes.find(node => node.id === selection.nodes[0] && node.type !== 'boundary') : undefined;
  if (explore && !component) setExplore(undefined);
  const connections = useMemo(() => component && explore
    ? componentConnections(outline.groups, edges, component.id, explore.direction, explore.depth) : undefined, [component, explore, outline, edges]);
  const canvasWidth = useStore(state => state.width);
  const canvasHeight = useStore(state => state.height);
  const portrait = canvasWidth > 0 && canvasWidth < 620 && canvasHeight > canvasWidth;
  const analysisRequestRef = useRef(0);
  const [pendingAnalysis, setPendingAnalysis] = useState<number>();
  const [analysisAnnouncement, setAnalysisAnnouncement] = useState('');
  const threatDraft = useRef<ThreatDraftAction | null>(null);
  const [hasThreatDraft, setHasThreatDraft] = useState(false);
  const registerThreatDraft = useCallback((apply: ThreatDraftAction | null) => {
    threatDraft.current = apply;
    setHasThreatDraft(Boolean(apply));
  }, []);
  useEffect(() => {
    if (!hasThreatDraft || host) return;
    const warn = (event: BeforeUnloadEvent) => { event.preventDefault(); event.returnValue = ''; };
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [hasThreatDraft, host]);
  const deletionPendingRef = useRef(false);
  useEffect(() => () => { analysisRequestRef.current++; }, []);
  const fileRef = useRef<HTMLInputElement>(null);
  const fileHandleRef = useRef<WritableFileHandle | null>(null);
  const fileFormatRef = useRef<string>(initialWorkspace.saveFormat ?? (initialWorkspace.nativeSource ? 'tm7' : 'tmforge-json'));
  const [fileName, setFileName] = useState<string | null>(initialWorkspace.fileName ?? initialWorkspace.nativeSource?.fileName ?? null);
  const { screenToFlowPosition, fitView, getNodesBounds, getViewport, setViewport } = useReactFlow();
  const allPages = useMemo<PageGraph[]>(
    () => pages.map((p) => (p.id === activePageId ? { ...p, nodes, edges } : p)),
    [pages, activePageId, nodes, edges],
  );
  const currentModel = useMemo(() => modelFromPages(allPages, buildAnalysis(disabledRulePacks, disabledRuleIds, expectedPacks), threatTriage, metadata, notes, workflowGuide),
    [allPages, disabledRulePacks, disabledRuleIds, expectedPacks, threatTriage, metadata, notes, workflowGuide]);
  const currentJson = useMemo(() => JSON.stringify(currentModel), [currentModel]);
  const analysisJson = useMemo(() => analysisModelJson(currentModel, currentJson), [currentModel, currentJson]);
  const analysisInput = useMemo(() => ({ json: analysisJson, engine, rules: ruleCatalogToken }), [analysisJson, engine, ruleCatalogToken]);
  const latestAnalysisInput = useRef(analysisInput);
  latestAnalysisInput.current = analysisInput;
  const [analysisBasis, setAnalysisBasis] = useState<typeof analysisInput>();
  const hasAnalysisResults = Boolean(analysisBasis || threats.length || findings.length);
  const reviewing = showRules || (hasAnalysisResults && resultsExpanded);
  const { items: searchItems, flows: reviewFlows } = useMemo(() => buildReviewIndex(allPages), [allPages]);
  const workflows = useWorkflowReview(reviewDocumentKey, reviewFlows, workflowGuide);
  const showWorkflows = workflows.visible && reviewPanel === 'workflows';
  const player = useWalkthrough(reviewDocumentKey, currentJson, activePageId, edges, workflows.ledger ?? workflowGuide,
    !editorBlocked && !reviewing, showWorkflows && !workflows.error);
  const walking = Boolean(player.current);
  const focusedPath = player.active?.path !== undefined && player.focus;
  const scene = useMemo(() => focusedPath ? routeScene(nodes, edges, outline, player.endpoints, player.route) : { nodes, edges, outline },
    [focusedPath, nodes, edges, outline, player.endpoints, player.route]);
  const reach = walking ? undefined : connections;
  const diagram = useDiagramDetail(reviewDocumentKey, activePageId, scene.outline, scene.nodes, scene.edges, portrait, walking ? player.endpoints : undefined, reach);
  const { projection } = diagram;
  const analysisStale = analysisBasis !== undefined && (analysisBasis.json !== analysisJson || analysisBasis.engine !== engine || analysisBasis.rules !== ruleCatalogToken);
  const compared = comparison?.json === currentJson && comparison.engine === engine && comparison.rules === ruleCatalogToken ? comparison : undefined;
  const lens = useDiagramLens(reviewDocumentKey, { nodes, edges, outline, projection, pageId: activePageId,
    decisions: threatTriage, citations: workflows.error ? undefined : workflows.ledger?.citations,
    currentThreats: analysisBasis && !analysisStale ? threats : undefined,
    comparison: compared?.result, implicit: !currentModel.diagrams?.length });
  const marks = !walking && lens.view.lens !== 'Architecture' ? lens.view : undefined;
  const readOnly = Boolean(projection || walking || reach);
  const walkFlow = walking ? outline.flows.find(flow => flow.id === player.current.id) : undefined;
  const trace = traceRoute(player, walkFlow, projection?.directions);
  const canvasNodes = useMemo(() => projection?.nodes ?? styleBoundaries(scene.nodes, scene.outline.groups), [projection, scene]);
  const visibleEdges = projection?.edges ?? scene.edges;
  const labelPreview = useLabelPreview(canvasPane, canvasNodes, visibleEdges, Boolean(projection || walking));
  const findingCounts = useMemo(() => {
    if (!analysisBasis || analysisStale) return undefined;
    const counts = new Map<string, number>();
    for (const entry of [...threats, ...findings]) {
      if (!entry.ruleId || ('manual' in entry && entry.manual)) continue;
      counts.set(entry.ruleId, (counts.get(entry.ruleId) ?? 0) + 1);
    }
    return counts;
  }, [analysisBasis, analysisStale, threats, findings]);
  const [savedJson, setSavedJson] = useState(initialWorkspace.savedJson ?? currentJson);
  const dirty = hasThreatDraft || (host?.dirty ?? (currentJson !== savedJson));
  const draftState = { model: currentModel, json: currentJson, dirty };
  const liveDraft = useRef(draftState);
  liveDraft.current = draftState;
  const historyState = { pages: allPages, activePageId, threatTriage, threats, findings, analysisBasis, flagged: flaggedIdsRef.current, notes, metadata, disabledRulePacks, disabledRuleIds, expectedPacks, nativeSource,
    key: documentKey.current, fileName, format: fileFormatRef.current, handle: fileHandleRef.current, savedJson, clearRecovery, copilotSessionId, workflowGuide, workflowLedger: workflows.ledger };
  const history = useUndoRedo(nodes, edges, setNodes, setEdges, {
    value: historyState,
    initialUndo: () => {
      const prior = initialWorkspace.beforeClear;
      if (!prior || host) return;
      try {
        const restored = pagesFromModel(prior.model);
        const active = restored.find(page => page.id === prior.activePageId) ?? restored[0];
        return { nodes: active.nodes, edges: active.edges, document: { ...historyState, pages: restored, activePageId: active.id,
          threatTriage: prior.model.threats ?? [], notes: prior.model.notes, metadata: prior.model.metadata, nativeSource: prior.nativeSource, workflowGuide: prior.model.workflowGuide,
          disabledRulePacks: prior.model.analysis?.disabledPacks ?? [], disabledRuleIds: prior.model.analysis?.disabledRuleIds ?? [], expectedPacks: prior.model.analysis?.expectedPacks ?? [],
          key: Symbol(), handle: null, fileName: prior.fileName, format: prior.saveFormat, savedJson: prior.savedJson, clearRecovery: undefined, copilotSessionId: prior.copilotSessionId } };
      } catch { return; }
    },
    restore: snapshot => {
      analysisRequestRef.current++;
      setPages(snapshot.pages);
      setActivePageId(snapshot.activePageId);
      if (snapshot.activePageId !== activePageId) {
        setSelection({ nodes: [], edges: [] });
        window.setTimeout(() => fitView({ ...PAGE_FIT, duration: 200 }), 0);
      }
      setThreatTriage(snapshot.threatTriage);
      setNotes(snapshot.notes);
      if (snapshot.key === documentKey.current && snapshot.workflowGuide !== workflowGuide) workflows.restoreLedger(snapshot.workflowLedger);
      setWorkflowGuide(snapshot.workflowGuide);
      setMetadata(snapshot.metadata);
      setDisabledRulePacks(snapshot.disabledRulePacks);
      setDisabledRuleIds(snapshot.disabledRuleIds);
      setExpectedPacks(snapshot.expectedPacks);
      if (snapshot.key !== documentKey.current || snapshot.analysisBasis === analysisBasis) {
        setThreats(snapshot.threats);
        setFindings(snapshot.findings);
        setAnalysisBasis(snapshot.analysisBasis);
      }
      if (snapshot.key !== documentKey.current) flaggedIdsRef.current = snapshot.flagged;
      else {
        setNodes(current => applyFlags(current, [], flaggedIdsRef.current).nodes);
        setEdges(current => applyFlags([], current, flaggedIdsRef.current).edges);
      }
      const source = snapshot.nativeSource;
      if (snapshot.key !== documentKey.current) {
        documentKey.current = snapshot.key;
        setCopilotSessionId(snapshot.copilotSessionId);
        fileHandleRef.current = snapshot.handle;
        fileFormatRef.current = snapshot.format;
        setFileName(snapshot.fileName);
        setSavedJson(snapshot.savedJson);
        setNativeSource(source);
        setClearRecovery(snapshot.clearRecovery);
        setSelection({ nodes: [], edges: [] });
      } else if (source) setNativeSource(current => current ? { ...current, contentBase64: source.saved?.contentBase64 ?? source.contentBase64 } : current);
    },
  });
  const takeSnapshot = useCallback(() => { if (!host) history.takeSnapshot(); }, [host, history.takeSnapshot]);
  const undo = host?.undo ?? history.undo;
  const redo = host?.redo ?? history.redo;
  const canUndo = host ? true : history.canUndo;
  const canRedo = host ? true : history.canRedo;
  const beforePageVisit = history.beforePageVisit;
  const reset = history.reset;

  const [theme, setTheme] = useState<Theme>(() => host?.theme ?? initialTheme());
  useEffect(() => { if (host) setTheme(host.theme); }, [host?.theme]);
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    if (host) return;
    try {
      window.localStorage.setItem(THEME_KEY, theme);
    } catch {
      /* storage unavailable */
    }
  }, [theme, host]);
  const toggleTheme = useCallback(() => {
    if (host) host.chooseTheme();
    else setTheme((value) => value === 'dark' ? 'light' : 'dark');
  }, [host]);

  useEffect(() => {
    if (host) {
      setEngine(host.engine);
      setEngineOnline(true);
      return;
    }
    let active = true;
    void (async () => {
      // 1. Prefer the hosted /v1 engine — unless this is a static demo build with no /v1 to reach.
      if (import.meta.env.VITE_DEMO !== 'true' && (await probeEngine())) {
        if (active) {
          setEngine(createHttpEngine());
          setEngineOnline(true);
        }
        return;
      }
      // 2. Fall back to the in-browser WebAssembly engine — the SAME engine, no backend.
      const wasm = await loadWasmEngine();
      if (active && wasm) {
        setEngine(wasm);
        setEngineOnline(true);
        return;
      }
      // 3. Neither reachable: the built-in offline client (client-side authoring) remains.
    })();
    return () => {
      active = false;
    };
  }, [host?.engine]);

  useEffect(() => {
    let active = true;
    void engine
      .getFormats()
      .then((list) => {
        if (active) {
          setFormats(list);
        }
      })
      .catch(() => {
        if (active) {
          setFormats([]);
        }
      });
    return () => {
      active = false;
    };
  }, [engine]);

  // Load the stencil catalog from whichever engine is active (the real /v1/stencils when online,
  // the generic fallback offline).
  useEffect(() => {
    let active = true;
    void engine
      .getStencils()
      .then((list) => {
        if (active && list.length) {
          setStencils(list);
        }
      })
      .catch(() => {
        /* keep the fallback catalog */
      });
    return () => {
      active = false;
    };
  }, [engine]);

  // Load the stencil packs (for the palette's show/hide toggles) from the active engine.
  useEffect(() => {
    let active = true;
    void engine
      .getStencilPacks()
      .then((list) => {
        if (active && list.length) {
          setPacks(list);
        }
      })
      .catch(() => {
        /* keep the fallback packs */
      });
    return () => {
      active = false;
    };
  }, [engine]);

  // Load the typed property schema (drives the Inspector's typed controls) from the active engine.
  const [propertySchema, setPropertySchema] = useState<PropertyDescriptorInfo[]>([]);
  useEffect(() => {
    let active = true;
    void engine
      .getPropertySchema()
      .then((list) => {
        if (active && list.length) {
          setPropertySchema(list);
        }
      })
      .catch(() => {
        /* no typed schema offline; the Inspector falls back to free text */
      });
    return () => {
      active = false;
    };
  }, [engine]);

  const stencilById = useMemo(() => new Map(stencils.map((s) => [s.id, s])), [stencils]);

  // Load the analysis rule catalog + rule packs (for the Analysis Rules settings panel) from the
  // engine. `ruleCatalogToken` is bumped when a custom pack is loaded or cleared so the catalogs are
  // re-read against the new effective bundle rather than showing a stale built-in-only list.
  useEffect(() => {
    let active = true;
    void engine
      .getRules()
      .then((list) => {
        if (active) {
          setRules(list);
        }
      })
      .catch(() => {
        if (active) {
          setRules([]);
        }
      });
    return () => {
      active = false;
    };
  }, [engine, ruleCatalogToken]);

  useEffect(() => {
    let active = true;
    void engine
      .getRulePacks()
      .then((list) => {
        if (active) {
          setRulePacks(list);
        }
      })
      .catch(() => {
        if (active) {
          setRulePacks([]);
        }
      });
    return () => {
      active = false;
    };
  }, [engine, ruleCatalogToken]);

  // Report what custom rule content the engine actually runs. For a configured /v1 host this is the
  // server's bundle; for the in-browser engine it is whatever pack the author loaded here.
  useEffect(() => {
    let active = true;
    void engine
      .getRuleBundle()
      .then((bundle) => {
        if (active) {
          setRuleBundle(bundle);
        }
      })
      .catch(() => {
        if (active) {
          setRuleBundle({ rulePacks: [], diagnostics: [] });
        }
      });
    return () => {
      active = false;
    };
  }, [engine, ruleCatalogToken]);

  const publishedModel = useRef(currentModel);
  useEffect(() => {
    if (!host || deletionPendingRef.current || nodes.some(node => node.dragging || node.resizing) || JSON.stringify(publishedModel.current) === currentJson) return;
    const previous = publishedModel.current;
    publishedModel.current = currentModel;
    host.onChange(previous, currentModel);
  }, [host, currentJson, currentModel, nodes]);

  const workspaceJson = useMemo(
    () => JSON.stringify({ v: 2, activePageId, model: currentModel, savedJson, copilotSessionId, ...(fileName ? { fileName, saveFormat: fileFormatRef.current } : {}), ...(nativeSource ? { nativeSource } : {}),
      ...(clearRecovery && currentJson === EMPTY_MODEL_JSON ? { beforeClear: clearRecovery } : {}) }),
    [activePageId, currentModel, currentJson, nativeSource, savedJson, fileName, clearRecovery, copilotSessionId],
  );
  const layoutStateRef = useRef({ workspaceJson, nodes, edges, ledger: workflows.ledger });
  layoutStateRef.current = { workspaceJson, nodes, edges, ledger: workflows.ledger };
  useEffect(() => {
    const pane = canvasPane.current;
    if (compactPanel !== 'inspector' || !pane || !placementToFrame.current || !selection.nodes.includes(placementToFrame.current)) return;
    const keepSelectionVisible = () => {
      if (!placementToFrame.current || !pane.clientWidth || !pane.clientHeight) return;
      if (!canvasTab.current?.getClientRects().length) { placementToFrame.current = null; return; }
      const endpoints = layoutStateRef.current.edges.filter(edge => selection.edges.includes(edge.id)).flatMap(edge => [edge.source, edge.target]);
      const bounds = getNodesBounds([...selection.nodes, ...endpoints]);
      if (!(bounds.width > 0 && bounds.height > 0)) return;
      placementToFrame.current = null;
      const { x, y, zoom } = getViewport();
      const left = x + bounds.x * zoom;
      const top = y + bounds.y * zoom;
      if (left >= 0 && top >= 0 && left + bounds.width * zoom <= pane.clientWidth && top + bounds.height * zoom <= pane.clientHeight) return;
      void setViewport(getViewportForBounds(bounds, pane.clientWidth, pane.clientHeight, 0.2, zoom, 0.15));
    };
    const observer = new ResizeObserver(keepSelectionVisible);
    observer.observe(pane);
    return () => observer.disconnect();
  }, [compactPanel, selection, getNodesBounds, getViewport, setViewport]);
  const layoutRequestRef = useRef(0);
  const layoutPendingRef = useRef(false);
  const [tidying, setTidying] = useState(false);
  const recoveryWarningRef = useRef(false);
  useEffect(() => () => { layoutRequestRef.current += 1; }, []);
  useEffect(() => {
    if (host) return;
    const id = window.setTimeout(() => {
      try {
        window.localStorage.setItem(STORAGE_KEY, workspaceJson);
        recoveryWarningRef.current = false;
      } catch {
        if (nativeSource && !recoveryWarningRef.current) {
          recoveryWarningRef.current = true;
          toast('Browser recovery storage is unavailable or full. Save your TM7 before reloading; this session still retains the original document.', 'error');
        }
      }
    }, 600);
    return () => window.clearTimeout(id);
  }, [workspaceJson, host, nativeSource]);

  const prepareDeletion = useCallback(async (objectIds: string[], pageId?: string) => {
    const baseline = layoutStateRef.current.workspaceJson;
    const review = reviewVersionRef.current;
    const request = analysisRequestRef.current;
    const deleted = await threatIdsForDeletedObjects([...threatTriage, ...threats], objectIds, pageId);
    if (reviewActiveRef.current || baseline !== layoutStateRef.current.workspaceJson
      || review !== reviewVersionRef.current || request !== analysisRequestRef.current) return false;
    deletionPendingRef.current = true;
    analysisRequestRef.current++;
    takeSnapshot();
    setThreatTriage(previous => previous.filter(threat => !deleted.has(threat.id)));
    setThreats(previous => previous.filter(threat => !deleted.has(threat.id)));
    const removedObjects = new Set(objectIds);
    setFindings(previous => previous.filter(finding => !finding.elementIds.some(id => removedObjects.has(id))));
    return true;
  }, [threatTriage, threats, takeSnapshot]);

  // ---- pages: switch, add, rename, delete, reorder ----
  const switchPage = useCallback(
    (targetId: string, framePage = true) => {
      if (targetId === activePageId) {
        return;
      }
      const committed = allPages;
      const target = committed.find((p) => p.id === targetId);
      if (!target) {
        return;
      }
      beforePageVisit();
      setPages(committed);
      setActivePageId(targetId);
      const applied = applyFlags(target.nodes, target.edges, flaggedIdsRef.current);
      setNodes(applied.nodes);
      setEdges(applied.edges);
      setSelection({ nodes: [], edges: [] });
      if (framePage) window.setTimeout(() => fitView({ ...PAGE_FIT, duration: 200 }), 0);
    },
    [allPages, activePageId, setNodes, setEdges, beforePageVisit, fitView],
  );

  const addPage = useCallback(() => {
    const id = crypto.randomUUID();
    takeSnapshot();
    setPages([...allPages, { id, name: `Page ${pages.length + 1}`, nodes: [], edges: [] }]);
    setActivePageId(id);
    setNodes([]);
    setEdges([]);
    setSelection({ nodes: [], edges: [] });
  }, [allPages, pages.length, setNodes, setEdges, takeSnapshot]);

  const renamePage = useCallback((id: string, name: string) => {
    takeSnapshot();
    setPages((prev) => prev.map((p) => (p.id === id ? { ...p, name } : p)));
  }, [takeSnapshot]);

  const deletePage = useCallback(
    async (id: string) => {
      if (pages.length <= 1) {
        return;
      }
      const committed = allPages;
      const victim = committed.find((p) => p.id === id);
      if (victim && (victim.nodes.length > 0 || victim.edges.length > 0)) {
        const baseline = layoutStateRef.current.workspaceJson;
        const message = `Delete page “${victim.name}” and its contents?`;
        const accepted = host ? await host.confirm(message) : window.confirm(message);
        if (!accepted || baseline !== layoutStateRef.current.workspaceJson) return;
      }
      const index = committed.findIndex((p) => p.id === id);
      if (!victim || !await prepareDeletion([...victim.nodes.map(node => node.id), ...victim.edges.map(edge => edge.id)], id)) return;
      const remaining = committed.filter((p) => p.id !== id);
      setPages(remaining);
      if (id === activePageId) {
        const next = remaining[Math.min(index, remaining.length - 1)];
        setActivePageId(next.id);
        const applied = applyFlags(next.nodes, next.edges, flaggedIdsRef.current);
        setNodes(applied.nodes);
        setEdges(applied.edges);
        setSelection({ nodes: [], edges: [] });
      }
      deletionPendingRef.current = false;
    },
    [allPages, pages.length, activePageId, setNodes, setEdges, prepareDeletion, host],
  );

  const reorderPage = useCallback(
    (from: number, to: number) => {
      const committed = allPages;
      if (from === to || from < 0 || to < 0 || from >= committed.length || to >= committed.length) {
        return;
      }
      takeSnapshot();
      const next = [...committed];
      const [moved] = next.splice(from, 1);
      next.splice(to, 0, moved);
      setPages(next);
    },
    [allPages, takeSnapshot],
  );

  // Which page each element id lives on, and which pages currently carry a finding (for tab badges).
  const elementPageIndex = useMemo(() => {
    const map = new Map<string, string>();
    for (const page of allPages) {
      for (const n of page.nodes) {
        map.set(n.id, page.id);
      }
      for (const e of page.edges) {
        map.set(e.id, page.id);
      }
    }
    return map;
  }, [allPages]);

  const findingPageIds = useMemo(() => {
    const set = new Set<string>();
    const elementIdLists = [...findings.map((f) => f.elementIds), ...threats.map((t) => t.elementIds)];
    for (const elementIds of elementIdLists) {
      for (const id of elementIds) {
        const pageId = elementPageIndex.get(id);
        if (pageId) {
          set.add(pageId);
        }
      }
    }
    return set;
  }, [findings, threats, elementPageIndex]);

  const finishPreflight = useCallback((proceed: boolean) => {
    const decide = preflightDecision.current;
    preflightDecision.current = undefined;
    setPreflightReview(null);
    decide?.(proceed);
  }, []);

  const checkDocument = useCallback(async (bytes: Uint8Array, format: string | undefined, target: string | undefined, operation: 'import' | 'export', preserveNative = false) => {
    const version = ++preflightVersion.current;
    const baseline = layoutStateRef.current.workspaceJson;
    finishPreflight(false);
    const result = await engine.preflight(bytes, format, target);
    const recovery = operation === 'import' && result.canRecover === true && !result.success;
    if (result.success && result.format === 'tmforge-json' && !target && result.diagnostics.some(isWorkflowGuideWarning)) {
      const model = await engine.read(new TextDecoder().decode(bytes));
      result.diagnostics = workflowDiagnostics(result.diagnostics, model.workflowGuide, pagesFromModel(model));
    }
    if (preserveNative && !recovery) {
      result.targetFormat = undefined;
      result.diagnostics = result.diagnostics.filter(item => item.code !== 'conversion.generated-register').map(item => {
        if (item.code === 'conversion.knowledge-base') return { ...item, code: 'native.analysis-rules', severity: 'info' as const,
          message: 'TM7 data is retained. New edits update the template as needed. Analysis uses the active tmforge rules.' };
        if (item.code === 'conversion.line-boundaries') return { ...item, code: 'native.line-boundaries',
          message: 'This file has line trust boundaries that are not displayed on the canvas. They are retained on save; canvas-only analysis may omit those crossings. Deleting a page also removes its hidden objects.' };
        return item;
      });
    }
    const ensureCurrent = () => {
      if (version !== preflightVersion.current || baseline !== layoutStateRef.current.workspaceJson) {
        throw new DOMException('The workspace changed during preflight.', 'AbortError');
      }
    };
    ensureCurrent();
    if (!result.success || result.diagnostics.some(item => item.severity !== 'info')) {
      const accepted = await new Promise<boolean>((resolve) => {
        preflightDecision.current = resolve;
        setPreflightReview({ title: recovery ? 'Review recovery import' : result.success ? `Review ${operation}` : `${operation === 'import' ? 'Import' : 'Export'} blocked`, result, operation });
      });
      ensureCurrent();
      if (!accepted || (!result.success && !recovery)) {
        throw new DOMException('Preflight cancelled.', 'AbortError');
      }
    }
    return result;
  }, [engine, finishPreflight]);

  const serializeModel = useCallback(
    async (formatId: string): Promise<Blob> => {
      const baseline = layoutStateRef.current.workspaceJson;
      if (host?.readNative) {
        const source = await host.readNative();
        if (baseline !== layoutStateRef.current.workspaceJson) throw new DOMException('The model changed before export completed.', 'AbortError');
        if (formatId === 'tm7') return new Blob([new Uint8Array(source)], { type: 'application/xml' });
        await checkDocument(source, 'tm7', formatId, 'export');
      }
      if (nativeSource && formatId === 'tm7') {
        const blob = nativeSource.saved?.model === currentJson
          ? new Blob([fromBase64(nativeSource.saved.contentBase64)], { type: 'application/xml' })
          : await engine.saveTm7(fromBase64(nativeSource.contentBase64), currentModel, nativeSource.saved ? fromBase64(nativeSource.saved.contentBase64) : undefined);
        if (baseline !== layoutStateRef.current.workspaceJson) throw new DOMException('The workspace changed before save completed.', 'AbortError');
        return blob;
      }
      if (engine !== offlineEngine) {
        if (nativeSource) await checkDocument(fromBase64(nativeSource.contentBase64), 'tm7', formatId, 'export');
        await checkDocument(new TextEncoder().encode(JSON.stringify(currentModel)), 'tmforge-json', formatId === 'tmforge-json' ? undefined : formatId, 'export');
      }
      const blob = formatId === 'tmforge-json'
        ? new Blob([await engine.write(currentModel)], { type: 'application/json' })
        : await engine.convert(currentModel, formatId);
      if (baseline !== layoutStateRef.current.workspaceJson) {
        throw new DOMException('The workspace changed before export completed.', 'AbortError');
      }
      return blob;
    },
    [engine, currentModel, currentJson, nativeSource, checkDocument, host],
  );

  const finishSave = useCallback(async (key: symbol, blob: Blob, name: string, newHandle?: WritableFileHandle) => {
    const isCurrent = () => documentKey.current === key && nativeSourceRef.current === nativeSource;
    if (!isCurrent()) return false;
    if (nativeSource) {
      const contentBase64 = toBase64(new Uint8Array(await blob.arrayBuffer()));
      if (!isCurrent()) return false;
      setNativeSource({ ...nativeSource, fileName: name, saved: { model: currentJson, contentBase64 } });
    }
    if (newHandle) {
      fileHandleRef.current = newHandle;
      setFileName(name);
    }
    setSavedJson(currentJson);
    return true;
  }, [nativeSource, currentJson]);

  const writeToHandle = useCallback(
    async (handle: WritableFileHandle, formatId: string): Promise<Blob> => {
      const blob = await serializeModel(formatId);
      if (nativeSource && handle === fileHandleRef.current) {
        const disk = toBase64(new Uint8Array(await (await handle.getFile()).arrayBuffer()));
        if (disk !== (nativeSource.saved?.contentBase64 ?? nativeSource.contentBase64)) {
          throw new Error('The TM7 changed on disk after it was opened. Reopen it or export a separate copy; the file was not overwritten.');
        }
      }
      if (nativeSourceRef.current !== nativeSource) throw new DOMException('The native document changed before writing.', 'AbortError');
      const writable = await handle.createWritable();
      await writable.write(blob);
      await writable.close();
      return blob;
    },
    [serializeModel, nativeSource],
  );

  // Save As: pick a new file and write it (Chromium), else download a copy (other browsers).
  const saveAs = useCallback(async (beforeReplacement = false) => {
    const key = documentKey.current;
    const picker = window as unknown as FilePickerWindow;
    const formatId = fileFormatRef.current;
    const suggestedName = fileName ?? suggestedModelName('model', formatId, formats);
    try {
      if (picker.showSaveFilePicker) {
        const handle = await picker.showSaveFilePicker({ suggestedName });
        if (documentKey.current !== key) return false;
        const blob = await writeToHandle(handle, formatId);
        return await finishSave(key, blob, handle.name, handle);
      }
      const blob = await serializeModel(formatId);
      if (documentKey.current !== key) return false;
      downloadBlob(blob, suggestedName);
      if (beforeReplacement) {
        toast('Download started. Check the file before choosing Discard to replace this workspace.', 'info');
        return false;
      }
      return await finishSave(key, blob, suggestedName);
    } catch (err) {
      if (!isAbortError(err)) {
        toast(err instanceof Error ? err.message : 'Could not save the file.', 'error');
      }
      return false;
    }
  }, [fileName, formats, serializeModel, writeToHandle, finishSave]);

  // Save: silently overwrite the file this model was opened from / last saved to; when no file is
  // bound (or the browser lacks the File System Access API) fall back to Save As.
  const saveModel = useCallback(async (beforeReplacement = false) => {
    if (host) {
      try { await host.save(); return true; }
      catch (error) { toast(error instanceof Error ? error.message : 'Could not save the file.', 'error'); return false; }
    }
    const handle = fileHandleRef.current;
    if (!handle) {
      return saveAs(beforeReplacement);
    }
    try {
      const key = documentKey.current;
      const blob = await writeToHandle(handle, fileFormatRef.current);
      return await finishSave(key, blob, handle.name);
    } catch (err) {
      if (!isAbortError(err)) toast(err instanceof Error ? err.message : 'Could not write the file.', 'error');
      return false;
    }
  }, [saveAs, writeToHandle, host, finishSave]);

  // Keep a ref so the global keydown handler always calls the latest saveModel without re-subscribing.
  const latestSave = useRef(saveModel);
  latestSave.current = saveModel;
  const applyThreatDraft = useCallback(() => {
    const apply = threatDraft.current;
    if (!apply) return true;
    const issue = flushSync(apply);
    if (issue) {
      setCompactPanel('canvas');
      setReviewView('list');
      setAnalysisTrail([]);
      setAnalysisPanel('results');
      toast(issue.message, 'error');
      requestAnimationFrame(() => issue.target?.focus());
    }
    return !issue;
  }, []);
  const saveDocument = useCallback(() => { if (applyThreatDraft()) void latestSave.current(); }, [applyThreatDraft]);
  const outputSnapshot = useCallback(() => applyThreatDraft() ? liveDraft.current : null, [applyThreatDraft]);

  // ---- clipboard: copy / paste / duplicate the selected nodes and the flows between them ----
  const clipboardRef = useRef<Clipboard | null>(null);

  const copySelection = useCallback(() => {
    const selected = selectedSubgraph(nodes, edges);
    if (selected.nodes.length || edges.some(edge => edge.selected)) clipboardRef.current = selected;
  }, [nodes, edges]);

  // Drops a freshly-cloned graph onto the canvas: existing elements are deselected and the clones
  // become the selection, so the copy is ready to nudge and a repeat paste offsets from this one.
  const placeClone = useCallback(
    (clone: Clipboard) => {
      if (clone.nodes.length === 0 && clone.edges.length === 0) {
        return;
      }
      takeSnapshot();
      setNodes((nds) => [...nds.map((n) => (n.selected ? { ...n, selected: false } : n)), ...clone.nodes]);
      setEdges((eds) => [...eds.map((e) => (e.selected ? { ...e, selected: false } : e)), ...clone.edges]);
      setSelection({ nodes: clone.nodes.map((n) => n.id), edges: clone.edges.map((e) => e.id) });
    },
    [setNodes, setEdges, takeSnapshot],
  );

  const pasteClipboard = useCallback(() => {
    const clip = clipboardRef.current;
    if (clip) {
      placeClone(cloneGraph(clip.nodes, clip.edges, PASTE_OFFSET));
    }
  }, [placeClone]);

  const duplicateSelection = useCallback(() => {
    const selected = selectedSubgraph(nodes, edges);
    placeClone(cloneGraph(selected.nodes, selected.edges, PASTE_OFFSET));
  }, [nodes, edges, placeClone]);

  // Latest clipboard actions for the global keydown handler, so it never re-subscribes on every edit.
  const clipboardActionsRef = useRef({ copy: copySelection, paste: pasteClipboard, duplicate: duplicateSelection });
  clipboardActionsRef.current = { copy: copySelection, paste: pasteClipboard, duplicate: duplicateSelection };

  // Same, for walking the outline's flow order — assigned once the outline has been built below.
  const stepFlowRef = useRef<(delta: number) => void>(() => {});

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (reviewActiveRef.current) {
        return;
      }
      // Cmd/Ctrl+S saves — even while typing in a field — and never opens the browser's save dialog.
      if ((event.metaKey || event.ctrlKey) && (event.key === 's' || event.key === 'S')) {
        event.preventDefault();
        saveDocument();
        return;
      }
      const target = event.target as HTMLElement | null;
      const tag = target?.tagName;
      const ruleHistory = (event.metaKey || event.ctrlKey) && /^[zy]$/i.test(event.key)
        && target instanceof HTMLInputElement && target.matches('.val-settings input[type="checkbox"]');
      if (!ruleHistory && (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target?.isContentEditable)) {
        return;
      }
      // Alt+Arrow steps through the flows in the outline's order, for reviewing one flow at a time.
      if (event.altKey && (event.key === 'ArrowDown' || event.key === 'ArrowRight')) {
        event.preventDefault();
        stepFlowRef.current(1);
        return;
      }
      if (event.altKey && (event.key === 'ArrowUp' || event.key === 'ArrowLeft')) {
        event.preventDefault();
        stepFlowRef.current(-1);
        return;
      }
      if (!(event.metaKey || event.ctrlKey)) {
        return;
      }
      if (event.key === 'z' || event.key === 'Z') {
        event.preventDefault();
        if (event.shiftKey) {
          redo();
        } else {
          undo();
        }
      } else if (event.key === 'y') {
        event.preventDefault();
        redo();
      } else if (event.key === 'c' || event.key === 'C') {
        clipboardActionsRef.current.copy();
      } else if (event.key === 'v' || event.key === 'V') {
        event.preventDefault();
        if (!explore) clipboardActionsRef.current.paste();
      } else if (event.key === 'd' || event.key === 'D') {
        event.preventDefault();
        if (!explore) clipboardActionsRef.current.duplicate();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [undo, redo, saveDocument, explore]);

  const onConnect = useCallback(
    (connection: Connection) => {
      takeSnapshot();
      setEdges((current) => connectFlow(current, connection));
    },
    [setEdges, takeSnapshot],
  );

  // Drag either end of an existing flow onto a different node or port to re-pin it, instead of
  // deleting the connection and drawing a new one.
  const onReconnect = useCallback(
    (oldEdge: DfdEdge, newConnection: Connection) => {
      takeSnapshot();
      setEdges((current) => connectFlow(current, newConnection, oldEdge));
    },
    [setEdges, takeSnapshot],
  );

  const onEdgesChange = useCallback(
    (changes: EdgeChange<DfdEdge>[]) => {
      setEdges((current) => applyCanvasEdgeChanges(changes, current));
    },
    [setEdges],
  );

  // Show/hide a whole stencil pack in the palette (persisted).
  const togglePack = useCallback((packId: string) => {
    setDisabledPacks((prev) => {
      const next = prev.includes(packId) ? prev.filter((x) => x !== packId) : [...prev, packId];
      persistStringList(PACKS_DISABLED_KEY, next);
      return next;
    });
  }, []);

  // Star/unstar a stencil so it appears in the palette's Favorites row (persisted).
  const toggleFavorite = useCallback((stencilId: string) => {
    setFavoriteIds((prev) => {
      const next = prev.includes(stencilId) ? prev.filter((x) => x !== stencilId) : [stencilId, ...prev];
      persistStringList(FAVORITES_KEY, next);
      return next;
    });
  }, []);

  // Enable/disable a whole rule pack for this model. The selection travels with the model (saved in
  // the file and sent on analyze), so it is model state, not a persisted UI preference.
  const toggleRulePack = useCallback((packId: string) => {
    takeSnapshot();
    setDisabledRulePacks((prev) =>
      prev.includes(packId) ? prev.filter((x) => x !== packId) : [...prev, packId],
    );
  }, [takeSnapshot]);

  // Enable/disable a single rule for this model.
  const toggleRule = useCallback((ruleId: string) => {
    takeSnapshot();
    setDisabledRuleIds((prev) =>
      prev.includes(ruleId) ? prev.filter((x) => x !== ruleId) : [...prev, ruleId],
    );
  }, [takeSnapshot]);

  // Load a custom rule pack (.tmrules.json) into the engine. The pack content never becomes model
  // data; what the model records is the pack's identity and content fingerprint, so a later analysis
  // that runs without it (or with different content) reports the mismatch instead of looking clean.
  const changeRuleFile = useCallback(
    async (file?: File) => {
      const request = ++ruleRequest.current;
      const key = documentKey.current;
      const review = reviewVersionRef.current;
      const isCurrent = () => request === ruleRequest.current && key === documentKey.current
        && review === reviewVersionRef.current && engine === latestAnalysisInput.current.engine;
      try {
        const sources = file ? [{ name: file.name, json: await file.text() }] : [];
        const write = ruleWrites.current.then(async () => {
          if (!isCurrent()) return;
          const bundle = await engine.setRules(sources);
          if (!isCurrent() || bundle.diagnostics.length || (file && !bundle.rulePacks.length)) {
            await engine.setRules(acceptedRuleSources.current.get(engine) ?? []);
            if (isCurrent()) throw new Error(bundle.diagnostics.join('\n') || 'No rule pack loaded. The previous selection was retained.');
            return;
          }
          acceptedRuleSources.current.set(engine, sources);
          setRuleBundle(bundle);
          setExpectedPacks(bundle.rulePacks.map(pack => ({ id: pack.id, fingerprint: pack.fingerprint })));
          setRuleCatalogToken(token => token + 1);
          if (file) {
            const count = bundle.rulePacks.reduce((total, pack) => total + pack.ruleCount, 0);
            toast(`Loaded ${bundle.rulePacks.length} rule pack(s), ${count} rule(s).`, 'success');
          }
        });
        ruleWrites.current = write.catch(() => undefined);
        await write;
      } catch (err) {
        if (isCurrent()) toast(err instanceof Error ? err.message : String(err), 'error');
      }
    },
    [engine],
  );

  // Remember the last few stencils the user placed, so the palette can surface them.
  const recordRecentStencil = useCallback((stencilId: string) => {
    setRecentStencilIds((prev) => {
      const next = [stencilId, ...prev.filter((x) => x !== stencilId)].slice(0, RECENTS_MAX);
      try {
        window.localStorage.setItem(RECENTS_KEY, JSON.stringify(next));
      } catch {
        /* storage unavailable */
      }
      return next;
    });
  }, []);

  const addNode = useCallback(
    (stencil: StencilInfo, position: XYPosition, nameOnPlacement = false) => {
      const id = crypto.randomUUID();
      const base = stencil.base;
      // Only specialized stencils (id differs from the primitive) carry a StencilType identity.
      const stencilType = stencil.id === base ? undefined : stencil.id;
      const data = { label: stencil.label, stencilType, properties: { ...stencil.defaults } };
      const size = DEFAULT_NODE_SIZE[base];
      const node: DfdNode = {
        id,
        type: base,
        position,
        data,
        style: { width: size.width, height: size.height },
        zIndex: base === 'boundary' ? 0 : 1,
      };
      takeSnapshot();
      if (nameOnPlacement) {
        node.selected = true;
        placementToFrame.current = id;
        setNodes(current => [...current.map(item => item.selected ? { ...item, selected: false } : item), node]);
        setEdges(current => current.map(item => item.selected ? { ...item, selected: false } : item));
        setSelection({ nodes: [id], edges: [] });
        setPlacedNameId(id);
        setCompactPanel('inspector');
      } else {
        setNodes(current => current.concat(node));
      }
      recordRecentStencil(stencil.id);
    },
    [setNodes, setEdges, takeSnapshot, recordRecentStencil],
  );

  const placeStencil = (stencil: StencilInfo) => {
    if (projection) changeDetail(atLevel('Components'));
    const pane = canvasPane.current?.getBoundingClientRect();
    if (!pane) return;
    const center = screenToFlowPosition({ x: pane.left + pane.width / 2, y: pane.top + pane.height / 2 });
    const size = DEFAULT_NODE_SIZE[stencil.base];
    const zoom = getViewport().zoom;
    const snap = (value: number) => Math.round(value / GRID_SIZE) * GRID_SIZE;
    const slots = [[0, 0], [1, 0], [-1, 0], [0, 1], [0, -1], [1, 1], [-1, 1], [1, -1], [-1, -1]].map(([column, row]) => ({
      x: snap(center.x - size.width / 2 + column * (size.width + GRID_SIZE)),
      y: snap(center.y - size.height / 2 + row * (size.height + GRID_SIZE)),
    }));
    const occupied = nodes.filter(node => stencil.base === 'boundary' || node.type !== 'boundary').map(rectOf);
    const free = slots.find(({ x, y }) => x >= center.x - pane.width / (2 * zoom) && x + size.width <= center.x + pane.width / (2 * zoom)
      && y >= center.y - pane.height / (2 * zoom) && y + size.height <= center.y + pane.height / (2 * zoom)
      && !occupied.some(box => x < box.x + box.w && x + size.width > box.x && y < box.y + box.h && y + size.height > box.y));
    addNode(stencil, free ?? slots[0], true);
  };

  const onDragOver = useCallback((event: ReactDragEvent) => {
    event.preventDefault();
    event.dataTransfer.dropEffect = 'move';
  }, []);

  const onDrop = useCallback(
    (event: ReactDragEvent) => {
      event.preventDefault();
      const stencilId = event.dataTransfer.getData('application/tmforge-stencil');
      const stencil = stencilById.get(stencilId);
      if (!stencil) {
        return;
      }
      addNode(stencil, screenToFlowPosition({ x: event.clientX, y: event.clientY }));
    },
    [addNode, screenToFlowPosition, stencilById],
  );

  const carryBoundary = useRef<((position: XYPosition) => void) | null>(null);
  const startNodeDrag: OnNodeDrag<DfdNode> = (_, anchor, moving) => {
    takeSnapshot();
    carryBoundary.current = null;
    if (!moving.some(node => node.type === 'boundary')) return;
    const direct = new Set(moving.map(node => node.id));
    const movingIds = new Set(direct);
    const include = (zone: Zone) => {
      if (movingIds.has(zone.id)) {
        zone.objects.forEach(object => movingIds.add(object.id));
        zone.children.forEach(child => movingIds.add(child.id));
      }
      zone.children.forEach(include);
    };
    zoneTree(outline.groups).forEach(include);
    const carried = new Map(nodes.filter(node => movingIds.has(node.id) && !direct.has(node.id)).map(node => [node.id, node.position]));
    const routes = new Map(edges.filter(edge => edge.data?.waypoints?.length && movingIds.has(edge.source) && movingIds.has(edge.target))
      .map(edge => [edge.id, edge.data!.waypoints!]));
    const origin = nodes.find(node => node.id === anchor.id)!.position;
    carryBoundary.current = position => {
      const translate = (point: XYPosition) => ({ x: point.x + position.x - origin.x, y: point.y + position.y - origin.y });
      if (carried.size) setNodes(current => current.map(node => {
        const start = carried.get(node.id);
        return start ? { ...node, position: translate(start) } : node;
      }));
      if (routes.size) setEdges(current => current.map(edge => {
        const points = routes.get(edge.id);
        return points ? { ...edge, data: { ...edge.data, waypoints: points.map(translate) } } : edge;
      }));
    };
  };

  const onSelectionChange = useCallback(
    ({ nodes: selectedNodes, edges: selectedEdges }: { nodes: DfdNode[]; edges: DfdEdge[] }) => {
      setSelection((prev) => {
        const nextNodes = selectedNodes.map((n) => n.id);
        const nextEdges = selectedEdges.map((e) => e.id);
        // React Flow re-emits the selection on every graph change. Returning the previous object when
        // nothing moved keeps the Inspector from remounting mid-edit (which would drop focus).
        return sameIds(prev.nodes, nextNodes) && sameIds(prev.edges, nextEdges)
          ? prev
          : { nodes: nextNodes, edges: nextEdges };
      });
    },
    [],
  );

  const renameNode = useCallback(
    (id: string, label: string) =>
      setNodes((nds) => nds.map((n) => (n.id === id ? { ...n, data: { ...n.data, label } } : n))),
    [setNodes],
  );

  const renameEdge = useCallback(
    (id: string, label: string) => setEdges((eds) => eds.map((e) => (e.id === id ? { ...e, label } : e))),
    [setEdges],
  );

  // Persist a label's dragged offset (the snapshot is taken by the edge on drag start via beginEdit).
  const setEdgeLabelOffset = useCallback(
    (id: string, offset: { x: number; y: number }) =>
      setEdges((eds) =>
        eds.map((e) =>
          e.id === id ? { ...e, data: { ...e.data, labelOffset: offset, labelOffsetOrigin: undefined } } : e,
        ),
      ),
    [setEdges],
  );

  const setEdgeLabelAnchor = useCallback((id: string, fraction: number | undefined) => {
    const edge = layoutStateRef.current.edges.find(candidate => candidate.id === id);
    if (!edge || edge.data?.labelAnchor === fraction) return;
    takeSnapshot();
    setEdges(current => current.map(candidate => candidate.id === id
      ? { ...candidate, data: { ...candidate.data, labelAnchor: fraction } } : candidate));
  }, [setEdges, takeSnapshot]);

  const setEdgeRoute = useCallback((id: string, offset?: XYPosition, points?: XYPosition[]) => {
    const edge = layoutStateRef.current.edges.find(candidate => candidate.id === id);
    const previous = edge?.data?.waypoints ?? [];
    if (!edge || (edge.data?.bendOffset?.x === offset?.x && edge.data?.bendOffset?.y === offset?.y
      && previous.length === (points?.length ?? 0) && previous.every((point, index) => point.x === points?.[index].x && point.y === points[index].y))) return;
    takeSnapshot();
    setEdges(current => current.map(candidate => candidate.id === id
      ? { ...candidate, data: { ...candidate.data, bendOffset: offset, waypoints: points?.length ? points : undefined } } : candidate));
  }, [setEdges, takeSnapshot]);
  const setEdgeBend = useCallback((id: string, offset?: XYPosition) => setEdgeRoute(id, offset), [setEdgeRoute]);
  const setEdgeWaypoints = useCallback((id: string, points: XYPosition[]) => setEdgeRoute(id, undefined, points), [setEdgeRoute]);
  const addEdgeWaypoint = (id: string) => {
    const edge = edges.find(candidate => candidate.id === id);
    if (!edge) return;
    const source = nodes.find(node => node.id === edge.source), target = nodes.find(node => node.id === edge.target);
    if (!source || !target) return;
    const next = nextRouteWaypoints(edge, rectOf(source), rectOf(target), canvasLanes.get(id));
    if (next.length > (edge.data?.waypoints?.length ?? 0)) setEdgeWaypoints(id, next);
  };

  // The property writers take a set of ids so a bulk edit is one state update under one snapshot.
  // A single selection is just the one-element case, so there is only ever one code path.
  const setEdgeProperty = useCallback(
    (ids: string[], key: string, value: string) => {
      if (ids.length === 0) {
        return;
      }
      const targets = new Set(ids);
      setEdges((eds) =>
        eds.map((e) => {
          if (!targets.has(e.id)) {
            return e;
          }
          const properties = { ...(e.data?.properties ?? {}) };
          if (value) {
            properties[key] = value;
          } else {
            delete properties[key];
          }
          return { ...e, data: { ...e.data, properties } };
        }),
      );
    },
    [setEdges],
  );

  const setNodeProperty = useCallback(
    (ids: string[], key: string, value: string) => {
      if (ids.length === 0) {
        return;
      }
      const targets = new Set(ids);
      setNodes((nds) =>
        nds.map((n) => {
          if (!targets.has(n.id)) {
            return n;
          }
          const properties = { ...(n.data.properties ?? {}) };
          properties[key] = value;
          return { ...n, data: { ...n.data, properties } };
        }),
      );
    },
    [setNodes],
  );

  const removeNodeProperty = useCallback(
    (ids: string[], key: string) => {
      if (ids.length === 0) {
        return;
      }
      const targets = new Set(ids);
      setNodes((nds) =>
        nds.map((n) => {
          if (!targets.has(n.id)) {
            return n;
          }
          const properties = { ...(n.data.properties ?? {}) };
          delete properties[key];
          return { ...n, data: { ...n.data, properties } };
        }),
      );
    },
    [setNodes],
  );

  const deleteSelected = useCallback(async () => {
    if (selection.nodes.length === 0 && selection.edges.length === 0) {
      return;
    }
    const next = deleteFromGraph(nodes, edges, selection.nodes, selection.edges);
    const keptEdges = new Set(next.edges.map(edge => edge.id));
    const removedIds = [...selection.nodes, ...edges.filter(edge => !keptEdges.has(edge.id)).map(edge => edge.id)];
    if (!await prepareDeletion(removedIds)) return;
    setNodes(next.nodes);
    setEdges(next.edges);
    setSelection({ nodes: [], edges: [] });
    deletionPendingRef.current = false;
  }, [selection, nodes, edges, setNodes, setEdges, prepareDeletion]);

  // React Flow fires onNodesDelete AND onEdgesDelete for a single deletion (removing an element takes
  // its flows with it), so snapshotting in both would cost two undos for one Backspace. onBeforeDelete
  // fires exactly once, before anything is removed, with the connected flows already resolved.
  const beforeDelete = useCallback(
    ({ nodes: doomedNodes, edges: doomedEdges }: { nodes: DfdNode[]; edges: DfdEdge[] }) => {
      if (doomedNodes.length > 0 || doomedEdges.length > 0) {
        return prepareDeletion([...doomedNodes.map(node => node.id), ...doomedEdges.map(edge => edge.id)]);
      }
      return Promise.resolve(true);
    },
    [prepareDeletion],
  );

  const clearFlags = useCallback(() => {
    const hadHighlights = flaggedIdsRef.current.size > 0;
    flaggedIdsRef.current = new Set();
    if (!hadHighlights) {
      return;
    }
    setNodes((nds) => nds.map((n) => (n.className ? { ...n, className: undefined } : n)));
    setEdges((eds) => eds.map((e) => (e.className ? { ...e, className: undefined } : e)));
  }, [setNodes, setEdges]);

  // Analyze the model: one request, one rule-set evaluation. The engine returns the STRIDE threat
  // register and the model-hygiene findings projected from the same detection pass, so they share one
  // panel: the register leads, non-threat findings trail. The register carries the model's acceptance
  // triage, so accepted risks come back Accepted.
  const runAnalyze = useCallback(async (revealResults = false) => {
    const request = ++analysisRequestRef.current;
    const panelChoice = analysisPanelChoice.current;
    const key = documentKey.current;
    const review = reviewVersionRef.current;
    const isCurrent = () => request === analysisRequestRef.current && key === documentKey.current && analysisInput === latestAnalysisInput.current && review === reviewVersionRef.current;
    const initialHighlights = flaggedIdsRef.current;
    setAnalysisAnnouncement('');
    setPendingAnalysis(request);
    let analysis: Awaited<ReturnType<typeof analyzeModel>>;
    try {
      if (engine instanceof WasmEngineClient && engine.runsOnMainThread && document.visibilityState === 'visible') {
        await new Promise<void>(resolve => {
          const frame = requestAnimationFrame(() => { clearTimeout(fallback); window.setTimeout(resolve, 0); });
          const fallback = window.setTimeout(() => { cancelAnimationFrame(frame); resolve(); }, 100);
        });
        if (!isCurrent()) return;
      }
      analysis = await analyzeModel(engine, currentModel);
    } catch (err) {
      if (isCurrent()) toast(err instanceof Error ? err.message : 'Analysis failed.', 'error');
      return;
    } finally {
      setPendingAnalysis(active => active === request ? undefined : active);
    }
    if (!isCurrent()) return;
    const failure = analysis.otherFindings.find(finding => finding.id === 'engine-error')?.message
      ?? analysis.threats.find(threat => threat.id === 'engine-error')?.title;
    if (failure) { toast(failure, 'error'); return; }
    setThreats(analysis.threats);
    setFindings(analysis.otherFindings);
    setRuleBundle(analysis.ruleBundle);
    setAnalysisBasis({ ...analysisInput });
    if (revealResults && panelChoice === analysisPanelChoice.current) {
      setReviewView('list');
      setAnalysisTrail([]);
      setAnalysisPanel('results');
    }
    const threatCount = analysis.threats.length;
    const findingCount = analysis.otherFindings.length;
    setAnalysisAnnouncement(`Analysis complete: ${threatCount} ${threatCount === 1 ? 'threat' : 'threats'}, ${findingCount} other ${findingCount === 1 ? 'finding' : 'findings'}.`);
    if (initialHighlights !== flaggedIdsRef.current) return;
    flaggedIdsRef.current = analysis.flaggedIds;
    const applied = applyFlags(layoutStateRef.current.nodes, layoutStateRef.current.edges, analysis.flaggedIds);
    setNodes(applied.nodes);
    setEdges(applied.edges);
  }, [engine, currentModel, analysisInput, setNodes, setEdges]);

  // When an analysis is already on screen, changing the rule selection re-runs it so the results
  // reflect the new choice immediately. A ref holds the latest runAnalyze to avoid a dependency loop.
  const runAnalyzeRef = useRef(runAnalyze);
  runAnalyzeRef.current = runAnalyze;
  const ruleSelection = JSON.stringify([disabledRulePacks, disabledRuleIds, ruleCatalogToken]);
  const previousRuleSelection = useRef(ruleSelection);
  useEffect(() => {
    const changed = ruleSelection !== previousRuleSelection.current;
    previousRuleSelection.current = ruleSelection;
    if (changed && analysisBasis) void runAnalyzeRef.current();
  }, [ruleSelection, analysisBasis]);

  // Apply an author edit (state / priority / mitigation / description / justification) to a threat:
  // record it on the model's overlay (so it persists and round-trips) and reflect it in the panel.
  const editThreat = useCallback((threat: Threat, edit: ThreatEdit) => {
    takeSnapshot();
    setThreatTriage((prev) => {
      const existing = prev.find((t) => t.id === threat.id);
      const base: ThreatTriage = existing ?? {
        id: threat.id,
        state: 'Open',
        ...(threat.manual
          ? { manual: true, category: threat.category, title: threat.title, elementIds: threat.elementIds }
          : {}),
      };
      const next: ThreatTriage = { ...base, state: edit.state };
      if (edit.justification !== undefined) {
        next.justification = edit.justification;
      }
      if (edit.priority !== undefined) {
        next.priority = edit.priority;
      }
      if (edit.description !== undefined) {
        next.description = edit.description;
      }
      if (edit.mitigation !== undefined) {
        next.mitigation = edit.mitigation;
      }
      if (edit.title !== undefined) {
        // An empty title clears the override, so the engine falls back to the rule's wording.
        next.title = edit.title === '' ? undefined : edit.title;
      }
      if (edit.category !== undefined) {
        next.category = edit.category;
      }
      return [...prev.filter((t) => t.id !== threat.id), next];
    });
    setThreats((prev) =>
      prev.map((t) =>
        t.id === threat.id
          ? {
              ...t,
              state: edit.state,
              justification: edit.justification ?? t.justification,
              priority: edit.priority ?? t.priority,
              description: edit.description ?? t.description,
              mitigation: edit.mitigation ?? t.mitigation,
              title: edit.title === undefined || edit.title === '' ? t.title : edit.title,
              category: edit.category ?? t.category,
            }
          : t,
      ),
    );
  }, [takeSnapshot]);

  // Delete a manually-authored threat from the overlay and the panel.
  const deleteThreat = useCallback((threat: Threat) => {
    takeSnapshot();
    setThreatTriage((prev) => prev.filter((t) => t.id !== threat.id));
    setThreats((prev) => prev.filter((t) => t.id !== threat.id));
  }, [takeSnapshot]);

  // The name of the page a threat's elements live on, when that is not the page in view (for a badge).
  const offPageLabel = useCallback(
    (elementIds: string[]): string | undefined => {
      const pageId = elementIds.map((id) => elementPageIndex.get(id)).find(Boolean);
      if (!pageId || pageId === activePageId) {
        return undefined;
      }
      return pages.find((p) => p.id === pageId)?.name;
    },
    [elementPageIndex, activePageId, pages],
  );

  const workflowTrigger = useRef<HTMLButtonElement>(null);
  const focusNavigator = (panel: 'outline' | 'workflows') => {
    const trigger = panel === 'outline' ? outlineTrigger : workflowTrigger;
    if (trigger.current) {
      trigger.current.focus({ preventScroll: true });
    } else {
      selectAnalysisPanel(null);
      requestAnimationFrame(() => trigger.current?.focus({ preventScroll: true }));
    }
  };
  useLayoutEffect(() => {
    if (workflows.ledger) {
      setCompactPanel('canvas');
      focusNavigator('workflows');
    }
  }, [workflows.ledger]);

  // The elements and flows a manual threat can be scoped to (reuses the canvas search index).
  const scopeOptions = useMemo<ThreatScopeOption[]>(
    () => searchItems.map((item) => ({ ...item, label: `${item.name} · ${item.kind} · ${item.pageName}` })),
    [searchItems],
  );

  // Author a new manual threat: mint a stable manual id, record it on the overlay (so it persists and
  // round-trips), and show it in the panel immediately.
  const addThreat = useCallback(
    (draft: NewThreatDraft) => {
      takeSnapshot();
      const id = `manual:${crypto.randomUUID()}`;
      const elementIds = draft.scopeId ? [draft.scopeId] : [];
      const scope = scopeOptions.find((option) => option.id === draft.scopeId);
      const interaction = draft.scopeId ? scope?.label ?? draft.scopeId : 'Model-wide';
      const entry: ThreatTriage = {
        id,
        state: 'Open',
        manual: true,
        category: draft.category,
        title: draft.title,
        elementIds,
      };
      if (draft.priority) {
        entry.priority = draft.priority;
      }
      if (draft.description) {
        entry.description = draft.description;
      }
      if (draft.mitigation) {
        entry.mitigation = draft.mitigation;
      }
      setThreatTriage((prev) => [...prev, entry]);
      setThreats((prev) => [
        ...prev,
        {
          id,
          ruleId: '',
          category: draft.category,
          title: draft.title,
          mitigation: draft.mitigation,
          description: draft.description,
          severity: 'warning',
          priority: draft.priority ?? 'Medium',
          references: [],
          elementIds,
          interaction,
          state: 'Open',
          manual: true,
        },
      ]);
    },
    [scopeOptions, takeSnapshot],
  );

  const subjectFrame = useRef<{ pageId: string; ids: string[]; padding: number } | null>(null);
  const previousPane = useRef<DOMRect | null>(null);
  const previousPortrait = useRef(portrait);
  const refitDetail = useRef(false);
  const beforePreview = useRef<{ key: symbol; page: string; detail: Detail; viewport: ReturnType<typeof getViewport> } | null>(null);
  const followStep = player.follow ? player.current : undefined;
  useLayoutEffect(() => {
    const frame = reach ? { pageId: activePageId, ids: [...reach.distance.keys()], padding: 0.2 } : subjectFrame.current;
    subjectFrame.current = null;
    const changedOrientation = previousPortrait.current !== portrait;
    previousPortrait.current = portrait;
    const canvas = canvasPane.current;
    if (!canvas) return;
    const pane = canvas.getBoundingClientRect();
    if (!pane.width || !pane.height) return;
    const previous = previousPane.current;
    previousPane.current = pane;
    const refit = refitDetail.current || (changedOrientation && Boolean(projection))
      || Boolean(beforePreview.current && beforePreview.current.detail !== diagram.detail);
    refitDetail.current = false;
    if (walking || reach) beforePreview.current ??= { key: reviewDocumentKey, page: activePageId, detail: diagram.detail, viewport: getViewport() };
    if (walking && !frame) {
      const bounds = routeBounds(canvasNodes, visibleEdges, followStep ? [followStep] : player.route, projection?.directions);
      if (bounds) {
        const controls = canvas.querySelector('.react-flow__controls')?.getBoundingClientRect();
        void setViewport(visibleSubjectViewport(bounds, pane, controls ? [controls] : [], followStep ? 0.42 : 0.18, REVIEW_MIN_ZOOM),
          { duration: followStep && !player.reduced ? 280 : 0 });
      }
      return;
    }
    const restore = beforePreview.current;
    if (!reach) beforePreview.current = null;
    if (restore && !frame && !refit && restore.key === reviewDocumentKey && restore.page === activePageId) {
      void setViewport(restore.viewport);
      return;
    }
    if (!frame || frame.pageId !== activePageId) {
      if (refit && canvasNodes.length) {
        const bounds = boundsOfNodes(canvasNodes.map(node => {
          const { w: width, h: height } = rectOf(node);
          return { ...node, width, height };
        }));
        void setViewport(getViewportForBounds(bounds, pane.width, pane.height, 0.2, PAGE_FIT.maxZoom, PAGE_FIT.padding));
        return;
      }
      if (!previous || (previous.width === pane.width && previous.height === pane.height)) return;
      const bounds = getNodesBounds(canvasNodes);
      if (!bounds.width || !bounds.height) return;
      const fit = (area: DOMRect) => getViewportForBounds(bounds, area.width, area.height, 0.2, PAGE_FIT.maxZoom, PAGE_FIT.padding);
      const before = fit(previous);
      const view = getViewport();
      if (Math.abs(view.zoom - before.zoom) < 0.01 && Math.abs(view.x - before.x) < 2 && Math.abs(view.y - before.y) < 2) {
        void setViewport(fit(pane));
      }
      return;
    }
    const overlays = [...canvas.querySelectorAll('.react-flow__controls, .react-flow__minimap')]
      .map(element => element.getBoundingClientRect()).filter(rect => rect.width && rect.height);
    const ids = new Set(frame.ids);
    const framed = canvasNodes.filter(node => ids.has(node.id));
    if (!framed.length) return;
    const bounds = boundsOfNodes(framed.map(node => {
      const { w: width, h: height } = rectOf(node);
      return { ...node, width, height };
    }));
    void setViewport(visibleSubjectViewport(bounds, pane, overlays, frame.padding, reach ? REVIEW_MIN_ZOOM : 0.2), { duration: reach ? 0 : 400 });
  }, [selection, activePageId, setViewport, getViewport, getNodesBounds, canvasWidth, canvasHeight, diagram.detail,
    walking, player.endpoints, followStep, player.reduced, focusedPath, explore]);

  const focusOnCanvas = useCallback(
    (id: string, pageId: string, relatedIds: readonly string[] = []) => {
      const page = allPages.find(candidate => candidate.id === pageId);
      if (!page) return;
      player.stop();
      const edge = page.edges.find(candidate => candidate.id === id);
      const highlight = highlightForFocus(id, edge);
      for (const related of relatedIds) highlight.add(related);
      for (const related of page.edges) {
        if (highlight.has(related.id)) { highlight.add(related.source); highlight.add(related.target); }
      }
      flaggedIdsRef.current = highlight;
      if (pageId !== activePageId) switchPage(pageId, false);
      setNodes(current => current.map(node => ({ ...node, selected: !edge && node.id === id, className: highlight.has(node.id) ? 'flagged' : undefined })));
      setEdges(current => current.map(item => ({ ...item, selected: item.id === edge?.id, className: highlight.has(item.id) ? 'flagged' : undefined })));
      setSelection(edge ? { nodes: [], edges: [id] } : { nodes: [id], edges: [] });
      const framed = page.nodes.filter(node => edge ? node.id === edge.source || node.id === edge.target : highlight.has(node.id));
      if (framed.length) {
        if (relatedIds.length) setCompactPanel('canvas');
        subjectFrame.current = { pageId, ids: framed.map(node => node.id), padding: relatedIds.length ? 0.15 : edge ? 0.5 : 0.6 };
      }
    },
    [allPages, activePageId, switchPage, setNodes, setEdges],
  );

  const jumpToElements = useCallback((ids: string[]) => {
    const subjects = ids.flatMap(id => scopeOptions.find(option => option.id === id) ?? []);
    const subject = subjects.find(option => option.kind === 'flow') ?? subjects[0];
    if (subject) {
      setReviewView('diagram');
      focusOnCanvas(subject.id, subject.pageId, ids);
      requestAnimationFrame(() => reviewInspect.current?.focus({ preventScroll: true }));
      return;
    }
    const highlight = new Set<string>();
    flaggedIdsRef.current = highlight;
    const page = allPages.find(candidate => ids.includes(candidate.id));
    if (page && page.id !== activePageId) switchPage(page.id);
    else {
      setNodes(current => applyFlags(current, [], highlight).nodes);
      setEdges(current => applyFlags([], current, highlight).edges);
    }
  }, [scopeOptions, focusOnCanvas, allPages, activePageId, switchPage, setNodes, setEdges]);

  // Jump to a searched element: switch to its page if needed, select it, and frame it in view.
  const jumpToSearchItem = useCallback(
    (item: SearchItem) => focusOnCanvas(item.id, item.pageId),
    [focusOnCanvas],
  );

  const clearDiagramFocus = () => {
    clearFlags();
    setNodes(current => current.map(node => node.selected ? { ...node, selected: false } : node));
    setEdges(current => current.map(edge => edge.selected ? { ...edge, selected: false } : edge));
    setSelection({ nodes: [], edges: [] });
    subjectFrame.current = null;
  };
  const changeDetail = (next: Detail, reset = false) => {
    if (reset) player.stop();
    if (reset || (!selection.edges.length && !reach)) clearDiagramFocus();
    refitDetail.current = true;
    diagram.change(next);
  };
  const selectDetail = (id: string) => {
    diagram.inspect(undefined);
    focusOnCanvas(id, activePageId);
  };

  const outlineFlows = useMemo(
    () => (outlineCrossingOnly ? outline.flows.filter((flow) => flow.crossings.length > 0) : outline.flows),
    [outline, outlineCrossingOnly],
  );

  const chooseOutlineOrder = useCallback((order: OutlineOrder) => {
    setOutlineOrder(order);
    try {
      window.localStorage.setItem(OUTLINE_ORDER_KEY, order);
    } catch {
      /* storage unavailable */
    }
  }, []);

  // Walks the listed flows one at a time, wrapping at either end, so a review can be worked through
  // in order. Stepping from nothing selected starts at the first flow (or the last, going backwards).
  const stepFlow = useCallback(
    (delta: number) => {
      if (outlineFlows.length === 0) {
        return;
      }
      const current = outlineFlows.findIndex((flow) => flow.id === selection.edges[0]);
      const next = current < 0 ? (delta > 0 ? 0 : outlineFlows.length - 1) : (current + delta + outlineFlows.length) % outlineFlows.length;
      focusOnCanvas(outlineFlows[next].id, activePageId);
    },
    [outlineFlows, selection.edges, focusOnCanvas, activePageId],
  );
  stepFlowRef.current = stepFlow;

  const exportAs = useCallback(
    async (formatId: string) => {
      const format = formats.find((f) => f.id === formatId);
      try {
        const blob = await serializeModel(formatId);
        const name = `model${format?.extensions[0] ?? ''}`;
        if (host) await host.download(blob, name);
        else downloadBlob(blob, name);
      } catch (err) {
        if (!isAbortError(err)) toast(err instanceof Error ? err.message : String(err), 'error');
      }
    },
    [serializeModel, formats, host],
  );

  // Download a report from the engine. The threat-model report and the diagram describe the model;
  // the findings artifacts are the analysis evidence a pipeline gates on, and they run against the
  // same effective rules and disabled selections the Analyze button used. The offline client rejects
  // with a hint to start the engine, which surfaces as a toast — the seam Export/Analyze already use.
  async function downloadWorkflowCopy(guide: NonNullable<TmForgeModel['workflowGuide']>) {
    const key = documentKey.current, baseline = liveDraft.current.json;
    try {
      if (hasThreatDraft) throw new Error('Apply the pending threat edit before downloading a guided copy.');
      const bytes = new Uint8Array(await (await serializeModel('tm7')).arrayBuffer());
      const native = await engine.readFile(bytes, 'tm7');
      const copy = await engine.saveTm7(bytes, { ...native, workflowGuide: guide });
      const reopened = await engine.readFile(new Uint8Array(await copy.arrayBuffer()), 'tm7');
      const actual = reopened.workflowGuide && compactWorkflowGuide(resolveEmbeddedPaths(reopened.workflowGuide, buildReviewIndex(pagesFromModel(reopened)).flows));
      if (JSON.stringify(actual) !== JSON.stringify(guide)) throw new Error('The engine did not preserve the workflow guide. No copy was downloaded.');
      if (documentKey.current !== key || liveDraft.current.json !== baseline) throw new Error('The model changed during export. Retry the guided copy.');
      const name = `${(host?.fileName ?? fileName ?? 'model').replace(/(?:\.tm7|\.tmforge\.json|\.json)$/i, '')}.workflows.tm7`;
      if (host) await host.download(copy, name); else downloadBlob(copy, name);
    } catch (error) { if (!isAbortError(error)) toast(error instanceof Error ? error.message : String(error), 'error'); }
  }

  const downloadReport = useCallback(
    async (reportId: string) => {
      try {
        const spec = REPORT_DOWNLOADS[reportId];
        if (!spec) {
          return;
        }
        const snapshot = outputSnapshot();
        if (!snapshot) return;
        const blob = spec.analysis
          ? await engine.analysisReport(snapshot.model, spec.format as AnalysisReportFormat)
          : await engine.report(snapshot.model, spec.format as 'html' | 'svg');
        if (host) await host.download(blob, spec.fileName);
        else downloadBlob(blob, spec.fileName);
      } catch (err) {
        toast(err instanceof Error ? err.message : String(err), 'error');
      }
    },
    [engine, outputSnapshot, host],
  );

  const loadModel = useCallback(
    (model: TmForgeModel, source?: NativeSource, retainResults = false) => {
      setCompactPanel('canvas');
      setRailOverride(null);
      documentKey.current = Symbol();
      if (!host && assistant) setCopilotSessionId(crypto.randomUUID());
      setReplacement(null);
      setClearRecovery(undefined);
      setNativeSource(source);
      fileHandleRef.current = null;
      fileFormatRef.current = source ? 'tm7' : 'tmforge-json';
      const nextPages = pagesFromModel(model);
      const nextPacks = model.analysis?.disabledPacks ?? [];
      const nextRuleIds = model.analysis?.disabledRuleIds ?? [];
      const nextExpected = model.analysis?.expectedPacks ?? [];
      const first = (host ? nextPages.find(page => page.id === activePageId) : undefined) ?? nextPages[0];
      setPages(nextPages);
      setActivePageId(first.id);
      setNodes(first.nodes);
      setEdges(first.edges);
      setDisabledRulePacks(nextPacks);
      setDisabledRuleIds(nextRuleIds);
      setExpectedPacks(nextExpected);
      analysisRequestRef.current++;
      setPendingAnalysis(undefined);
      if (!retainResults) {
        setFindings([]);
        setThreats([]);
        setAnalysisBasis(undefined);
        setAnalysisPanel(null);
        setAnalysisTrail([]);
        analysisScroll.current = { rules: 0, results: 0 };
        setRulesVisited(false);
      }
      setThreatTriage(model.threats ?? []);
      setMetadata(model.metadata);
      setNotes(model.notes);
      setWorkflowGuide(model.workflowGuide);
      flaggedIdsRef.current = new Set();
      setSelection({ nodes: [], edges: [] });
      reset();
      // A freshly loaded model is the new saved baseline, so it does not read as dirty.
      setSavedJson(
        JSON.stringify(modelFromPages(nextPages, buildAnalysis(nextPacks, nextRuleIds, nextExpected), model.threats, model.metadata, model.notes, model.workflowGuide)),
      );
      if (!host) window.setTimeout(() => fitView({ ...PAGE_FIT, duration: 300 }), 0);
    },
    [setNodes, setEdges, fitView, reset, host, assistant, activePageId],
  );

  const interruptEditorWork = useCallback(() => {
    reviewVersionRef.current += 1;
    preflightVersion.current += 1;
    finishPreflight(false);
    layoutRequestRef.current += 1;
    layoutPendingRef.current = false;
    setTidying(false);
  }, [finishPreflight]);

  const receivedModel = useRef(host?.model);
  const exploreWebshop = async () => {
    const version = reviewVersionRef.current;
    const key = documentKey.current;
    setLoadingExample(true);
    try {
      const example = await webshopReview(engine);
      if (version !== reviewVersionRef.current || key !== documentKey.current || reviewActiveRef.current) return;
      interruptEditorWork();
      setCompareSnapshot({ model: example.proposed, name: 'Webshop proposal', example });
    } catch (error) {
      toast(error instanceof Error ? error.message : 'Could not open the webshop review.', 'error');
    } finally {
      setLoadingExample(false);
    }
  };

  useEffect(() => {
    if (!host || receivedModel.current === host.model) return;
    receivedModel.current = host.model;
    interruptEditorWork();
    setCompareSnapshot(null);
    setShowMerge(false);
    publishedModel.current = modelFromPages(pagesFromModel(host.model), host.model.analysis, host.model.threats, host.model.metadata, host.model.notes, host.model.workflowGuide);
    loadModel(host.model, undefined, true);
  }, [host, loadModel, interruptEditorWork]);

  const beginShare = useCallback((request: ShareRequest) => {
    interruptEditorWork();
    shareBaselineRef.current = layoutStateRef.current.workspaceJson;
    setShareRequest(request);
  }, [interruptEditorWork]);

  const exportInteractive = () => {
    const snapshot = outputSnapshot();
    if (!snapshot) return;
    const key = documentKey.current;
    const base = (host?.fileName ?? fileName ?? 'threat-model').split(/[\\/]/).pop()!.replace(/(?:\.tm7|\.tmforge\.json|\.json)$/i, '') || 'threat-model';
    const filename = `${base}.interactive.html`;
    const title = snapshot.model.metadata?.Title || snapshot.model.metadata?.title || base;
    const current = analysisBasis && !analysisStale && snapshot.json === currentJson ? { threats, findings } : undefined;
    beginShare({ mode: 'interactive', filename, pages: allPages.length, paths: workflows.paths.length, workflowError: workflows.error,
      hasNotes: Boolean(snapshot.model.notes?.length), hasEvidence: Boolean(workflows.ledger && !workflows.error),
      analysis: current ? 'current' : engineOnline ? 'available' : 'offline',
      download: async (options, signal) => {
        const checkRevision = () => {
          if (documentKey.current !== key || liveDraft.current.json !== snapshot.json || layoutStateRef.current.ledger !== workflows.ledger
            || latestAnalysisInput.current.engine !== engine || latestAnalysisInput.current.rules !== ruleCatalogToken) {
            throw new Error('The model, workflows or analysis settings changed. Reopen Export to try again.');
          }
        };
        checkRevision();
        let analysis = current;
        if (options.analysis && !analysis) {
          const result = await analyzeModel(engine, snapshot.model);
          const failure = result.otherFindings.find(entry => entry.id === 'engine-error')?.message ?? result.threats.find(entry => entry.id === 'engine-error')?.title;
          if (failure) throw new Error(failure);
          analysis = { threats: result.threats, findings: result.otherFindings };
        }
        if (signal.aborted) return;
        const blob = await interactiveHtml(interactiveSnapshot(snapshot.model, title, activePageId, workflows, options, analysis));
        if (signal.aborted) return;
        checkRevision();
        if (host) await host.download(blob, filename); else downloadBlob(blob, filename);
      } });
  };

  useEffect(() => {
    if (host) return;
    const capture = () => {
      const fragment = window.location.hash;
      if (!fragment.startsWith(SHARE_PREFIX)) return;
      setShareRequest(null);
      setPendingShare(fragment);
      window.history.replaceState(window.history.state, '', window.location.pathname + window.location.search);
    };
    capture();
    window.addEventListener('hashchange', capture);
    return () => window.removeEventListener('hashchange', capture);
  }, [host]);

  useEffect(() => {
    if (!pendingShare || editorBlocked) return;
    beginShare({ mode: 'open', fragment: pendingShare, hasWorkspace: dirty || allPages.length > 1
      || allPages.some(page => page.nodes.length > 0 || page.edges.length > 0)
      || threatTriage.length > 0 || (notes?.length ?? 0) > 0 || metadata !== undefined || currentModel.analysis !== undefined });
    setPendingShare(null);
  }, [pendingShare, editorBlocked, beginShare, dirty, allPages, threatTriage, notes, metadata, currentModel.analysis]);

  const readModelFromBytes = useCallback(
    async (bytes: Uint8Array, formatId: string): Promise<TmForgeModel> => {
      // The native tmforge-json is parsed client-side so the per-model analysis selection is
      // preserved; other formats round-trip through the engine (which projects onto tmforge-json).
      if (formatId === 'tmforge-json') {
        return engine.read(new TextDecoder().decode(bytes));
      }
      return engine.readFile(bytes, formatId);
    },
    [engine],
  );

  // Resolves a picked document to a model, and to how the result may be saved. A file that no
  // registered format claims may still be a declarative authoring manifest — the reviewable source
  // `tmforge apply` builds a model from — so it is materialized through the engine instead of being
  // reported as an unreadable model.
  const readDocument = useCallback(
    async (bytes: Uint8Array, name: string, reviewVersion: number): Promise<OpenedDocument> => {
      const ensureNotSuperseded = () => {
        if (reviewVersion !== reviewVersionRef.current) {
          throw new DOMException('Import cancelled because model review was opened.', 'AbortError');
        }
      };
      ensureNotSuperseded();
      const baseline = layoutStateRef.current.workspaceJson;
      const detected = await engine.detect(bytes).catch(() => null);
      ensureNotSuperseded();
      const preserveNative = detected?.id === 'tm7' && !host;
      const assessment = await checkDocument(bytes, detected?.id, detected?.id === 'tmforge-json' ? undefined : 'tmforge-json', 'import', preserveNative);
      ensureNotSuperseded();
      const version = preflightVersion.current;
      const complete = (opened: OpenedDocument) => {
        ensureNotSuperseded();
        if (baseline !== layoutStateRef.current.workspaceJson || version !== preflightVersion.current) {
          throw new DOMException('The workspace changed while the document was read.', 'AbortError');
        }
        return opened;
      };
      if (!assessment.success && assessment.canRecover) {
        return complete({
          model: await engine.recoverTm7(bytes),
          saveFormat: 'tmforge-json',
          fileName: `${name.replace(/\.tm7$/i, '')}.recovered.tmforge.json`,
          bindable: false,
          recovered: true,
        });
      }
      if (detected) {
        const bindable = detected.canWrite;
        return complete({
          model: await readModelFromBytes(bytes, detected.id),
          saveFormat: bindable ? detected.id : 'tmforge-json',
          fileName: bindable ? name : modelNameForManifest(name),
          bindable,
          nativeSource: preserveNative ? { contentBase64: toBase64(bytes), fileName: name } : undefined,
        });
      }

      const text = new TextDecoder().decode(bytes);
      if (looksLikeManifest(text)) {
        return complete({
          model: await engine.applyManifest(text),
          saveFormat: 'tmforge-json',
          fileName: modelNameForManifest(name),
          // A manifest is an authoring source, not a model file. Binding a writable handle to it
          // would let Save overwrite the reviewable source with the model built from it.
          bindable: false,
        });
      }

      // Nothing claimed it and it is not a manifest: fall back to tmforge-json so the reader reports
      // what is actually wrong with the document.
      return complete({
        model: await readModelFromBytes(bytes, 'tmforge-json'),
        saveFormat: 'tmforge-json',
        fileName: name,
        bindable: true,
      });
    },
    [engine, readModelFromBytes, checkDocument, host],
  );

  const clearAll = useCallback(() => {
    if (currentJson === EMPTY_MODEL_JSON && !fileName && !dirty) return;
    const page = implicitPage();
    if (!host) {
      const prior = { model: currentModel, activePageId, savedJson, fileName, saveFormat: fileFormatRef.current, nativeSource, copilotSessionId };
      try {
        window.localStorage.setItem(STORAGE_KEY, JSON.stringify({ v: 2, activePageId: page.id, model: modelFromPages([]), beforeClear: prior }));
      } catch {
        toast('Cannot store a recovery copy. The workspace was not cleared.', 'error');
        return;
      }
      takeSnapshot();
      documentKey.current = Symbol();
      if (assistant) setCopilotSessionId(crypto.randomUUID());
      setClearRecovery(prior);
    }
    setNativeSource(undefined);
    fileHandleRef.current = null;
    fileFormatRef.current = 'tmforge-json';
    setFileName(null);
    setCompactPanel('canvas');
    setRailOverride(null);
    setPages([page]);
    setActivePageId(page.id);
    setNodes([]);
    setEdges([]);
    setFindings([]);
    setThreats([]);
    setThreatTriage([]);
    setMetadata(undefined);
    setNotes(undefined);
    setWorkflowGuide(undefined);
    setDisabledRulePacks([]);
    setDisabledRuleIds([]);
    setExpectedPacks([]);
    setSavedJson(EMPTY_MODEL_JSON);
    flaggedIdsRef.current = new Set();
    analysisRequestRef.current++;
    setPendingAnalysis(undefined);
    setAnalysisBasis(undefined);
    setAnalysisPanel(null);
    setAnalysisTrail([]);
    analysisScroll.current = { rules: 0, results: 0 };
    setRulesVisited(false);
    setSelection({ nodes: [], edges: [] });
  }, [currentJson, currentModel, activePageId, fileName, savedJson, nativeSource, dirty, host, assistant, copilotSessionId, takeSnapshot, setNodes, setEdges]);

  const applyReplacement = useCallback((action: WorkspaceReplacement) => {
    setReplacement(null);
    if (action.kind === 'clear') { clearAll(); return; }
    const { opened, handle } = action;
    loadModel(opened.model, opened.nativeSource);
    fileHandleRef.current = opened.bindable ? handle ?? null : null;
    fileFormatRef.current = opened.saveFormat;
    setFileName(opened.fileName);
    if (opened.recovered || action.kind === 'merge') setSavedJson('');
    if (action.kind === 'merge') {
      setShowMerge(false);
      toast('Loaded the merged model into the editor.', 'success');
    }
  }, [clearAll, loadModel]);

  const requestReplacement = useCallback((action: WorkspaceReplacement) => {
    interruptEditorWork();
    if ((!host || threatDraft.current) && liveDraft.current.dirty) {
      replacementOpener.current = document.activeElement as HTMLElement | null;
      setReplacement({ action, key: documentKey.current, json: liveDraft.current.json, phase: 'confirm' });
    } else applyReplacement(action);
  }, [interruptEditorWork, host, applyReplacement]);

  const commitPending = useCallback((pending: PendingReplacement) => {
    if (pending.key !== documentKey.current || pending.json !== liveDraft.current.json) {
      setReplacement(null);
      toast('The workspace changed. Nothing was replaced.', 'info');
    } else applyReplacement(pending.action);
  }, [applyReplacement]);

  useEffect(() => {
    if (replacement?.phase !== 'saved') return;
    if (dirty) { setReplacement(null); return; }
    const incoming = replacement.action.kind === 'open' ? replacement.action.handle : undefined;
    const savedTo = fileHandleRef.current;
    if (!incoming || !savedTo) { commitPending(replacement); return; }
    let active = true;
    void (async () => {
      try {
        const sameFile = incoming === savedTo || await incoming.isSameEntry?.(savedTo);
        if (!active) return;
        if (sameFile) setReplacement(null);
        else commitPending(replacement);
      } catch {
        if (active) {
          setReplacement(null);
          toast('Changes saved. Reopen the file to read its latest contents.', 'info');
        }
      }
    })();
    return () => { active = false; };
  }, [replacement, dirty, commitPending]);

  const openBytes = useCallback(async (bytes: Uint8Array, name: string, version: number, handle?: WritableFileHandle) => {
    const opened = await readDocument(bytes, name, version);
    if (host) await host.create(opened.model, opened.recovered ? opened.fileName : modelNameForManifest(name));
    else requestReplacement({ kind: 'open', opened, handle });
  }, [readDocument, host, requestReplacement]);

  const onImportFile = useCallback(async (file: File) => {
    const version = reviewVersionRef.current;
    try { await openBytes(new Uint8Array(await file.arrayBuffer()), file.name, version); }
    catch (err) { if (!isAbortError(err)) toast(err instanceof Error ? err.message : 'Could not open that file.', 'error'); }
  }, [openBytes]);

  const openFile = useCallback(async () => {
    const version = reviewVersionRef.current;
    try {
      if (host) {
        if (!applyThreatDraft()) return;
        const file = await host.open();
        if (file) await openBytes(file.bytes, file.name, version);
        return;
      }
      const picker = window as unknown as FilePickerWindow;
      if (!picker.showOpenFilePicker) { fileRef.current?.click(); return; }
      const [handle] = await picker.showOpenFilePicker();
      const file = await handle.getFile();
      await openBytes(new Uint8Array(await file.arrayBuffer()), handle.name, version, handle);
    } catch (err) {
      if (!isAbortError(err)) toast(err instanceof Error ? err.message : 'Could not open that file.', 'error');
    }
  }, [openBytes, host, applyThreatDraft]);

  // Preserve the author's arrangement and validate the cleanup before creating an undoable edit.
  const tidyActivePage = useCallback(async (mode: 'tidy' | 'labels' = 'tidy') => {
    if (nodes.length === 0 || layoutPendingRef.current) {
      return;
    }
    const version = ++layoutRequestRef.current;
    const baseline = layoutStateRef.current.workspaceJson;
    layoutPendingRef.current = true;
    setTidying(true);
    try {
      let positioned = nodes;
      if (mode !== 'labels') {
        const original = modelFromPages(allPages.filter(page => page.id === activePageId).map(page => ({ ...page, preserveIdentity: true })));
        const candidate = tidyGraph(nodes, edges, 'exact');
        const positions = toModel(candidate.nodes, candidate.edges).elements.map((element) => ({
          id: element.id, x: element.x, y: element.y, width: element.width!, height: element.height!,
        }));
        const geometry = await engine.layout(original, positions);
        if (version !== layoutRequestRef.current) return;
        if (layoutStateRef.current.workspaceJson !== baseline) {
          toast('The model changed while tidying. The cleanup was not applied.', 'info');
          return;
        }
        positioned = applyLayoutGeometry(layoutStateRef.current.nodes, geometry);
      }
      const tidied = tidyLabels(positioned, layoutStateRef.current.edges);
      if (tidied.nodes.every((node, index) => node === layoutStateRef.current.nodes[index])
        && tidied.edges.every((edge, index) => edge === layoutStateRef.current.edges[index])) return;
      takeSnapshot();
      setNodes(tidied.nodes);
      setEdges(tidied.edges);
      window.setTimeout(() => fitView({ ...PAGE_FIT, duration: 300 }), 0);
    } catch (err) {
      if (version === layoutRequestRef.current) {
        toast(err instanceof Error ? err.message : 'Could not tidy this page. Nothing was changed.', 'error');
      }
    } finally {
      if (version === layoutRequestRef.current) {
        layoutPendingRef.current = false;
        setTidying(false);
      }
    }
  }, [engine, nodes, edges, allPages, activePageId, setNodes, setEdges, takeSnapshot, fitView]);

  const selectFlow = useCallback((id: string, extend: boolean) => {
    if (!extend) setNodes(current => current.map(node => node.selected ? { ...node, selected: false } : node));
    setEdges(current => current.map(edge => {
      const selected = edge.id === id ? !extend || !edge.selected : extend && edge.selected;
      return Boolean(edge.selected) === Boolean(selected) ? edge : { ...edge, selected };
    }));
  }, [setNodes, setEdges]);

  const actions = useMemo<DfdActions>(
    () => ({ beginEdit: takeSnapshot, renameNode, renameEdge, selectFlow, setEdgeLabelOffset, setEdgeLabelAnchor, setEdgeBend, setEdgeWaypoints }),
    [takeSnapshot, renameNode, renameEdge, selectFlow, setEdgeLabelOffset, setEdgeLabelAnchor, setEdgeBend, setEdgeWaypoints],
  );

  const linkedSettings = showRules ? linkedRuleId : undefined;
  const rulesContent = useMemo(() => rulesVisited && <AnalysisSettings
    rules={rules} packs={rulePacks} disabledPacks={disabledRulePacks} disabledRuleIds={disabledRuleIds}
    linkedRuleId={linkedSettings} findingCounts={findingCounts} updating={pendingAnalysis !== undefined}
    onViewFindings={id => followAnalysisLink('rules', id, id)}
    ruleBundle={ruleBundle} expectedPacks={expectedPacks} onTogglePack={toggleRulePack} onToggleRule={toggleRule}
    onLoadRuleFile={file => void changeRuleFile(file)} onClearRuleFile={() => void changeRuleFile()} />,
  [rulesVisited, rules, rulePacks, disabledRulePacks, disabledRuleIds, ruleBundle, expectedPacks, toggleRulePack, toggleRule, changeRuleFile,
    linkedSettings, findingCounts, pendingAnalysis, followAnalysisLink]);
  const linkedHeader = previousVisit && <div className="analysis-linked">
    <button type="button" className="threat-action" onClick={backToOrigin}>&larr; Back to {previousVisit.from}</button>
    <code>{linkedRuleId}</code>
  </div>;

  const selectedNodes = useMemo(() => {
    const ids = new Set(selection.nodes);
    return nodes.filter((n) => ids.has(n.id));
  }, [nodes, selection.nodes]);
  const selectedEdges = useMemo(() => {
    const ids = new Set(selection.edges);
    return edges.filter((e) => ids.has(e.id));
  }, [edges, selection.edges]);
  const reviewedNode = selectedNodes[0];
  const reviewedFlow = selectedEdges[0] ?? (reviewing && reviewedNode
    ? edges.find(edge => edge.target === reviewedNode.id) ?? edges.find(edge => edge.source === reviewedNode.id) : undefined);
  const connection = reviewedFlow && [nodes.find(node => node.id === reviewedFlow.source)?.data.label,
    nodes.find(node => node.id === reviewedFlow.target)?.data.label].join(' \u2192 ');
  const reviewContext = reviewedFlow ? `${reviewedFlow.label} \u00b7 ${connection}` : reviewedNode?.data.label;
  const exitReview = () => {
    selectAnalysisPanel(null);
    setCompactPanel('canvas');
    requestAnimationFrame(() => document.getElementById(`${showRules ? rulesId : resultsId}-toggle`)?.focus());
  };
  const playFlow = (id: string) => {
    diagram.inspect(undefined);
    subjectFrame.current = null;
    setCompactPanel('canvas');
    player.start(activePageId, [id]);
  };
  const playWorkflow = (index: number, step: number) => {
    const path = workflows.paths[index];
    const page = path.steps[step].pageId;
    if (page !== activePageId) switchPage(page, false);
    diagram.inspect(undefined);
    clearDiagramFocus();
    player.start(page, path.steps.map(flow => flow.id), index, step);
  };
  const closeWalkthrough = () => {
    const fromWorkflow = player.active?.path !== undefined;
    player.stop();
    if (!fromWorkflow) setCompactPanel('inspector');
    requestAnimationFrame(() => document.querySelector<HTMLButtonElement>(fromWorkflow ? '.workflow-navigator .walk-start' : '.inspector .walk-start')?.focus({ preventScroll: true }));
  };
  const navigating = !reviewing && (showOutline || showWorkflows);
  const showNavigator = (panel: 'outline' | 'workflows' | null) => {
    hideCopilot();
    if (canvasTab.current?.getClientRects().length) setExplore(undefined);
    setCompactPanel('canvas');
    setReviewPanel(panel);
    if (panel) focusNavigator(panel);
  };
  const closeNavigator = () => {
    setReviewPanel(null);
    (showOutline ? outlineTrigger : workflowTrigger).current?.focus();
  };
  const canAuthor = !workflows.error && !walking && !hasThreatDraft;
  const canRecord = canAuthor && edges.length > 0;
  const startWorkflow = (start: WorkflowStart = {}) => {
    if (editorBlocked || !canAuthor) return;
    const source = start.index === undefined ? undefined : workflows.paths[start.index];
    const page = allPages.find(item => item.id === (source?.steps[0].pageId ?? activePageId));
    if (!page?.edges.length) return;
    authorOpener.current = document.activeElement as HTMLElement | null;
    interruptEditorWork();
    setRecording({ start, page, json: currentJson, ledger: workflows.ledger });
  };
  const closeWorkflow = () => {
    const opener = authorOpener.current;
    setRecording(undefined);
    requestAnimationFrame(() => opener?.isConnected && opener.focus({ preventScroll: true }));
  };
  const saveWorkflow = ({ guide, name, notes: contextEdits }: WorkflowCommit) => {
    if (!recording || recording.json !== currentJson || recording.ledger !== workflows.ledger || workflows.error) {
      throw new Error('The model or workflow source changed. Cancel and reopen the workflow.');
    }
    if (!workflows.ledger && !contextEdits.size && JSON.stringify(guide) === JSON.stringify(workflowGuide)) {
      closeWorkflow();
      return;
    }
    if (recording.page.id !== activePageId) switchPage(recording.page.id);
    takeSnapshot();
    setWorkflowGuide(guide);
    if (workflows.ledger) workflows.restoreEmbedded();
    for (const [id, value] of contextEdits) setEdgeProperty([id], 'ReviewContext', value);
    const paths = guide.paths ?? [];
    const index = Math.max(0, paths.findIndex(path => path.name === name));
    setAuthored({ guide, index });
    setRecording(undefined);
    hideCopilot();
    setExplore(undefined);
    selectAnalysisPanel(null);
    clearDiagramFocus();
    setCompactPanel('canvas');
    setReviewPanel(paths.length ? 'workflows' : null);
    requestAnimationFrame(() => (workflowTrigger.current ?? outlineTrigger.current)?.focus({ preventScroll: true }));
  };
  const applyCopilot = async (proposal: Proposal, signal: AbortSignal) => {
    const before = layoutStateRef.current.workspaceJson;
    const active = allPages.find(page => page.id === activePageId)!;
    const draft = 'draft' in proposal;
    const full = 'model' in proposal;
    if (draft && allPages.length >= 32) throw new Error('The model already has 32 pages.');
    let updated: PageGraph[], next: PageGraph, candidate: TmForgeModel;
    if (full) {
      candidate = proposal.model;
      updated = pagesFromModel(candidate);
      next = updated.find(page => page.id === active.id) ?? updated[0];
      if (candidate.threats?.length) {
        const targets = new Set<string>();
        for (const page of updated) {
          const scopes = await analysisScope([...page.nodes, ...page.edges].map(item => item.id), page.id);
          for (const id of scopes.keys()) targets.add(id);
        }
        const orphan = candidate.threats.find(threat => threatTargets(threat).some(id => !targets.has(scopeKey(id))));
        if (orphan) throw new Error(`Threat ${orphan.id} refers to a missing object. Ask Copilot to update the threat in the same proposal.`);
      }
    } else {
      next = draft ? draftPage(proposal.draft.name, await engine.applyManifest(JSON.stringify(proposal.draft)))
        : editGraph(active, proposal.changes);
      updated = draft ? [...allPages, next] : allPages.map(page => page.id === active.id ? next : page);
      candidate = modelFromPages(updated, currentModel.analysis, threatTriage, metadata, notes, workflowGuide);
    }
    signal.throwIfAborted();
    const json = JSON.stringify(candidate);
    if (json === currentJson) throw new Error('The proposed values already match the diagram.');
    const checked = await engine.preflight(new TextEncoder().encode(json), 'tmforge-json');
    signal.throwIfAborted();
    if (!checked.success) throw new Error(checked.diagnostics[0]?.message ?? 'Studio could not validate the changes.');
    if (documentKey.current !== reviewDocumentKey || before !== layoutStateRef.current.workspaceJson
      || workflows.ledger !== layoutStateRef.current.ledger || reviewActiveRef.current || threatDraft.current) {
      throw new Error('The workspace changed. Review the current diagram before trying again.');
    }
    takeSnapshot();
    if (full) {
      analysisRequestRef.current++;
      setPendingAnalysis(undefined);
      setThreatTriage(candidate.threats ?? []);
      setNotes(candidate.notes);
      setMetadata(candidate.metadata);
      setWorkflowGuide(candidate.workflowGuide);
      if (workflows.ledger && proposal.replacesPaths) workflows.restoreEmbedded();
      setDisabledRulePacks(candidate.analysis?.disabledPacks ?? []);
      setDisabledRuleIds(candidate.analysis?.disabledRuleIds ?? []);
      setExpectedPacks(candidate.analysis?.expectedPacks ?? []);
    }
    if (draft || full) {
      setPages(updated);
      setActivePageId(next.id);
      setSelection({ nodes: [], edges: [] });
      setReviewPanel(null);
      setCompactPanel('canvas');
      window.setTimeout(() => fitView(PAGE_FIT), 0);
    }
    setNodes(next.nodes);
    setEdges(next.edges);
    hideCopilot();
    copilotButton.current?.focus();
    dismissCopilotNotice.current = toast(draft ? 'Draft page added.' : 'Changes applied.', 'success');
  };
  const openCompare = () => {
    interruptEditorWork();
    setCompareSnapshot({ model: JSON.parse(currentJson) as TmForgeModel, name: host?.fileName ?? fileName });
  };
  const searchActions = [
    ...(askCopilot ? [{ name: 'Ask Copilot', run: () => openCopilot() }] : []),
    { name: 'Choose a stencil', run: openStencils },
    { name: 'Open file', run: openFile },
    ...(engineOnline && !loadingExample ? [{ name: 'Explore webshop', run: exploreWebshop }] : []),
    { name: 'Model notes', run: () => openRail(true) },
    ...(hasOutline ? [
      { name: 'Show outline', run: () => showNavigator('outline') },
      { name: 'Fit diagram', run: () => fitView(PAGE_FIT) },
    ] : []),
    ...(workflows.visible ? [{ name: 'Show workflows', run: () => showNavigator('workflows') }] : []),
    ...(canRecord ? [{ name: 'Record workflow', run: startWorkflow }] : []),
    { name: 'Load workflow paths', run: workflows.openPicker },
    { name: 'Analysis rules', run: () => selectAnalysisPanel('rules') },
    ...(hasAnalysisResults ? [{ name: 'Analysis results', run: () => selectAnalysisPanel('results') }] : []),
    ...(pendingAnalysis === undefined ? [{ name: 'Analyze model', run: () => runAnalyze(true) }] : []),
    ...(!host ? [{ name: theme === 'light' ? 'Switch to dark mode' : 'Switch to light mode', run: toggleTheme }] : []),
  ];
  const reconnectId = selectedEdges.length === 1 ? selectedEdges[0].id : undefined;
  const reconnectZoom = useStore(state => reconnectId ? state.transform[2] : 1);
  const canvasEdges = useMemo(() => visibleEdges.map(edge => labelPreview.apply(edge, 'preview')).map(edge => edge.selected && !projection && !walking ? {
    ...edge,
    reconnectable: edge.id === reconnectId,
    markerEnd: typeof edge.markerEnd === 'string' ? edge.markerEnd : { type: MarkerType.ArrowClosed, ...edge.markerEnd, color: 'context-stroke' },
  } : edge), [visibleEdges, projection, walking, reconnectId, labelPreview.enabled, labelPreview.offsets]);

  return (
    <DfdActionsContext.Provider value={actions}>
    <div className="app" inert={editorBlocked} data-review={reviewing ? reviewView : undefined} data-copilot={chatOpen || undefined}>
      <Toolbar
        engineLabel={engine.label}
        engineOnline={engineOnline}
        demo={import.meta.env.VITE_DEMO === 'true'}
        docsUrl={host ? undefined : import.meta.env.VITE_DOCS_URL}
        exportFormats={formats.filter((format) => format.canWrite)}
        onExport={format => format === INTERACTIVE_EXPORT ? exportInteractive() : exportAs(format)}
        onImport={openFile}
        onSave={saveDocument}
        onShare={host ? undefined : () => {
          const snapshot = outputSnapshot();
          if (snapshot) beginShare({ mode: 'create', json: snapshot.json, pageUrl: window.location.href });
        }}
        onNotes={() => openRail(true)}
        onRecordWorkflow={canRecord ? startWorkflow : undefined}
        onLoadWorkflowPaths={workflows.openPicker}
        onMerge={() => {
          mergeOpener.current = document.activeElement as HTMLElement | null;
          interruptEditorWork();
          setShowMerge(true);
        }}
        onCompare={openCompare}
        dirty={dirty}
        fileName={host?.fileName ?? fileName}
        onAnalyze={() => void runAnalyze(true)}
        onReport={downloadReport}
        onClear={() => requestReplacement({ kind: 'clear' })}
        analyzing={pendingAnalysis !== undefined}
        onTidy={mode => { if (projection) changeDetail(atLevel('Components')); void tidyActivePage(mode); }}
        previewLabels={labelPreview.enabled}
        onTogglePreview={projection || walking ? undefined : () => labelPreview.setEnabled(!labelPreview.enabled)}
        onKeepLabels={!projection && !walking && labelPreview.enabled && labelPreview.offsets.size ? () => {
          const placed = edges.map(edge => labelPreview.apply(edge, 'tidy'));
          if (placed.some((edge, index) => edge !== edges[index])) {
            takeSnapshot();
            setEdges(placed);
          }
        } : undefined}
        tidying={tidying}
        onUndo={undo}
        onRedo={redo}
        canUndo={canUndo}
        canRedo={canRedo}
        theme={theme}
        onToggleTheme={toggleTheme}
      />
      <span className="studio-sr-only" role="status" aria-live="polite" aria-atomic="true">{analysisBasis && analysisAnnouncement}</span>
      <div className="workspace-bar">
      {reviewing && <div className="queue-nav" role="group" aria-label="Review navigation">
        <div className="analysis-tabs" role="tablist" aria-label="Analysis" onKeyDown={event => {
          if (!hasAnalysisResults || !['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
          event.preventDefault();
          event.stopPropagation();
          const next = event.key === 'Home' ? 'rules' : event.key === 'End' || showRules ? 'results' : 'rules';
          chooseAnalysisTab(next);
        }}>
          <button type="button" role="tab" id={`${rulesId}-tab`} aria-controls={rulesId} aria-selected={showRules}
            tabIndex={showRules ? 0 : -1} onClick={() => chooseAnalysisTab('rules')}>Rules</button>
          <button type="button" role="tab" id={`${resultsId}-tab`} aria-controls={resultsId} aria-selected={resultsExpanded}
            tabIndex={resultsExpanded ? 0 : -1} disabled={!hasAnalysisResults} data-stale={analysisStale || undefined}
            aria-describedby={analysisStale ? `${resultsId}-status` : undefined} onClick={() => chooseAnalysisTab('results')}>Results</button>
        </div>
        <button type="button" aria-pressed={reviewView === 'diagram'} onClick={() => setReviewView('diagram')}>Diagram</button>
        <button type="button" ref={reviewInspect} aria-label="Inspect properties" aria-pressed={reviewView === 'properties'}
          disabled={!reviewedNode && !selectedEdges.length} onClick={() => openRail()}>Properties</button>
        <span className="queue-context" title={reviewContext}>{reviewContext}</span>
        <button type="button" aria-label="Exit review" title="Exit review" onClick={exitReview}>&times;</button>
      </div>}
      {!reviewing && <>
        <div className="workspace-views" role="group" aria-label="Workspace panels" onKeyDown={event => {
          if (event.key === 'Escape') {
            if (navigating) closeNavigator();
            else closeCompactPanel();
          }
        }}>
          <button type="button" className="design-tab" aria-pressed={!navigating} onClick={openStencils} title="Show the stencil catalog"><StudioIcon name="network" />Design</button>
          <button type="button" className="compact-tab" ref={canvasTab} aria-pressed={!navigating && compactPanel === 'canvas'} onClick={closeCompactPanel}>Canvas</button>
          <button type="button" className="compact-tab" aria-pressed={compactPanel === 'stencils'} onClick={openStencils}>Stencils</button>
          {hasOutline && <button type="button" ref={outlineTrigger} aria-expanded={showOutline} onClick={() => showNavigator(showOutline ? null : 'outline')}
            title="List this page's flows in order and its objects by trust boundary">
            <StudioIcon name="journal" />Outline
            {outline.flows.length > 0 && <span className="val-off-count">{outline.flows.length} {outline.flows.length === 1 ? 'flow' : 'flows'}</span>}
          </button>}
          {workflows.visible && <button ref={workflowTrigger} type="button" aria-expanded={showWorkflows}
            aria-label={workflows.error ? 'Workflows: Needs refresh' : 'Workflows'} onClick={() => showNavigator(showWorkflows ? null : 'workflows')}
            title={workflows.error ? 'Refresh stale workflow paths' : 'Follow a declared workflow'}>
            <StudioIcon name="branch" />Workflows {workflows.error && <span className="workflow-refresh">Needs refresh</span>}
          </button>}
          <button type="button" className="compact-tab" aria-pressed={compactPanel === 'inspector'} onClick={() => openRail()}>Inspector</button>
        </div>
        <div className="analysis-triggers" role="group" aria-label="Analysis panels">
          <button type="button" id={`${rulesId}-toggle`} aria-controls={rulesId} aria-label="Analysis Rules"
            aria-describedby={disabledRulePacks.length + disabledRuleIds.length ? `${rulesId}-off` : undefined}
            onClick={() => selectAnalysisPanel('rules')}>
            <span><span className="analysis-prefix">Analysis </span>Rules</span>
            {disabledRulePacks.length + disabledRuleIds.length > 0 && (
              <span id={`${rulesId}-off`} className="val-off-count">{disabledRulePacks.length + disabledRuleIds.length} off</span>
            )}
          </button>
          {hasAnalysisResults && <button type="button" id={`${resultsId}-toggle`} aria-controls={resultsId} aria-label="Analysis Results"
            onClick={() => selectAnalysisPanel('results')}
            data-stale={analysisStale || undefined} aria-describedby={analysisStale ? `${resultsId}-status` : undefined}
            title={analysisStale ? 'Results out of date' : undefined}>
            <span><span className="analysis-prefix">Analysis </span>Results</span>
          </button>}
        </div>
      </>}
      <CanvasSearch items={searchItems} onJump={jumpToSearchItem} actions={searchActions} shortcut={!host && !editorBlocked} />
      {askCopilot && <button ref={copilotButton} type="button" className="btn copilot-trigger" aria-label="Copilot" title="GitHub Copilot"
        aria-expanded={chatOpen} onClick={() => chatOpen ? hideCopilot() : openCopilot()}><StudioIcon name="bolt" /><span>Copilot</span></button>}
      {!railVisible && !reviewing && <button type="button" ref={railTrigger} className="rail-button rail-reveal" aria-label="Show inspector" title="Show inspector" onClick={() => openRail()}><RailIcon /></button>}
      </div>
      <div className="body" data-panel={navigating ? 'navigator' : compactPanel} data-walking={walking || undefined} onDragStart={event => {
        if (projection && event.dataTransfer.types.includes('application/tmforge-stencil')) changeDetail(atLevel('Components'), true);
      }} onKeyDown={event => {
        if (event.key === 'Escape' && !event.defaultPrevented && (event.target as Element).closest('.page-navigator')) {
          event.stopPropagation();
          closeNavigator();
          return;
        }
        if (reviewing && event.key === 'Escape' && !event.defaultPrevented && (event.target as Element).closest('.inspector')) {
          event.stopPropagation();
          returnToQueue();
          return;
        }
        if (event.key === 'Escape' && compactPanel !== 'canvas' && (event.target as Element).closest('.palette, .inspector')) {
          event.stopPropagation();
          closeCompactPanel();
        }
      }}>
        <div ref={ruleQueue} id={rulesId} role="tabpanel" aria-labelledby={`${rulesId}-tab`} tabIndex={-1} className="results-rail" hidden={!showRules} onScrollCapture={rememberAnalysisScroll}>
          {showRules && linkedHeader}
          {rulesContent}
        </div>
        <div ref={resultQueue} id={resultsId} role="tabpanel" aria-labelledby={`${resultsId}-tab`} className="results-rail" hidden={!resultsExpanded || !hasAnalysisResults} onScrollCapture={rememberAnalysisScroll}>
          {resultsExpanded && linkedHeader}
          {analysisStale && <div className="analysis-stale">
            <span id={`${resultsId}-status`} role="status">Results out of date</span>
            <button type="button" className="threat-action" disabled={pendingAnalysis !== undefined} onClick={() => void runAnalyze()}>
              {pendingAnalysis === undefined ? 'Re-run analysis' : 'Analyzing...'}
            </button>
          </div>}
          {hasAnalysisResults && <ThreatsPanel pages={pages} rules={rules} authoredTitleIds={new Set(threatTriage.filter(item => item.title).map(item => item.id))}
            onExplain={askCopilot && (finding => openCopilot({ ids: [], finding, stale: analysisStale }))}
            linkedRuleId={resultsExpanded ? linkedRuleId : undefined} onViewRule={rulePacks.length ? (id, key) => followAnalysisLink('results', id, key) : undefined}
            onPendingDraft={registerThreatDraft} threats={threats} findings={findings} onSelect={jumpToElements}
            offPageLabel={offPageLabel} onEditThreat={editThreat} onAddThreat={addThreat} onDeleteThreat={deleteThreat}
            scopeOptions={scopeOptions} />}
        </div>
        <Palette
          minimized={stencilRail}
          onToggleSize={() => {
            if (compactPanel === 'stencils') setCompactPanel('canvas');
            setStencilsCollapsed(!stencilRail);
            try { window.localStorage.setItem(STENCILS_COLLAPSED_KEY, String(!stencilRail)); } catch {}
          }}
          stencils={stencils}
          packs={packs}
          recentIds={recentStencilIds}
          favoriteIds={favoriteIds}
          disabledPacks={disabledPacks}
          onTogglePack={togglePack}
          onToggleFavorite={toggleFavorite}
          onPlace={placeStencil}
          searchRef={stencilSearch}
        />
        <aside className="page-navigator" hidden={!navigating} aria-label={showOutline ? 'Model outline' : 'Model workflows'}>
          <div className="navigator-heading">
            <h2>{showOutline ? 'Outline' : 'Workflows'}</h2>
            <button type="button" className="rail-button" aria-label="Close navigator" title="Close navigator" onClick={closeNavigator}>&times;</button>
          </div>
          <WorkflowNavigator open={showWorkflows} review={workflows}
            onAuthor={canAuthor ? startWorkflow : undefined} canRecord={canRecord}
            initialPath={authored && authored.guide === workflowGuide && !workflows.ledger ? authored.index : 0}
            selectedFlowId={selection.edges[0] ?? null} pageId={activePageId} onJump={jumpToSearchItem}
            onPlay={playWorkflow} playback={player.active?.path !== undefined ? {
              path: player.active.path, step: player.step, complete: player.complete, seek: index => player.seek(index, false),
            } : undefined}
            onCopy={downloadWorkflowCopy} />
          {showOutline && <ModelOutline
            outline={outline}
            flows={outlineFlows}
            order={outlineOrder}
            onOrderChange={chooseOutlineOrder}
            crossingOnly={outlineCrossingOnly}
            onCrossingOnlyChange={setOutlineCrossingOnly}
            selectedFlowId={selection.edges[0] ?? null}
            selectedObjectId={selection.nodes[0] ?? null}
            onSelectFlow={id => focusOnCanvas(id, activePageId)}
            onSelectObject={id => focusOnCanvas(id, activePageId)}
            onStep={stepFlow}
          />}
        </aside>
        <div className="canvas">
          {hasOutline && <DiagramDetail view={diagram} outline={outline} edges={edges} onChange={changeDetail} onSelect={selectDetail}>
            <LensPicker key={activePageId} controller={lens} paused={walking} onSelect={jumpToElements} onAttach={workflows.openPicker}
              onCompare={engineOnline ? openCompare : null} baseline={compared?.baseline} stale={!!comparison && !compared}
              evidenceError={workflows.error} />
          </DiagramDetail>}
          <div ref={canvasPane} className="canvas-flow" data-lens={marks?.lens} data-summary={projection ? 'true' : undefined} data-exploring={diagram.peer ? 'trace' : reach ? 'true' : undefined}
            onContextMenu={askCopilot && (event => {
              const id = (event.target as Element).closest<HTMLElement>('.edge-label-wrap')?.dataset.flowId;
              if (id && !event.defaultPrevented && !(event.target instanceof HTMLInputElement)) {
                showCopilotMenu(event, projection?.members.get(id)?.map(item => item.id) ?? [id]);
              }
            })}
            onPointerDownCapture={event => {
              if (walking && (event.target as Element).closest('.react-flow__node, .react-flow__edge, .edge-label')) player.stop();
            }}
            onDrop={readOnly ? undefined : onDrop} onDragOver={readOnly ? undefined : onDragOver}>
          <TraceContext.Provider value={trace}>
          <DetailContext.Provider value={diagram.enabled || reach || marks ? { lens: marks, cards: projection?.cards, crossings: projection?.crossings,
            distance: diagram.distance, peer: diagram.peer, traversed: diagram.traversed, inspect: diagram.inspect, select: selectDetail } : null}>
          <DfdReadOnlyContext.Provider value={readOnly}>
          <FlowLanesContext.Provider value={projection ? noLanes : canvasLanes}>
          <ReactFlow<DfdNode, DfdEdge>
            nodes={canvasNodes}
            edges={canvasEdges}
            onNodeContextMenu={askCopilot && ((event, node) => showCopilotMenu(event,
              projection?.cards.get(node.id)?.members.map(item => item.id) ?? [node.id]))}
            onEdgeContextMenu={askCopilot && ((event, edge) => showCopilotMenu(event,
              projection?.members.get(edge.id)?.map(item => item.id) ?? [edge.id]))}
            onNodesChange={projection ? ignoreProjectionChange : onNodesChange}
            onEdgesChange={projection ? ignoreProjectionChange : onEdgesChange}
            onConnect={projection ? ignoreProjectionChange : onConnect}
            onReconnect={projection ? ignoreProjectionChange : onReconnect}
            onNodeDragStart={projection ? ignoreProjectionChange : startNodeDrag}
            onNodeDrag={(_, node) => carryBoundary.current?.(node.position)}
            onNodeDragStop={() => { carryBoundary.current = null; }}
            onBeforeDelete={projection ? async () => false : beforeDelete}
            onDelete={() => { deletionPendingRef.current = false; }}
            onSelectionChange={projection ? ignoreProjectionChange : onSelectionChange}
            onPaneClick={projection ? () => { refitDetail.current = Boolean(selection.nodes.length || selection.edges.length); clearDiagramFocus(); } : clearFlags}
            onEdgeClick={projection ? (_, edge) => diagram.inspect({ kind: 'flow', id: edge.id }) : undefined}
            nodesDraggable={!readOnly}
            nodesConnectable={!readOnly}
            nodesFocusable={!projection}
            edgesFocusable={!projection}
            elementsSelectable={!projection}
            nodeTypes={nodeTypes}
            edgeTypes={edgeTypes}
            defaultEdgeOptions={defaultEdgeOptions}
            edgesReconnectable={false}
            reconnectRadius={12 / reconnectZoom}
            elevateEdgesOnSelect
            connectionMode={ConnectionMode.Loose}
            deleteKeyCode={editorBlocked || readOnly ? null : DELETE_KEYS}
            elevateNodesOnSelect={false}
            snapToGrid
            snapGrid={[GRID_SIZE, GRID_SIZE]}
            minZoom={walking || reach ? REVIEW_MIN_ZOOM : 0.2}
            maxZoom={2.5}
            colorMode={theme}
            fitView
            fitViewOptions={PAGE_FIT}
          >
            <Background variant={BackgroundVariant.Dots} gap={GRID_SIZE} size={1} color="var(--dots)" bgColor="var(--bg)" />
            <Background id="major" variant={BackgroundVariant.Lines} gap={GRID_SIZE * 6} lineWidth={1} color="var(--draft-line)" bgColor="transparent" />
            {nodes.length > 0 && showMinimap && !reviewing && !walking && <MiniMap
              pannable
              zoomable
              nodeStrokeWidth={2}
              nodeColor={node => node.type === 'boundary' ? 'var(--surface-3)' : minimapColor(node)}
              nodeStrokeColor={node => node.type === 'boundary' ? `var(--zone-${outline.groups.find(group => group.id === node.id)?.color})` : minimapColor(node)}
              maskColor="var(--shadow)"
              bgColor="var(--surface)"
            />}
            {hasOutline && <Controls fitViewOptions={PAGE_FIT} showInteractive={!readOnly}>{!reviewing && !walking && <ControlButton aria-label="Minimap" title={showMinimap ? 'Hide minimap' : 'Show minimap'} aria-pressed={showMinimap}
              onClick={() => setShowMinimap(value => !value)}><MapIcon /></ControlButton>}</Controls>}
          </ReactFlow>
          </FlowLanesContext.Provider>
          </DfdReadOnlyContext.Provider>
          </DetailContext.Provider>
          </TraceContext.Provider>
          <input
            ref={fileRef}
            type="file"
            accept={buildFileAccept(formats)}
            hidden
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) {
                void onImportFile(file);
              }
              e.target.value = '';
            }}
          />
          {nodes.length === 0 && (
            <div className="canvas-empty">
              {!disabledPacks.includes('generic') && <div className="starter-trace" role="group" aria-label="Start with a stencil">
                <div className="starter-wire" aria-hidden="true" />
                {(['boundary', 'external', 'process', 'datastore'] as const).map(kind => {
                  const stencil = stencilById.get(kind);
                  return stencil && <button type="button" key={kind} className={`starter-item starter-${kind}`}
                    aria-label={`Start with ${stencil.label}`} title={`Add ${stencil.label}`} onClick={() => placeStencil(stencil)}>
                    <span className="starter-glyph"><StencilIcon base={kind} size={kind === 'boundary' ? 16 : 32} /></span>
                    <span className="starter-label">{stencil.label}</span>
                    <span className="starter-add"><StudioIcon name="plus" /></span>
                  </button>;
                })}
              </div>}
              <h2>Start your threat model</h2>
              <div className="canvas-empty-actions">
                <button className="btn btn-primary" onClick={openStencils}><StudioIcon name="plus" />Choose a stencil</button>
                <button className="btn" onClick={openFile}><StudioIcon name="open" />Open a file</button>
              </div>
              {engineOnline && <button className="btn webshop-example" disabled={loadingExample} onClick={exploreWebshop}>
                <StudioIcon name="play" />{loadingExample ? 'Opening webshop...' : 'Explore webshop'}
              </button>}
            </div>
          )}
          </div>
          {walkFlow && <WalkthroughBar player={player} flow={walkFlow} onClose={closeWalkthrough} />}
          <div className="canvas-footer"><PageTabs
            pages={pages}
            activePageId={activePageId}
            findingPageIds={findingPageIds}
            onSwitch={switchPage}
            onAdd={addPage}
            onRename={renamePage}
            onDelete={deletePage}
            onReorder={reorderPage}
          />
          {hasOutline && !walking && <SheetReadout components={outline.groups.reduce((count, group) => count + group.objects.length, 0)}
            flows={edges.length} boundaries={outline.groups.filter(group => group.id).length}
            trace={reach && component && diagram.peer ? { root: reach.components.get(component.id)!.item.name,
              peer: reach.components.get(diagram.peer)!.item.name, hops: reach.distance.get(diagram.peer)! } : undefined} />}
          </div>
        </div>
        {askCopilot && chat?.document === reviewDocumentKey && <CopilotPanel key={copilotSessionId} open={chatOpen} ask={askCopilot} store={copilotStore}
          pickEvidence={host?.pickEvidence} ledger={workflows.ledger}
          model={currentModel} pageId={activePageId} revision={currentJson} schema={propertySchema}
          explicitTarget={chat.selection === railKey ? chat.target : undefined}
          target={chat.selection === railKey && chat.target ? chat.target : { ids: [...selection.nodes, ...selection.edges] }}
          editing={engineOnline && !hasThreatDraft && !walking && !reviewing && !tidying}
          onApply={applyCopilot} onClose={() => { hideCopilot(); copilotButton.current?.focus(); }} />}
        {askCopilot && copilotMenu && <button type="button" autoFocus className="btn copilot-menu"
          style={{ left: copilotMenu.left, top: copilotMenu.top }} onBlur={() => setCopilotMenu(undefined)}
          onKeyDown={event => { if (event.key === 'Escape') { setCopilotMenu(undefined); copilotButton.current?.focus(); } }}
          onClick={() => openCopilot({ ids: copilotMenu.ids })}>Ask Copilot</button>}
        {railVisible && <Inspector
          onExplore={component ? open => setExplore(open ? explore ?? { direction: 'out', depth: 1 } : undefined) : undefined}
          explorer={component && explore && connections && <ComponentExplorer key={component.id} node={component} pageId={activePageId} outline={outline}
            options={explore} connections={connections} workflows={workflows} onChange={setExplore} onSelect={selectDetail} onPreview={diagram.previewPeer}
            review={{ triage: threatTriage, threats, findings, pending: pendingAnalysis !== undefined, analyze: () => void runAnalyze(),
              status: analysisStale ? 'stale' : analysisBasis ? 'current' : engineOnline ? 'not-run' : 'unavailable' }}
            onPlayFlow={id => {
              if (reviewing) selectAnalysisPanel(null);
              selectDetail(id);
              playFlow(id);
            }}
            onPlayWorkflow={(path, step) => {
              if (reviewing) selectAnalysisPanel(null);
              showNavigator('workflows');
              playWorkflow(path, step);
            }} />}
          railControls={<div className="rail-actions">
            {notesView && (selectedNodes.length > 0 || selectedEdges.length > 0) && <button type="button" className="threat-action" onClick={() => openRail()}>Selection</button>}
            <button type="button" className="rail-button" aria-label="Pin inspector" title={railPinned ? 'Unpin inspector' : 'Pin inspector'} aria-pressed={railPinned} onClick={() => {
              setRailPinned(!railPinned);
              setRailOverride({ key: railKey, open: true, notes: notesView });
              try { window.localStorage.setItem(RAIL_PIN_KEY, String(!railPinned)); } catch { /* preference is session-only */ }
            }}><RailIcon pin /></button>
            <button type="button" ref={railCollapse} className="rail-button" aria-label="Collapse inspector" title="Collapse inspector" onClick={collapseRail}>&#215;</button>
          </div>}
          nodes={notesView ? [] : selectedNodes}
          edges={notesView ? [] : selectedEdges}
          boundaries={nodes.filter(node => node.type === 'boundary')}
          stencils={stencils}
          propertySchema={propertySchema}
          notes={notes}
          notesOpen={compactPanel === 'inspector'}
          onCloseNotes={collapseRail}
          onChangeNotes={setNotes}
          onBeginNameEdit={takeSnapshot}
          placedNameId={placedNameId}
          onPlacedNameFocus={() => setPlacedNameId(undefined)}
          onRenameNode={renameNode}
          onRenameEdge={renameEdge}
          onPlayFlow={!reviewing && !walking ? playFlow : undefined}
          onRecordFlow={canRecord && !reviewing ? firstFlow => startWorkflow({ firstFlow }) : undefined}
          onResetLabelAnchor={id => setEdgeLabelAnchor(id, undefined)}
          onSetBend={setEdgeBend}
          onAddWaypoint={addEdgeWaypoint}
          onSetEdgeProperty={setEdgeProperty}
          onSetNodeProperty={setNodeProperty}
          onRemoveNodeProperty={removeNodeProperty}
          onDelete={deleteSelected}
        />}
      </div>
      <WorkflowLedgerPicker review={workflows} />
    </div>
    {replacement?.phase === 'confirm' && <div className="modal-backdrop" role="dialog" aria-modal="true"
      aria-label={replacement.action.kind === 'clear' ? 'Clear workspace?' : 'Replace workspace?'}
      onKeyDown={event => {
        event.stopPropagation();
        if (event.key === 'Escape') { event.preventDefault(); setReplacement(null); }
        if (event.key === 'Tab') {
          const buttons = event.currentTarget.querySelectorAll('button');
          if (event.shiftKey && document.activeElement === buttons[0]) { event.preventDefault(); buttons[2].focus(); }
          else if (!event.shiftKey && document.activeElement === buttons[2]) { event.preventDefault(); buttons[0].focus(); }
        }
      }}>
      <div className="modal preflight-modal"><header className="merge-head"><h2>{replacement.action.kind === 'clear'
        ? 'Save changes before clearing?' : `Save changes before opening ${replacement.action.opened.fileName}?`}</h2></header>
        <div className="preflight-actions">
          <button autoFocus className="btn" onClick={() => setReplacement(null)}>Cancel</button>
          <button className="btn btn-danger" onClick={() => commitPending(replacement)}>Discard</button>
          <button className="btn btn-primary" onClick={async () => {
            if (!applyThreatDraft()) { setReplacement(null); return; }
            setReplacement({ ...replacement, json: liveDraft.current.json, phase: 'saving' });
            const saved = await latestSave.current(true);
            setReplacement(current => current?.action === replacement.action && current.phase === 'saving'
              ? { ...current, phase: saved ? 'saved' : 'confirm' } : current);
          }}>Save</button>
        </div></div>
    </div>}
    {recording && <WorkflowAuthor start={recording.start} page={recording.page} flows={reviewFlows} paths={workflows.paths}
      attached={!!recording.ledger} theme={theme} onSave={saveWorkflow} onClose={closeWorkflow} />}
    {compareSnapshot && <CompareReview key={`${engine.label}:${ruleCatalogToken}`} engine={engine}
      example={compareSnapshot.example}
      current={compareSnapshot.model} currentName={compareSnapshot.name} accept={buildFileAccept(formats)} theme={theme}
      onCanvasComparison={(baseline, result) => setComparison({ baseline, result, json: JSON.stringify(compareSnapshot.model), engine, rules: ruleCatalogToken })}
      onClose={() => setCompareSnapshot(null)} />}
    {showMerge ? <div hidden={replacement !== null}>
      <MergeResolveModal
        engine={engine}
        onClose={() => setShowMerge(false)}
        onResolved={(model) => {
          if (host) {
            if (!applyThreatDraft()) return;
            setShowMerge(false);
            void host.create(model, suggestedModelName('merged', 'tmforge-json', formats)).catch(error => toast(String(error), 'error'));
            return;
          }
          requestReplacement({ kind: 'merge', opened: { model, fileName: suggestedModelName('merged', 'tmforge-json', formats), saveFormat: 'tmforge-json', bindable: false } });
        }}
      />
    </div> : null}
    {preflightReview && <PreflightDialog title={preflightReview.title} result={preflightReview.result} operation={preflightReview.operation} onDecision={finishPreflight} />}
    {shareRequest && <ShareDialog request={shareRequest}
      onClose={() => setShareRequest(null)}
      onDownload={(json) => downloadBlob(new Blob([json], { type: 'application/json' }), 'shared-model.tmforge.json')}
      onOpen={(model) => {
        if (shareBaselineRef.current !== layoutStateRef.current.workspaceJson) {
          setShareRequest(null);
          toast('The workspace changed while the shared model was checked. Reopen the link to try again.', 'error');
          return;
        }
        loadModel(model);
        fileHandleRef.current = null;
        fileFormatRef.current = 'tmforge-json';
        setFileName('shared-model.tmforge.json');
        setSavedJson('');
        setShareRequest(null);
      }} />}
    <Toaster />
    </DfdActionsContext.Provider>
  );
}

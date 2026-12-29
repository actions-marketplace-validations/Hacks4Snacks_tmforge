import { useEffect, useLayoutEffect, useMemo, useRef, useState, type RefObject } from 'react';
import { compactWorkflowGuide, readWorkflowLedger, resolveEmbeddedPaths, resolveReviewPaths, zoneTree, type ModelOutline, type OutlineFlow, type Zone, type OutlineOrder, type ReviewFlow, type WorkflowLedger } from './outline';
import type { TmForgeModel } from './types';
import type { WorkflowStart } from './WorkflowAuthor';
import { StudioIcon } from './icons';
import { toast } from './toast';

/** Short kind labels for the object rows. */
const KIND_LABEL: Record<string, string> = {
  process: 'Process',
  datastore: 'Data store',
  external: 'External',
};

/** How the outline can be ordered, in the order the control offers them. */
const ORDER_OPTIONS: readonly { value: OutlineOrder; label: string; hint: string }[] = [
  { value: 'model', label: 'Model order', hint: 'List flows and objects in the order the model stores them' },
  { value: 'name', label: 'Name order', hint: 'List flows and objects by name, with numbers compared as numbers' },
];

type StepPosition = { path: number; step: number };
type LedgerAttachment = { key: symbol; ledger: WorkflowLedger };

export function useWorkflowReview(documentKey: symbol, flows: ReviewFlow[], embedded?: TmForgeModel['workflowGuide']) {
  const [attachment, setAttachment] = useState<LedgerAttachment>();
  const picker = useRef<HTMLInputElement>(null);
  const request = useRef(0);
  const liveFlows = useRef(flows);
  useLayoutEffect(() => { liveFlows.current = flows; }, [flows]);
  useLayoutEffect(() => () => { request.current++; }, [documentKey]);
  const ledger = attachment?.key === documentKey ? attachment.ledger : undefined;
  const resolved = useMemo(() => {
    try { return { paths: ledger ? resolveReviewPaths(ledger, flows) : embedded ? resolveEmbeddedPaths(embedded, flows) : [] }; }
    catch (error) { return { paths: [], error: String(error instanceof Error ? error.message : error) }; }
  }, [ledger, embedded, flows]);
  async function attach(file: File) {
    const generation = ++request.current;
    try {
      if (file.size > 8 * 1024 * 1024) throw new Error('Workflow ledger exceeds 8 MiB.');
      const text = await file.text();
      if (generation !== request.current) return;
      const candidate = readWorkflowLedger(JSON.parse(text));
      const paths = resolveReviewPaths(candidate, liveFlows.current);
      if (!paths.length) { toast('No workflow paths declared in this ledger.'); return; }
      setAttachment({ key: documentKey, ledger: candidate });
      toast(`Loaded ${paths.length} workflow ${paths.length === 1 ? 'path' : 'paths'}.`, 'success');
    } catch (error) {
      if (generation === request.current) toast(error instanceof SyntaxError ? 'The workflow ledger is not valid JSON.' : String(error instanceof Error ? error.message : error), 'error');
    }
  }
  function restoreLedger(previous?: WorkflowLedger) {
    request.current++;
    setAttachment(previous ? { key: documentKey, ledger: previous } : undefined);
  }
  return { ...resolved, ledger, embedded, picker, attach, restoreLedger, visible: Boolean(resolved.error || resolved.paths.length),
    openPicker: () => picker.current?.click(), restoreEmbedded: () => restoreLedger() };
}

type WorkflowReview = ReturnType<typeof useWorkflowReview>;
type NavigatorReview = Pick<WorkflowReview, 'paths' | 'visible' | 'error'> & Partial<Pick<WorkflowReview, 'ledger' | 'embedded' | 'openPicker' | 'restoreEmbedded'>>;

export function WorkflowLedgerPicker({ review }: { review: WorkflowReview }) {
  return <input hidden ref={review.picker} type="file" aria-label="Open workflow ledger" accept=".json,application/json" onChange={event => {
    const file = event.target.files?.[0]; event.target.value = ''; if (file) void review.attach(file);
  }} />;
}

export function WorkflowNavigator({ open, review, selectedFlowId, pageId, onCopy, onJump, onPlay, playback, onAuthor, canRecord, initialPath = 0 }: {
  open: boolean; review: NavigatorReview; selectedFlowId: string | null; pageId: string; onJump: (flow: ReviewFlow) => void;
  onCopy?: (guide: NonNullable<TmForgeModel['workflowGuide']>) => Promise<void>;
  onPlay?: (path: number, step: number) => void;
  onAuthor?: (start: WorkflowStart) => void;
  canRecord?: boolean;
  initialPath?: number;
  playback?: StepPosition & { complete: boolean; seek: (step: number) => void };
}) {
  const [cursor, setCursor] = useState<StepPosition & { complete?: boolean }>({ path: initialPath, step: 0 });
  const [trail, setTrail] = useState<StepPosition[]>([]);
  const { paths, error, ledger, embedded } = review;
  const [guide, setGuide] = useState({ ledger, embedded });
  const activeRow = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (open && playback) {
      activeRow.current?.scrollIntoView?.({ block: 'nearest' });
      setCursor({ path: playback.path, step: playback.step, complete: playback.complete });
    } else if (!open || selectedFlowId) {
      setCursor(previous => previous.complete ? { path: previous.path, step: previous.step } : previous);
    }
  }, [open, playback?.path, playback?.step, playback?.complete, selectedFlowId]);
  if (guide.ledger !== ledger || guide.embedded !== embedded) {
    setGuide({ ledger, embedded });
    setCursor({ path: initialPath, step: 0 });
    setTrail([]);
  }
  if (!open || !review.visible) return null;
  const selected = (flow: ReviewFlow) => flow.pageId === pageId && flow.id === selectedFlowId;
  const matchingPath = paths.findIndex(path => path.steps.some(selected));
  const pathIndex = playback?.path ?? (paths[cursor.path]?.steps.some(selected) || matchingPath < 0 ? (paths[cursor.path] ? cursor.path : 0) : matchingPath);
  const path = paths[pathIndex];
  const atCursor = path?.steps[cursor.step] && (selected(path.steps[cursor.step]) || (cursor.complete && !selectedFlowId));
  const step = playback?.step ?? (atCursor ? cursor.step : path?.steps.findIndex(selected) ?? -1);
  function visit(position: StepPosition, remember = false) {
    const flow = paths[position.path]?.steps[position.step];
    if (!flow) return;
    if (remember) setTrail(previous => [...previous.slice(-31), { path: pathIndex, step: Math.max(0, step) }]);
    setCursor(position);
    if (playback?.path === position.path) playback.seek(position.step);
    else onJump(flow);
  }
  const next = path?.steps[step + 1];
  const continuations = path?.links.filter(link => link.kind === 'continues-on') ?? [];
  const continuation = !next && continuations.length === 1 ? paths.findIndex(entry => entry.name === continuations[0].path) : -1;
  return <section className="outline workflow-navigator" aria-label="Workflow navigator">
    <header className="workflow-heading"><strong>Workflow paths</strong><span className="outline-count">{paths.length}</span>
      {review.openPicker && <button type="button" className="threat-action" onClick={review.openPicker}>{error ? 'Refresh workflow paths' : ledger ? 'Replace ledger' : 'Use other ledger'}</button>}
    </header>
    {embedded && !ledger && !error && <div className="workflow-position">Embedded in model</div>}
    {ledger && embedded && review.restoreEmbedded && <button type="button" className="threat-action" onClick={review.restoreEmbedded}>Use embedded workflows</button>}
    {ledger && paths.length > 0 && onCopy && <button type="button" className="threat-action" onClick={() => void onCopy(compactWorkflowGuide(paths))}>Download guided .tm7 copy</button>}
    {error ? <p role="alert" className="outline-empty">{error}</p> : path && <>
      <select aria-label="Declared workflow" className="outline-order" value={pathIndex} onChange={event => {
        const destination = Number(event.target.value);
        visit({ path: destination, step: Math.max(0, paths[destination].steps.findIndex(selected)) }, true);
      }}>{paths.map((entry, index) => <option key={index} value={index}>{entry.name} · {entry.steps[0].pageName}</option>)}</select>
      {onAuthor && !playback && <div className="workflow-directions">
        {canRecord && <button type="button" className="threat-action" onClick={() => onAuthor({})}>New workflow</button>}
        <button type="button" className="threat-action" onClick={() => onAuthor({ index: pathIndex })}>Edit workflow</button>
        {step >= 0 && <button type="button" className="threat-action" onClick={() => onAuthor({ index: pathIndex, branchThrough: step + 1 })}>Branch from step {step + 1}</button>}
      </div>}
      <div className="workflow-position" aria-live="polite">{step < 0 ? `${path.steps.length} steps` : `Step ${step + 1} of ${path.steps.length}`} · {path.steps[Math.max(step, 0)].pageName}</div>
      {!playback && selectedFlowId && matchingPath < 0 && <p className="outline-empty">Selected flow is not on a declared path.</p>}
      {onPlay && !playback && <button type="button" className="btn btn-primary walk-start" onClick={() => onPlay(pathIndex, step > 0 && next ? step : 0)}>
        <StudioIcon name="play" />Play workflow
      </button>}
      <div className="workflow-directions">
        <button type="button" className="threat-action" disabled={step < 1} aria-label="Previous workflow step" title="Previous workflow step" onClick={() => visit({ path: pathIndex, step: step - 1 })}>←</button>
        <button type="button" className="threat-action workflow-next" disabled={!next && continuation < 0} onClick={() => {
          if (next) visit({ path: pathIndex, step: step + 1 }); else if (continuation >= 0) visit({ path: continuation, step: 0 }, true);
        }}>{next ? `${step < 0 ? 'Start' : 'Next'}: ${next.name} · ${next.pageName}` : continuation >= 0
            ? `Continues on: ${paths[continuation].steps[0].pageName} · ${paths[continuation].name} · ${paths[continuation].steps[0].name}`
            : continuations.length ? 'Choose a continuation' : 'End of path'}</button>
      </div>
      <ol className="outline-list workflow-steps">{path.steps.map((flow, index) => <li key={index} data-past={index < step || undefined}>
        <button type="button" ref={step === index ? activeRow : undefined} className={`outline-row${step === index ? ' selected' : ''}`} aria-current={step === index ? 'step' : undefined}
          aria-label={`Step ${index + 1}: ${flow.name}, ${flow.endpoints}`}
          onClick={() => visit({ path: pathIndex, step: index })}><span className="outline-pos">{index + 1}</span><span className="outline-body">
            <span className="outline-name">{flow.name}</span><span className="outline-meta">{flow.endpoints}</span>
          </span></button></li>)}</ol>
      {path.links.filter(link => link.kind === 'related-view' || (step === path.steps.length - 1 && continuation < 0)).map(link => {
        const destination = paths.findIndex(entry => entry.name === link.path);
        return <button type="button" key={`${link.kind}:${link.path}`} className="threat-action workflow-link" onClick={() => visit({ path: destination, step: 0 }, true)}>
          {link.kind === 'continues-on' ? 'Continues on' : 'Related view'}: {paths[destination].steps[0].pageName} · {link.path}</button>;
      })}
      {trail.length > 0 && <button type="button" className="threat-action workflow-link" onClick={() => {
        visit(trail[trail.length - 1]); setTrail(history => history.slice(0, -1));
      }}>← Back to {paths[trail[trail.length - 1].path]?.steps[trail[trail.length - 1].step]?.name}</button>}
    </>}
  </section>;
}

/**
 * The review outline: every flow on the page as a numbered, ordered list, and every object grouped
 * under the trust boundary it sits in.
 *
 * On a large diagram the drawing order is whatever fitted on the canvas, so a reviewer cannot tell
 * which flow follows which, or which objects share a boundary, without tracing lines by eye. This
 * states both directly, and each row jumps the canvas to the thing it names — including the
 * previous/next stepper, which walks the flows one at a time so a review can be worked through in
 * order rather than hunted for.
 */
export function ModelOutline({
  outline,
  flows,
  order,
  onOrderChange,
  crossingOnly,
  onCrossingOnlyChange,
  selectedFlowId,
  selectedObjectId,
  onSelectFlow,
  onSelectObject,
  onStep,
}: {
  outline: ModelOutline;
  /** The flows to list — the outline's flows, less any hidden by the boundary-crossing filter. */
  flows: OutlineFlow[];
  order: OutlineOrder;
  onOrderChange: (order: OutlineOrder) => void;
  crossingOnly: boolean;
  onCrossingOnlyChange: (value: boolean) => void;
  selectedFlowId: string | null;
  selectedObjectId: string | null;
  onSelectFlow: (id: string) => void;
  onSelectObject: (id: string) => void;
  onStep: (delta: number) => void;
}) {
  const index = flows.findIndex((flow) => flow.id === selectedFlowId);
  const canStep = flows.length > 0;
  const renderGroup = (group: Zone): React.ReactNode => {
    return <OutlineBoundary key={group.id} group={group} selectedObjectId={selectedObjectId}
      selectedRef={selectedObjectRow} onSelectObject={onSelectObject}>
      {group.children.length > 0 && <div className="outline-children">{group.children.map(renderGroup)}</div>}
    </OutlineBoundary>;
  };

  // Follow the selection down the list, so stepping through a long model never leaves the current
  // flow scrolled out of the panel. (`scrollIntoView` is absent in jsdom, hence the optional call.)
  const selectedRow = useRef<HTMLButtonElement | null>(null);
  useEffect(() => {
    selectedRow.current?.scrollIntoView?.({ block: 'nearest' });
  }, [selectedFlowId]);

  const selectedObjectRow = useRef<HTMLButtonElement | null>(null);
  useEffect(() => {
    selectedObjectRow.current?.scrollIntoView?.({ block: 'nearest' });
  }, [selectedObjectId]);

  return (
    <div className="outline">
      <div className="outline-controls">
        <select
          className="outline-order"
          value={order}
          aria-label="Outline order"
          onChange={(event) => onOrderChange(event.target.value as OutlineOrder)}
          title={ORDER_OPTIONS.find((option) => option.value === order)?.hint}
        >
          {ORDER_OPTIONS.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
        <label className="outline-filter">
          <input type="checkbox" checked={crossingOnly} onChange={(event) => onCrossingOnlyChange(event.target.checked)} />
          Boundary-crossing only
        </label>
      </div>

      <div className="outline-section">
        <div className="outline-head">
          <span className="outline-head-title">
            Flows
            <span className="outline-count">
              {crossingOnly ? `${flows.length} of ${outline.flows.length}` : outline.flows.length}
            </span>
          </span>
          <span className="outline-step">
            <button type="button" onClick={() => onStep(-1)} disabled={!canStep} aria-label="Previous flow" title="Previous flow">
              ◂
            </button>
            <span className="outline-step-count">
              {index >= 0 ? index + 1 : '–'}/{flows.length}
            </span>
            <button type="button" onClick={() => onStep(1)} disabled={!canStep} aria-label="Next flow" title="Next flow">
              ▸
            </button>
          </span>
        </div>
        {flows.length === 0 ? (
          <p className="outline-empty">{outline.flows.length === 0 ? 'No flows on this page.' : 'No flow crosses a trust boundary.'}</p>
        ) : (
          <ul className="outline-list">
            {flows.map((flow) => (
              <li key={flow.id}>
                <button
                  type="button"
                  className={`outline-row${flow.id === selectedFlowId ? ' selected' : ''}`}
                  ref={flow.id === selectedFlowId ? selectedRow : undefined}
                  onClick={() => onSelectFlow(flow.id)}
                >
                  <span className="outline-pos">{flow.position}</span>
                  <span className="outline-body">
                    <span className="outline-name">{flow.name}</span>
                    <span className="outline-meta">
                      {flow.source} → {flow.target}
                    </span>
                    {flow.crossings.length > 0 ? (
                      <span className="outline-crossing" title={`Crosses ${flow.crossings.join(', ')}`}>
                        crosses {flow.crossings.join(' · ')}
                      </span>
                    ) : null}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="outline-section">
        <div className="outline-head">
          <span className="outline-head-title">
            Objects
            <span className="outline-count">{outline.groups.reduce((total, group) => total + group.objects.length, 0)}</span>
          </span>
        </div>
        {outline.groups.length === 0 ? (
          <p className="outline-empty">No objects on this page.</p>
        ) : (
          zoneTree(outline.groups).map(renderGroup)
        )}
      </div>
    </div>
  );
}

/** One trust boundary and the objects listed under it. */
function OutlineBoundary({
  group,
  children,
  selectedObjectId,
  selectedRef,
  onSelectObject,
}: {
  group: Zone;
  children: React.ReactNode;
  selectedObjectId: string | null;
  selectedRef: RefObject<HTMLButtonElement | null>;
  onSelectObject: (id: string) => void;
}) {
  return (
    <div className="outline-group">
      <button
        type="button"
        className={`outline-group-head${group.id === selectedObjectId ? ' selected' : ''}`}
        ref={group.id === selectedObjectId ? selectedRef : undefined}
        onClick={() => (group.id ? onSelectObject(group.id) : undefined)}
        disabled={!group.id}
      >
        <span className="outline-dot kind-boundary" aria-hidden style={group.color ? { borderColor: `var(--zone-${group.color})` } : undefined} />
        <span className="outline-name">{group.name}</span>
        <span className="outline-count">{group.count}</span>
      </button>
      {group.objects.length === 0 ? (
        !children && <p className="outline-empty">Empty</p>
      ) : (
        <ul className="outline-list">
          {group.objects.map((object) => (
            <li key={object.id}>
              <button
                type="button"
                className={`outline-row${object.id === selectedObjectId ? ' selected' : ''}`}
                ref={object.id === selectedObjectId ? selectedRef : undefined}
                onClick={() => onSelectObject(object.id)}
              >
                <span className={`outline-dot kind-${object.kind}`} aria-hidden />
                <span className="outline-body">
                  <span className="outline-name">{object.name}</span>
                  <span className="outline-meta">
                    {object.service && `${object.service} · `}{KIND_LABEL[object.kind] ?? object.kind} · {object.flowCount === 1 ? '1 flow' : `${object.flowCount} flows`}
                  </span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {children}
    </div>
  );
}

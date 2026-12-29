import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { ReactFlowProvider } from '@xyflow/react';
import { tidyLabels } from './autosize';
import { FlowRecordingContext } from './edges/FlowEdge';
import { ForgeMark, RedoIcon, StudioIcon, UndoIcon } from './icons';
import type { PageGraph } from './mapping';
import { buildOutline, nextWorkflowFlows, updateWorkflowGuide, type ReviewFlow, type ReviewPath, type WorkflowLink } from './outline';
import { ReviewCanvas } from './ReviewDiagram';
import { TraceContext, WalkthroughBar, traceRoute, useWalkthrough } from './Walkthrough';

export interface WorkflowStart {
  index?: number;
  branchThrough?: number;
  firstFlow?: string;
}

export interface WorkflowCommit {
  guide: ReturnType<typeof updateWorkflowGuide>;
  notes: Map<string, string>;
  name?: string;
}

interface AuthorProps {
  start: WorkflowStart;
  page: PageGraph;
  paths: ReviewPath[];
  flows: ReviewFlow[];
  attached: boolean;
  theme: 'light' | 'dark';
  onSave: (commit: WorkflowCommit) => void;
  onClose: () => void;
}

export function WorkflowAuthor({ start, page, paths, flows, attached, theme, onSave, onClose }: AuthorProps) {
  const title = useId();
  const source = start.index === undefined ? undefined : paths[start.index];
  const branching = start.branchThrough !== undefined;
  const editing = branching ? undefined : source;
  const [name, setName] = useState(editing?.name ?? '');
  const [links, setLinks] = useState<WorkflowLink[]>(editing?.links ?? []);
  const [related, setRelated] = useState(branching);
  const [approved, setApproved] = useState(!attached);
  const [removing, setRemoving] = useState(false);
  const [error, setError] = useState('');
  const [query, setQuery] = useState('');
  const [notes, setNotes] = useState(new Map<string, string>());
  const [sequence, setSequence] = useState(() => source ? source.steps.slice(0, start.branchThrough).map(flow => flow.id)
    : start.firstFlow ? [start.firstFlow] : []);
  const [count, setCount] = useState(sequence.length);
  const [selected, setSelected] = useState(count - 1);
  const [hover, setHover] = useState<string>();
  const tape = useRef<HTMLOListElement>(null);
  const preview = useRef<HTMLButtonElement>(null);
  const ids = sequence.slice(0, count);
  const last = ids.at(-1);
  const diagram = useMemo(() => ({ ...page, ...tidyLabels(page.nodes, page.edges, 'preview') }), [page]);
  const outline = useMemo(() => buildOutline(page.nodes, page.edges), [page]);
  const byId = useMemo(() => new Map(outline.flows.map(flow => [flow.id, flow])), [outline]);
  const edges = useMemo(() => new Map(page.edges.map(edge => [edge.id, edge])), [page]);
  const choices = useMemo(() => new Set(nextWorkflowFlows(page.nodes, page.edges, last).map(edge => edge.id)), [page, last]);
  const positions = new Map<string, number[]>();
  ids.forEach((id, index) => {
    const visits = positions.get(id) ?? [];
    visits.push(index + 1);
    positions.set(id, visits);
  });
  const matches = [...choices].filter(id => {
    const flow = byId.get(id)!;
    return [flow.name, flow.source, flow.target, id, edges.get(id)?.data?.properties?.Alias].some(value => value?.toLowerCase().includes(query.trim().toLowerCase()));
  });
  const [key] = useState(() => Symbol());
  const previewEdges = useMemo(() => page.edges.map(edge => notes.has(edge.id) ? { ...edge, data: { ...edge.data,
    properties: { ...edge.data?.properties, ReviewContext: notes.get(edge.id)! } } } : edge), [page, notes]);
  const player = useWalkthrough(key, JSON.stringify(ids), page.id, previewEdges, undefined, true, false);
  const playing = player.current && byId.get(player.current.id);
  const active = playing ? player.step : selected;
  const chosen = edges.get(ids[active]);
  const canSave = !!name.trim() && count > 0 && approved && !removing && !playing;
  const others = paths.filter(path => path !== editing);
  const incoming = editing && others.filter(path => path.links.some(link => link.path === editing.name));

  useEffect(() => { tape.current?.children[active]?.scrollIntoView?.({ block: 'nearest' }); }, [active]);
  useLayoutEffect(() => {
    if (!playing && document.activeElement === document.body) {
      preview.current?.focus({ preventScroll: true });
    }
  }, [playing, count, removing]);

  function move(length: number) {
    setCount(length);
    setSelected(length - 1);
    setHover(undefined);
    setQuery('');
    setError('');
  }
  function add(id: string) {
    if (playing || !choices.has(id)) return;
    setSequence([...ids, id]);
    move(count + 1);
  }
  function save(remove = false) {
    if (!approved || (remove ? !editing || !removing : !canSave)) return;
    try {
      const guide = updateWorkflowGuide(paths, flows, remove ? { remove: start.index! } : {
        index: branching ? undefined : start.index, name, links, flowIds: ids, relatedFrom: related ? start.index : undefined,
      });
      const changed = new Map<string, string>();
      if (!remove) for (const [id, text] of notes) {
        if (positions.has(id) && text !== (edges.get(id)?.data?.properties?.ReviewContext ?? '')) changed.set(id, text);
      }
      onSave({ guide, notes: changed, name: remove ? undefined : name.trim() });
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
    }
  }

  return <div className="review-workspace workflow-author" role="dialog" tabIndex={-1} aria-modal="true" aria-labelledby={title}
    onKeyDown={event => {
      event.stopPropagation();
      if (event.key === 'Escape') {
        event.preventDefault();
        if (playing) player.stop(); else if (removing) setRemoving(false); else onClose();
      }
      if (event.metaKey || event.ctrlKey) {
        if (event.key.toLowerCase() === 's') { event.preventDefault(); save(); }
        if (event.key.toLowerCase() === 'z' && !playing && !removing && !(event.target as Element).matches('input, textarea')) {
          event.preventDefault();
          move(event.shiftKey ? Math.min(sequence.length, count + 1) : Math.max(0, count - 1));
        }
      }
      if (event.key === 'Tab') {
        const controls = [...event.currentTarget.querySelectorAll<HTMLElement>('button:enabled, input:enabled, textarea:enabled, select:enabled, summary, [tabindex="0"]')]
          .filter(item => item.offsetWidth && !item.closest('[inert]'));
        if (event.shiftKey && controls[0] === document.activeElement) { event.preventDefault(); controls.at(-1)?.focus(); }
        else if (!event.shiftKey && controls.at(-1) === document.activeElement) { event.preventDefault(); controls[0]?.focus(); }
      }
    }}>
    <header className="review-header">
      <ForgeMark />
      <h1 id={title}>{editing ? 'Edit workflow' : branching ? 'Branch workflow' : 'Record workflow'}</h1>
      <span className="record-sheet" title={page.name}>{page.name}</span>
      <button className="btn" type="button" onClick={onClose}>Cancel</button>
      <button className="btn btn-primary" type="button" disabled={!canSave} onClick={() => save()}>Save workflow</button>
    </header>
    <div className="record-body">
      <aside className="record-rail" aria-label="Workflow draft">
        <label className="record-name">Workflow name<input className="queue-search" value={name} autoFocus disabled={!!playing}
          onChange={event => { setName(event.target.value); setError(''); }} /></label>
        {error && <p role="alert">{error}</p>}
        {attached && <label className="record-check"><input type="checkbox" checked={approved} onChange={event => setApproved(event.target.checked)} />
          Replace embedded workflows with this copy of the attached paths and detach the ledger. The ledger file stays unchanged.</label>}
        <div className="record-heading"><strong>Steps</strong><span className="outline-count" aria-live="polite">{count}</span>
          <button type="button" className="rail-button" title="Undo step" aria-label="Undo step" disabled={!count || !!playing} onClick={() => move(count - 1)}><UndoIcon /></button>
          <button type="button" className="rail-button" title="Redo step" aria-label="Redo step" disabled={count === sequence.length || !!playing} onClick={() => move(count + 1)}><RedoIcon /></button>
        </div>
        <ol className="outline-list workflow-steps" ref={tape} aria-label="Recorded steps">
          {ids.map((id, index) => {
            const flow = byId.get(id)!;
            return <li key={index} data-past={index < active || undefined}>
              <button type="button" aria-current={index === active ? 'step' : undefined} className={`outline-row${index === active ? ' selected' : ''}`}
                onClick={() => playing ? player.seek(index, false) : setSelected(index)}>
                <span className="outline-pos">{index + 1}</span><span className="outline-body">
                  <span className="outline-name">{flow.name}</span><span className="outline-meta">{flow.source} &rarr; {flow.target}</span>
                </span>
              </button>
            </li>;
          })}
        </ol>
        {!playing && chosen && <>
          {active < count - 1 && <button type="button" className="threat-action" onClick={() => move(active + 1)}>End at step {active + 1}</button>}
          <details className="record-note"><summary>Flow note &middot; shared</summary>
            <label>Review context for {byId.get(chosen.id)?.name}
              <textarea className="queue-search" rows={3} value={notes.get(chosen.id) ?? chosen.data?.properties?.ReviewContext ?? ''}
                onChange={event => setNotes(new Map(notes).set(chosen.id, event.target.value))} /></label>
          </details>
        </>}
        {!playing && <>
          <div className="record-heading"><strong>{last ? `Next from ${byId.get(last)?.target}` : 'First flow'}</strong><span className="outline-count">{choices.size}</span></div>
          {choices.size > 5 && <input type="search" className="queue-search" placeholder="Find a flow" aria-label="Find next flow" value={query} onChange={event => setQuery(event.target.value)} />}
          <div className="record-choices" role="group" aria-label="Available flows">
            {matches.map(id => {
              const flow = byId.get(id)!;
              return <button type="button" key={id} className="outline-row" title={id} onClick={() => add(id)}
                onMouseEnter={() => setHover(id)} onMouseLeave={() => setHover(undefined)} onFocus={() => setHover(id)} onBlur={() => setHover(undefined)}>
                <StudioIcon name="plus" /><span className="outline-body"><span className="outline-name">{flow.name}</span>
                  <span className="outline-meta">{flow.source} &rarr; {flow.target}</span></span>
                {edges.get(id)?.data?.properties?.Alias && <small>{edges.get(id)?.data?.properties?.Alias}</small>}
              </button>;
            })}
            {!matches.length && <p className="outline-empty">{query ? 'No matching flows.' : 'No outgoing flows.'}</p>}
          </div>
          {branching && source && <label className="record-check"><input type="checkbox" checked={related} onChange={event => setRelated(event.target.checked)} />
            Link from {source.name} as a related view</label>}
          {others.length > 0 && <details className="record-links"><summary>Linked workflows ({links.length})</summary>
            {others.map((path, index) => <label key={index}>{path.name}
              <select className="outline-order" value={links.find(link => link.path === path.name)?.kind ?? ''} onChange={event => {
                const kind = event.target.value as WorkflowLink['kind'] | '';
                const next = links.filter(link => link.path !== path.name);
                if (kind) next.push({ kind, path: path.name });
                setLinks(next);
              }}><option value="">No link</option><option value="continues-on">Continues on</option><option value="related-view">Related view</option></select>
            </label>)}
          </details>}
          {editing && (removing ? <div className="record-remove" role="alert">
            <p>Remove {editing.name} and {incoming?.length} incoming links? Diagram flows stay in the model.</p>
            <button className="btn" type="button" onClick={() => setRemoving(false)}>Keep workflow</button>
            <button className="btn btn-danger" type="button" onClick={() => save(true)}>Confirm removal</button>
          </div> : <button className="threat-action" type="button" disabled={!approved} onClick={() => setRemoving(true)}>Delete workflow</button>)}
        </>}
      </aside>
      <div className="canvas" data-walking={playing ? 'true' : undefined}>
        {!playing && <div className="record-key">
          <span>Recorded</span><span>Available</span>
          <button ref={preview} type="button" className="btn walk-start" disabled={!count} onClick={() => player.start(page.id, ids)}><StudioIcon name="play" />Preview</button>
        </div>}
        <div className="review-canvas canvas-flow">
          <TraceContext.Provider value={traceRoute(player, playing)}>
            <FlowRecordingContext.Provider value={playing ? undefined : { choices, positions, highlighted: hover ?? chosen?.id,
              destination: last ? edges.get(last)?.target : undefined, add }}>
              <ReactFlowProvider><ReviewCanvas canvasId="workflow-draft" theme={theme} page={diagram}
                ids={playing && player.follow ? [player.current.source, player.current.target] : []} /></ReactFlowProvider>
            </FlowRecordingContext.Provider>
          </TraceContext.Provider>
        </div>
        {playing && <WalkthroughBar player={player} flow={playing} onClose={player.stop} />}
      </div>
    </div>
  </div>;
}

import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { StudioIcon } from './icons';
import { buildLens, LENSES, lensColors, type Lens, type LensInput, type LensStatus } from './lens';
import { analysisScope } from './mapping';

const icons = { Architecture: 'boxes', Trust: 'shieldid', Identity: 'key', Data: 'database', Protection: 'firewall',
  Evidence: 'journal', Changes: 'exchange', Decisions: 'inspect' } as const;

const captions = {
  Architecture: 'All components and flows', Trust: 'Flows crossing trust boundaries', Identity: 'Principals, authentication and access',
  Data: 'Flow classifications and data stores', Protection: 'Recorded controls and transport', Evidence: 'Direct citations by component and flow',
  Changes: 'Changes from the baseline', Decisions: 'Threats and decisions',
};

export function useDiagramLens(documentKey: symbol, input: LensInput) {
  const { pageId, nodes, edges, projection, outline, citations, decisions, currentThreats, comparison, implicit } = input;
  const [choice, setChoice] = useState<{ documentKey: symbol; pageId?: string; lens: Lens; filter?: LensStatus; search?: string }>(
    { documentKey, pageId, lens: 'Architecture' });
  const { lens, filter, search = '' } = choice;
  const choose = (next: Lens) => setChoice({ documentKey, pageId, lens: next });
  if (choice.documentKey !== documentKey) choose('Architecture');
  else if (choice.pageId !== pageId) choose(lens);

  const ids = lens === 'Decisions' && (decisions?.length || currentThreats?.length) && crypto.subtle
    ? JSON.stringify([...nodes, ...edges].map(item => item.id)) : '';
  const [resolved, setResolved] = useState<{ ids: string; scopes: Map<string, string> }>();
  useEffect(() => {
    if (!ids || resolved?.ids === ids) return;
    let current = true;
    void analysisScope(JSON.parse(ids)).then(scopes => { if (current) setResolved({ ids, scopes }); });
    return () => { current = false; };
  }, [ids, resolved]);
  const scopes = resolved?.ids === ids ? resolved.scopes : undefined;
  const view = useMemo(() => buildLens(lens, { pageId, nodes, edges, projection, outline, citations, decisions, currentThreats, comparison, implicit, scopes }, filter, search),
    [lens, pageId, nodes, edges, projection, outline, citations, decisions, currentThreats, comparison, implicit, scopes, filter, search]);
  return { view, choose, search, pending: !!ids && !scopes, hasCitations: !!citations, analyzed: !!currentThreats, comparison,
    setFilter: (value?: LensStatus) => setChoice({ ...choice, filter: value }),
    setSearch: (value: string) => setChoice({ ...choice, search: value }) };
}

export function LensPicker({ controller, onSelect, onCompare, onAttach, baseline, stale, evidenceError, paused }: {
  controller: ReturnType<typeof useDiagramLens>;
  onSelect: (ids: string[]) => void;
  onCompare?: (() => void) | null;
  onAttach?: () => void;
  baseline?: string;
  stale?: boolean;
  evidenceError?: string;
  paused?: boolean;
}) {
  const { view, search, pending, comparison } = controller;
  const { lens, active, counts, entries } = view;
  const [open, setOpen] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const picker = useRef<HTMLDivElement>(null);
  const panelId = useId();
  const filtered = !!active || !!search.trim();
  const count = entries.length;
  const unavailable = (lens === 'Changes' && !comparison) || (lens === 'Evidence' && !controller.hasCitations);
  const summary = `${lens} lens details, ${unavailable ? 'unavailable' : `${count} ${count === 1 ? 'match' : 'matches'}`}`;
  const close = () => { setOpen(false); trigger.current?.focus({ preventScroll: true }); };
  useEffect(() => {
    if (!open) return;
    const dismiss = (event: PointerEvent) => { if (!picker.current?.contains(event.target as Node)) setOpen(false); };
    document.addEventListener('pointerdown', dismiss);
    return () => document.removeEventListener('pointerdown', dismiss);
  }, [open]);
  useEffect(() => { if (paused) setOpen(false); }, [paused]);

  return <div ref={picker} className="lens-picker" data-active={lens !== 'Architecture' || undefined}
    onBlur={event => { if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false); }}
    onKeyDown={event => {
      if (event.key === 'Escape' && open) { event.preventDefault(); event.stopPropagation(); close(); }
    }}>
    <label className="lens-choice" title={paused ? 'Lens paused during playback' : `Architectural lens: ${captions[lens]}`}>
      <StudioIcon name={icons[lens]} />
      <select aria-label="Architectural lens" value={lens} disabled={paused} onChange={event => {
        const next = event.target.value as Lens;
        controller.choose(next);
        setOpen((next === 'Changes' && !comparison) || (next === 'Evidence' && !controller.hasCitations));
      }}>
        {LENSES.filter(name => name !== 'Changes' || onCompare !== undefined).map(name => <option key={name}>{name}</option>)}
      </select>
    </label>
    {lens !== 'Architecture' && <button ref={trigger} type="button" className="lens-tally" aria-haspopup="dialog"
      aria-expanded={open} aria-controls={open ? panelId : undefined} aria-label={summary} data-filtered={filtered || undefined}
      disabled={paused} title={filtered ? `Filtered: ${active ?? ''} ${search}` : summary} onClick={() => setOpen(!open)}>
      {!filtered && counts.size > 0 && counts.size <= 3 && <span className="lens-key" aria-hidden="true">
        {[...counts].map(([status, total]) => <span key={status} data-lens-tone={lensColors[status]}>{status}{counts.size > 1 && <b>{total}</b>}</span>)}
      </span>}
      <span>{pending ? '...' : unavailable ? 'N/A' : count}</span><StudioIcon name="inspect" />
    </button>}
    {open && !paused && lens !== 'Architecture' && <section id={panelId} className="lens-panel" role="dialog" aria-label={`${lens} lens details`}>
      <header><StudioIcon name={icons[lens]} /><strong>{lens}</strong>
        <button type="button" className="rail-button" aria-label="Close lens details" title="Close lens details" onClick={close}>&times;</button>
      </header>
      <p>{lens === 'Decisions' ? controller.analyzed ? 'Current analysis and saved decisions' : 'Saved decisions only' : captions[lens]}</p>
      {lens === 'Changes' && <>
        {comparison ? <>
          <p>Baseline: {baseline}</p>
          {!comparison.findingsAvailable && <p>Findings comparison unavailable.</p>}
          {!comparison.decisionsAvailable && <p>Decision comparison unavailable.</p>}
          {comparison.warnings.map((warning, index) => <p key={index}>{warning}</p>)}
        </> : <p role="status">{!onCompare ? 'Comparison engine unavailable.' : stale ? 'Comparison out of date.' : 'No comparison for the current canvas.'}</p>}
        {onCompare && <button type="button" className="threat-action" onClick={() => { close(); onCompare(); }}>Compare with baseline</button>}
      </>}
      {lens === 'Evidence' && !controller.hasCitations && <>
        <p role="status">{evidenceError ?? (onAttach ? 'No workflow ledger attached.' : 'No citations included in this snapshot.')}</p>
        {onAttach && <button type="button" className="threat-action" onClick={() => { close(); onAttach(); }}>Load workflow paths</button>}
      </>}
      {counts.size > 0 && <>
        <div className="lens-legend" role="group" aria-label="Filter lens matches">
          {[...counts].map(([status, total]) => <button key={status} type="button" data-lens-tone={lensColors[status]}
            aria-pressed={active === status} onClick={() => controller.setFilter(active === status ? undefined : status)}>
            {status} <b>{total}</b>
          </button>)}
        </div>
        <input type="search" className="queue-search" aria-label="Search lens matches" placeholder="Search matches" value={search}
          onChange={event => controller.setSearch(event.target.value)} />
      </>}
      <div className="lens-list">
        {entries.map(entry => {
          const body = <><strong>{entry.name}</strong><span>{entry.status}</span>{entry.detail && <small>{entry.detail}</small>}</>;
          return entry.targets.length ? <button type="button" className="detail-row" key={entry.id} data-lens-tone={lensColors[entry.status]}
            onClick={() => { close(); onSelect(entry.targets); }}>{body}</button>
            : <div className="detail-row" key={entry.id} data-lens-tone={lensColors[entry.status]}>{body}</div>;
        })}
        {!count && !pending && !unavailable && <p>{filtered ? 'No matching entries.' : `No ${lens.toLowerCase()} matches on this sheet.`}</p>}
      </div>
    </section>}
  </div>;
}

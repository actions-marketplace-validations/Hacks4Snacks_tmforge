import { Fragment, useEffect, useId, useMemo, useRef, useState } from 'react';
import { StudioIcon } from './icons';
import { compareNatural, type SearchItem } from './outline';
export type { SearchItem } from './outline';

const KIND_LABEL: Record<string, string> = {
  process: 'Process',
  datastore: 'Data store',
  external: 'External',
  boundary: 'Trust boundary',
  flow: 'Flow',
};

/** How many matches to show at once, to keep the dropdown bounded on large models. */
const MAX_RESULTS = 12;

interface SearchAction {
  name: string;
  run: () => void;
}

/**
 * A canvas search box: type to find any placed element or flow across every page and jump to it —
 * switching pages, selecting it, and framing it in view. This extends the palette's stencil search
 * from the catalog to the model's own contents, and reuses the same jump-to affordance the analysis
 * panel already offers for findings.
 */
export function CanvasSearch({ items, onJump, actions = [], shortcut = false }: {
  items: SearchItem[];
  onJump: (item: SearchItem) => void;
  actions?: SearchAction[];
  shortcut?: boolean;
}) {
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const [flowIndex, setFlowIndex] = useState(false);
  const [browsing, setBrowsing] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const returnFocus = useRef<HTMLElement | null>(null);
  const listId = useId();
  const q = query.trim().toLowerCase();
  const expanded = Boolean(q) || flowIndex || (browsing && actions.length > 0);

  useEffect(() => {
    if (!shortcut) return;
    const focusSearch = (event: KeyboardEvent) => {
      const field = input.current;
      if (!field || event.defaultPrevented || event.isComposing || event.altKey || event.shiftKey
        || !(event.metaKey || event.ctrlKey) || event.key.toLowerCase() !== 'k' || field.checkVisibility?.() === false) return;
      event.preventDefault();
      if (document.activeElement instanceof HTMLElement && document.activeElement !== field) returnFocus.current = document.activeElement;
      setFlowIndex(false);
      setBrowsing(true);
      setActive(0);
      field.focus();
      field.select();
    };
    window.addEventListener('keydown', focusSearch);
    return () => window.removeEventListener('keydown', focusSearch);
  }, [shortcut]);

  const objects = useMemo(() => {
    if (!q && !flowIndex) {
      return [];
    }
    const terms = q.split(/\s+/);
    const filtered = items.filter(item => {
      if (flowIndex && item.kind !== 'flow') return false;
      const description = [item.name, KIND_LABEL[item.kind] ?? item.kind, item.pageName, item.alias, item.endpoints].join(' ').toLowerCase();
      return terms.every(term => /^f\d+$/.test(term)
        ? item.kind === 'flow' && [item.alias, item.id, item.name.match(/^F\d+\b/i)?.[0]].some(id => id?.toLowerCase() === term)
        : description.includes(term));
    });
    const address = terms.find(term => /^f\d+$/.test(term));
    const stableMatch = (item: SearchItem) => (item.alias || item.id).toLowerCase() === address;
    return address || flowIndex ? filtered.sort((left, right) => Number(stableMatch(right)) - Number(stableMatch(left))
      || compareNatural(left.alias || left.name, right.alias || right.name) || compareNatural(left.pageName, right.pageName)) : filtered;
  }, [items, q, flowIndex]);

  const words = q.split(/\s+/);
  const commands = expanded && !flowIndex ? actions.filter(action => words.every(word => action.name.toLowerCase().includes(word))) : [];
  const matches = commands.length ? [...objects, ...commands] : objects;
  const selected = Math.min(active, Math.max(0, matches.length - 1));
  const start = Math.floor(selected / MAX_RESULTS) * MAX_RESULTS;
  const visible = matches.slice(start, start + MAX_RESULTS);
  const firstCommand = visible.findIndex(item => 'run' in item);
  const selectedId = matches.length ? `${listId}-${selected}` : undefined;
  useEffect(() => {
    if (selectedId) document.getElementById(selectedId)?.scrollIntoView?.({ block: 'nearest' });
  }, [selectedId]);

  const close = () => { setBrowsing(false); setFlowIndex(false); setQuery(''); setActive(0); };
  const jump = (item: SearchItem | SearchAction) => {
    close();
    returnFocus.current = null;
    if ('run' in item) item.run();
    else onJump(item);
  };

  return (
    <div className="canvas-search" onBlur={event => {
      if (!event.currentTarget.contains(event.relatedTarget)) { close(); returnFocus.current = null; }
    }}>
      <div className="canvas-search-field">
      <StudioIcon name="search" />
      <input
        ref={input}
        className="canvas-search-input"
        type="search"
        role="combobox"
        aria-autocomplete="list"
        aria-expanded={expanded}
        aria-controls={expanded ? listId : undefined}
        aria-activedescendant={selectedId}
        placeholder={flowIndex ? 'Find a flow' : actions.length ? 'Search Studio' : 'Find element or flow'}
        aria-label={flowIndex ? 'Search model-wide flow index' : actions.length ? 'Search model and actions' : 'Find an element or flow on the canvas'}
        aria-keyshortcuts={shortcut ? 'Control+k Meta+k' : undefined}
        title={shortcut ? 'Search model and actions (Ctrl/Cmd+K)' : undefined}
        value={query}
        onClick={() => setBrowsing(true)}
        onChange={(event) => { setActive(0); setQuery(event.target.value); }}
        onKeyDown={(event) => {
          if (event.nativeEvent.isComposing) return;
          if (!expanded && actions.length && event.key === 'ArrowDown') {
            event.preventDefault();
            setBrowsing(true);
          } else if (event.key === 'Enter' && matches[selected]) {
            event.preventDefault();
            if (!event.repeat) jump(matches[selected]);
          } else if (matches.length && ['ArrowDown', 'ArrowUp', 'PageDown', 'PageUp', 'Home', 'End'].includes(event.key)) {
            event.preventDefault();
            const step = event.key === 'ArrowDown' ? 1 : event.key === 'ArrowUp' ? -1 : event.key === 'PageDown' ? MAX_RESULTS : -MAX_RESULTS;
            setActive(event.key === 'Home' ? 0 : event.key === 'End' ? matches.length - 1 : Math.max(0, Math.min(matches.length - 1, selected + step)));
          } else if (event.key === 'Escape') {
            event.preventDefault();
            close();
            returnFocus.current?.focus({ preventScroll: true });
            returnFocus.current = null;
          }
        }}
      />
      <button type="button" className="flow-index-toggle" aria-label="Go to flow" aria-pressed={flowIndex} title="Go to flow across sheets"
        onClick={() => { input.current?.focus(); setBrowsing(false); setFlowIndex(!flowIndex); setQuery(''); setActive(0); }}>F#</button>
      </div>
      {expanded ? (
        <div className="canvas-search-results">{flowIndex && <div className="flow-index-heading">Flow index <span>{matches.length}</span></div>}
        <ul id={listId} role="listbox" aria-label={flowIndex ? 'Flow index' : actions.length ? 'Model and actions' : 'Matching objects'}>
          {matches.length === 0 ? (
            <li className="canvas-search-empty">No matches</li>
          ) : (
            visible.map((item, index) => (
              <Fragment key={'run' in item ? `action:${item.name}` : `${item.pageId}:${item.id}`}>
                {index === firstCommand && <li role="presentation" className="canvas-search-heading">Actions</li>}
                <li role="option" id={`${listId}-${start + index}`} aria-selected={start + index === selected}
                  className="canvas-search-item" onMouseDown={event => event.preventDefault()} onClick={() => jump(item)}>
                  {'run' in item ? <span className="canvas-search-action">{item.name}</span> : <>
                    <span className="canvas-search-name">{item.name}</span>
                    <span className="canvas-search-meta">
                      {KIND_LABEL[item.kind] ?? item.kind} · {item.pageName}
                      {item.alias && !item.name.toLowerCase().startsWith(`${item.alias.toLowerCase()}:`) && ` · ${item.alias}`}
                    </span>
                    {item.endpoints && <span className="canvas-search-meta">{item.endpoints}</span>}
                  </>}
                </li>
              </Fragment>
            ))
          )}
        </ul>{matches.length > MAX_RESULTS && <div className="search-paging">
          <button type="button" className="btn btn-icon" aria-label="Previous matches" title="Previous matches" disabled={!start} onMouseDown={event => event.preventDefault()} onClick={() => setActive(start - MAX_RESULTS)}>‹</button>
          <span aria-live="polite">{start + 1}-{start + visible.length} of {matches.length}</span>
          <button type="button" className="btn btn-icon" aria-label="Next matches" title="Next matches" disabled={start + visible.length === matches.length} onMouseDown={event => event.preventDefault()} onClick={() => setActive(start + MAX_RESULTS)}>›</button>
        </div>}</div>
      ) : null}
    </div>
  );
}

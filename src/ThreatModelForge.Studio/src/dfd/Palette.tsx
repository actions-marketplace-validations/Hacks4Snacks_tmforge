import { useEffect, useId, useState, type Ref } from 'react';
import { RailIcon, StencilIcon } from './icons';
import type { PackInfo, StencilInfo } from './engineClient';

interface PaletteProps {
  minimized: boolean;
  onToggleSize: () => void;
  stencils: StencilInfo[];
  packs: PackInfo[];
  /** Ids of recently placed stencils, most recent first. */
  recentIds: string[];
  /** Ids of favorited (starred) stencils, most recent first. */
  favoriteIds: string[];
  /** Ids of packs the user has hidden. */
  disabledPacks: string[];
  onTogglePack: (packId: string) => void;
  onToggleFavorite: (stencilId: string) => void;
  onPlace: (stencil: StencilInfo) => void;
  searchRef?: Ref<HTMLInputElement>;
}

/** Groups stencils by category, preserving the catalog's insertion order. */
function groupByCategory(stencils: StencilInfo[]): [string, StencilInfo[]][] {
  const groups = new Map<string, StencilInfo[]>();
  for (const stencil of stencils) {
    const list = groups.get(stencil.category);
    if (list) {
      list.push(stencil);
    } else {
      groups.set(stencil.category, [stencil]);
    }
  }
  return [...groups.entries()];
}

/** Groups stencils by pack (ordered by the pack list), then by category within each pack. */
function groupByPack(
  stencils: StencilInfo[],
  packs: PackInfo[],
): { pack: PackInfo; categories: [string, StencilInfo[]][]; count: number }[] {
  const byPack = new Map<string, StencilInfo[]>();
  for (const stencil of stencils) {
    const list = byPack.get(stencil.pack);
    if (list) {
      list.push(stencil);
    } else {
      byPack.set(stencil.pack, [stencil]);
    }
  }

  const known = packs.filter((p) => byPack.has(p.id));
  const extras: PackInfo[] = [...byPack.keys()]
    .filter((id) => !packs.some((p) => p.id === id))
    .map((id) => ({ id, name: id, count: 0 }));

  return [...known, ...extras].map((pack) => {
    const items = byPack.get(pack.id) ?? [];
    return { pack, categories: groupByCategory(items), count: items.length };
  });
}

function searchText(value: string): string {
  return value.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
}

function rankedMatches(stencils: StencilInfo[], packNames: Map<string, string>, query: string): StencilInfo[] {
  const phrase = searchText(query);
  if (!phrase) return [];
  const words = [...new Set(phrase.split(' '))];
  return stencils.flatMap(stencil => {
    const name = searchText(stencil.label), id = searchText(stencil.id);
    const aliases = searchText([stencil.id, stencil.pack, packNames.get(stencil.pack), stencil.category, ...stencil.tags].join(' '));
    const haystack = `${name} ${aliases} ${searchText(stencil.blurb)}`;
    if (!words.every(word => haystack.includes(word))) return [];
    const parts = name.split(' ');
    return [{ stencil, exact: Number(name === phrase || id === phrase),
      nameHits: words.filter(word => name.includes(word)).length,
      wholeWords: words.filter(word => parts.includes(word)).length,
      aliasHits: words.filter(word => aliases.includes(word)).length, length: parts.length }];
  }).sort((left, right) => right.exact - left.exact || right.nameHits - left.nameHits || right.wholeWords - left.wholeWords
    || right.aliasHits - left.aliasHits || (left.nameHits ? left.length - right.length : 0))
    .map(match => match.stencil);
}

/** A single draggable stencil. The canvas reads the stencil id from the drag payload on drop. */
function StencilItem({
  stencil,
  isFavorite,
  onToggleFavorite,
  onPlace,
  result,
}: {
  stencil: StencilInfo;
  isFavorite: boolean;
  onToggleFavorite: (stencilId: string) => void;
  onPlace: (stencil: StencilInfo) => void;
  result?: { id: string; pack: string; current: boolean; activate: () => void };
}) {
  return (
    <div className="stencil" id={result?.id} data-current={result?.current || undefined} onFocus={result?.activate}>
      <button type="button" className="stencil-place" draggable aria-label={`Place ${stencil.label}`} aria-current={result?.current || undefined}
        title={result ? `${stencil.label} · ${result.pack}: ${stencil.blurb}` : `Place ${stencil.label}: ${stencil.blurb}`}
        onClick={() => onPlace(stencil)} onDragStart={event => {
          event.dataTransfer.setData('application/tmforge-stencil', stencil.id);
          event.dataTransfer.effectAllowed = 'move';
        }}>
        <span className={`stencil-glyph glyph-${stencil.base}`} aria-hidden>
          <StencilIcon id={stencil.id} base={stencil.base} size={20} />
        </span>
        <span className="stencil-text">
          <span className="stencil-label">{stencil.label}</span>
          {result && <span className="stencil-blurb">{result.pack}</span>}
        </span>
      </button>
      <button
        type="button"
        className={`stencil-fav${isFavorite ? ' is-fav' : ''}`}
        draggable={false}
        aria-pressed={isFavorite}
        aria-label={isFavorite ? `Remove ${stencil.label} from favorites` : `Add ${stencil.label} to favorites`}
        title={isFavorite ? 'Unfavorite' : 'Favorite'}
        onClick={(e) => {
          e.stopPropagation();
          onToggleFavorite(stencil.id);
        }}
      >
        {isFavorite ? '\u2605' : '\u2606'}
      </button>
    </div>
  );
}

/** Left sidebar: searchable, collapsible catalog with pack toggles, favorites, and recents. */
export function Palette({
  minimized,
  onToggleSize,
  stencils,
  packs,
  recentIds,
  favoriteIds,
  disabledPacks,
  onTogglePack,
  onToggleFavorite,
  onPlace,
  searchRef,
}: PaletteProps) {
  const [query, setQuery] = useState('');
  const [activeId, setActiveId] = useState<string | null>(null);
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>(() => ({ generic: Boolean(recentIds.length || favoriteIds.length) }));
  const [packsOpen, setPacksOpen] = useState(false);
  const packsId = useId();
  const resultsId = useId();
  const hiddenCount = packs.filter(pack => disabledPacks.includes(pack.id)).length;

  const searching = query.trim().length > 0;

  const disabled = new Set(disabledPacks);
  const favorites = new Set(favoriteIds);

  // Only stencils from enabled packs are shown anywhere (groups, favorites, recents).
  const enabled = stencils.filter((s) => !disabled.has(s.pack));
  const enabledById = new Map(enabled.map((s) => [s.id, s]));

  const packNames = new Map(packs.map(pack => [pack.id, pack.name]));
  const results = searching ? rankedMatches(enabled, packNames, query) : [];
  const activeIndex = Math.max(0, results.findIndex(stencil => stencil.id === activeId));
  const activeResult = results[activeIndex];
  const activeRowId = activeResult ? `${resultsId}-${activeResult.id}` : undefined;
  useEffect(() => {
    if (activeRowId && document.activeElement?.getAttribute('aria-controls') === resultsId) {
      document.getElementById(activeRowId)?.scrollIntoView?.({ block: 'nearest' });
    }
  }, [activeRowId, query, resultsId]);
  const packGroups = searching ? [] : groupByPack(enabled, packs);

  const resolve = (ids: string[]) =>
    ids.map((id) => enabledById.get(id)).filter((s): s is StencilInfo => Boolean(s));

  // Favorites + recents are shortcuts over the enabled catalog; hidden while searching.
  const favoriteStencils = searching ? [] : resolve(favoriteIds);
  const recentStencils = searching ? [] : resolve(recentIds.filter((id) => !favorites.has(id)));

  const toggle = (packId: string) =>
    setCollapsed((prev) => ({ ...prev, [packId]: !(prev[packId] ?? true) }));

  const toggleSize = <button type="button" className="rail-button palette-toggle" aria-expanded={!minimized}
    aria-label={minimized ? 'Expand stencils' : 'Collapse stencils'} title={minimized ? 'Expand stencils' : 'Collapse stencils'}
    onClick={onToggleSize}><RailIcon /></button>;

  if (minimized) {
    const shortcuts = new Set([...resolve(favoriteIds), ...enabled.filter(stencil => stencil.pack === 'generic')]);
    return (
      <aside className="palette palette-rail" aria-label="Stencils">
        <div className="palette-heading">{toggleSize}</div>
        {[...shortcuts].map(stencil => <StencilItem key={stencil.id} stencil={stencil} isFavorite={favorites.has(stencil.id)}
          onPlace={onPlace} onToggleFavorite={onToggleFavorite} />)}
      </aside>
    );
  }

  return (
    <aside className="palette" aria-label="Stencils">
      <div className="palette-heading">
        {toggleSize}
        <h2 className="palette-title">Stencils</h2>
        {(packs.length > 1 || hiddenCount > 0) && <button type="button" className="btn packs-filter" aria-expanded={packsOpen} aria-controls={packsId}
          onClick={() => setPacksOpen(open => !open)}>Packs{hiddenCount > 0 ? ` (${packs.length - hiddenCount}/${packs.length})` : ''} <span aria-hidden>▾</span></button>}
      </div>
      <input
        ref={searchRef}
        className="palette-search"
        type="search"
        placeholder="Search stencils"
        value={query}
        aria-controls={searching ? resultsId : undefined}
        aria-describedby={searching ? `${resultsId}-status` : undefined}
        onChange={event => { setQuery(event.target.value); setActiveId(null); }}
        onKeyDown={event => {
          if (!searching || event.nativeEvent.isComposing || event.altKey || event.ctrlKey || event.metaKey) return;
          if (event.key === 'Escape') {
            event.preventDefault(); event.stopPropagation(); setQuery(''); setActiveId(null);
          } else if (activeResult && (event.key === 'ArrowDown' || event.key === 'ArrowUp')) {
            event.preventDefault();
            const index = Math.max(0, Math.min(results.length - 1, activeIndex + (event.key === 'ArrowDown' ? 1 : -1)));
            setActiveId(results[index].id);
          } else if (event.key === 'Enter' && activeResult) {
            event.preventDefault();
            if (!event.repeat) onPlace(activeResult);
          }
        }}
        aria-label="Search stencils"
      />

      {packsOpen && (
        <div id={packsId} className="palette-packs" role="group" aria-label="Show or hide stencil packs">
          {packs.map((p) => {
            const on = !disabled.has(p.id);
            return (
              <button
                key={p.id}
                type="button"
                className={`pack-chip${on ? ' on' : ''}`}
                aria-pressed={on}
                title={`${on ? 'Hide' : 'Show'} the ${p.name} pack (${p.count})`}
                onClick={() => onTogglePack(p.id)}
              >
                {p.name}
              </button>
            );
          })}
        </div>
      )}

      {favoriteStencils.length > 0 && (
        <div className="palette-group">
          <h3 className="palette-group-title">Favorites</h3>
          {favoriteStencils.map((s) => (
            <StencilItem key={`fav-${s.id}`} stencil={s} isFavorite onToggleFavorite={onToggleFavorite} onPlace={onPlace} />
          ))}
        </div>
      )}

      {recentStencils.length > 0 && (
        <div className="palette-group">
          <h3 className="palette-group-title">Recently used</h3>
          {recentStencils.map((s) => (
            <StencilItem
              key={`recent-${s.id}`}
              stencil={s}
              onPlace={onPlace}
              isFavorite={favorites.has(s.id)}
              onToggleFavorite={onToggleFavorite}
            />
          ))}
        </div>
      )}

      {searching ? (
        <div className="palette-results" id={resultsId} role="group" aria-label="Matching stencils">
          <span className={activeResult ? 'studio-sr-only' : 'palette-empty'} id={`${resultsId}-status`} role="status">
            {activeResult ? `${activeResult.label}, ${packNames.get(activeResult.pack) ?? activeResult.pack}, ${activeIndex + 1} of ${results.length}` : `No stencils match “${query.trim()}”.`}
          </span>
          {results.map(stencil => <StencilItem key={stencil.id} stencil={stencil} onPlace={onPlace}
            isFavorite={favorites.has(stencil.id)} onToggleFavorite={onToggleFavorite}
            result={{ id: `${resultsId}-${stencil.id}`, pack: packNames.get(stencil.pack) ?? stencil.pack,
              current: activeResult?.id === stencil.id, activate: () => setActiveId(stencil.id) }} />)}
        </div>
      ) : packGroups.length === 0 ? (
        <p className="palette-empty">All stencil packs are hidden.</p>
      ) : (
        packGroups.map(({ pack, categories, count }) => {
          const isCollapsed = collapsed[pack.id] ?? true;
          const showSubheads = categories.length > 1;
          return (
            <div className="palette-pack" key={pack.id}>
              <button
                type="button"
                className="palette-group-toggle"
                aria-expanded={!isCollapsed}
                onClick={() => toggle(pack.id)}
              >
                <span className="palette-caret" aria-hidden>
                  {isCollapsed ? '▸' : '▾'}
                </span>
                <span className="palette-group-title">{pack.name}</span>
                <span className="palette-group-count">{count}</span>
              </button>
              {!isCollapsed &&
                categories.map(([category, items]) => (
                  <div className="palette-subgroup" key={category}>
                    {showSubheads && <div className="palette-subhead">{category}</div>}
                    {items.map((s) => (
                      <StencilItem
                        key={s.id}
                        stencil={s}
                        onPlace={onPlace}
                        isFavorite={favorites.has(s.id)}
                        onToggleFavorite={onToggleFavorite}
                      />
                    ))}
                  </div>
                ))}
            </div>
          );
        })
      )}

    </aside>
  );
}

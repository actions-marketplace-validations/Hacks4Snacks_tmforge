import { useLayoutEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { Background, BackgroundVariant, ConnectionMode, Controls, ReactFlow, ReactFlowProvider, useReactFlow, useStore } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import './index.css';
import './App.css';
import './reader.css';
import type { InteractiveSnapshot } from './dfd/interactive';
import { analysisScope, flowLaneOffsets, pagesFromModel, scopeKey, threatTargets } from './dfd/mapping';
import { ForgeMark, StudioIcon } from './dfd/icons';
import { DetailContext, DiagramDetail, DiagramNode, findZone, useDiagramDetail } from './dfd/DiagramDetail';
import { LensPicker, useDiagramLens } from './dfd/DiagramLens';
import { zoneMembers } from './dfd/detail';
import { CanvasSearch } from './dfd/CanvasSearch';
import { ComponentExplorer, ThreatDetails, type ExploreOptions } from './dfd/ComponentExplorer';
import { ThreatsPanel } from './dfd/ThreatsPanel';
import { ModelOutline, WorkflowNavigator } from './dfd/ModelOutline';
import { buildOutline, buildReviewIndex, componentConnections, resolveEmbeddedPaths, styleBoundaries, zoneTree,
  type OutlineOrder, type SearchItem } from './dfd/outline';
import { DfdReadOnlyContext } from './dfd/editorContext';
import { TrustBoundaryNode } from './dfd/nodes/TrustBoundaryNode';
import { FlowEdge, FlowLanesContext } from './dfd/edges/FlowEdge';
import { TraceContext, WalkthroughBar, routeBounds, routeScene, traceRoute, useWalkthrough } from './dfd/Walkthrough';
import { useLabelPreview } from './dfd/useLabelPreview';
import type { DfdEdge, DfdNode } from './dfd/types';

const nodeTypes = { process: DiagramNode, external: DiagramNode, datastore: DiagramNode, boundary: TrustBoundaryNode };
const edgeTypes = { flow: FlowEdge };
const documentKey = Symbol();
const snapshot: InteractiveSnapshot = JSON.parse(document.getElementById('tmforge-snapshot')!.textContent!);
const { model, analysis, citations } = snapshot;
const pages = pagesFromModel(model);
const index = buildReviewIndex(pages);
const scopeOptions = index.items.map(item => ({ ...item, label: `${item.name} / ${item.kind} / ${item.pageName}` }));
const subjects = new Map(index.items.map(item => [item.id, item]));
const paths = model.workflowGuide ? resolveEmbeddedPaths(model.workflowGuide, index.flows) : [];
const workflows = { paths, visible: paths.length > 0, error: undefined };
const ledger = citations && { citations: { elements: new Map(citations.elements), flows: new Map(citations.flows), paths: citations.paths } };
const review = { triage: model.threats ?? [], threats: analysis?.threats ?? [], findings: analysis?.findings ?? [],
  status: analysis ? 'current' as const : 'not-run' as const, pending: false };
const analyzedIds = new Set(review.threats.map(entry => entry.id));
const saved = review.triage.filter(entry => !analyzedIds.has(entry.id));
const fitOptions = { padding: 0.22, maxZoom: 1.3 };
type Panel = 'Outline' | 'Workflows' | 'Threats' | 'Model' | 'Details';
const panels: Panel[] = ['Outline'];
if (paths.length) panels.push('Workflows');
panels.push('Threats', 'Model');
document.title = `${snapshot.title} | TMForge`;

function Register({ onSelect }: { onSelect: (ids: string[]) => void }) {
  const [query, setQuery] = useState('');
  const matches = saved.filter(entry => [entry.id, entry.category, entry.state, entry.title, entry.description, entry.mitigation,
    entry.justification, ...threatTargets(entry).map(id => subjects.get(id)?.name ?? id)]
    .some(value => value?.toLowerCase().includes(query.trim().toLowerCase())));
  return <>
    {analysis && <ThreatsPanel pages={pages} threats={review.threats} findings={review.findings}
      onSelect={onSelect} scopeOptions={scopeOptions} offPageLabel={() => undefined} />}
    {(!analysis || saved.length > 0) && <section className="reader-detail">
      <h3>Saved decisions ({saved.length})</h3>
      {!analysis && <p>No analysis results included.</p>}
      {saved.length > 0 && <input type="search" className="queue-search" aria-label="Search saved decisions" placeholder="Search decisions"
        value={query} onChange={event => setQuery(event.target.value)} />}
      {query && !matches.length && <p>No matching decisions.</p>}
      {matches.map(entry => {
        const ids = threatTargets(entry);
        const targets = ids.flatMap(id => subjects.get(id) ?? []);
        return <section key={entry.id}>
          <ThreatDetails entry={entry} subject={targets.map(item => item.name).join(', ') || (ids.length ? 'Unresolved scope' : 'Model-wide')} />
          {targets.length > 0 && <button className="threat-action" onClick={() => onSelect(ids)}>Show on diagram</button>}
        </section>;
      })}
    </section>}
  </>;
}

function Properties({ values }: { values?: Record<string, string | null | undefined> }) {
  const rows = Object.entries(values ?? {}).filter(([, value]) => value);
  return rows.length ? <dl className="reader-properties">{rows.map(([key, value]) =>
    <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}</dl> : null;
}

function RelatedResults({ id, name }: { id: string; name: string }) {
  return <>
    {review.threats.filter(entry => entry.elementIds.includes(id)).map(entry => <ThreatDetails key={entry.id} entry={entry} subject={name} />)}
    {saved.filter(entry => threatTargets(entry).includes(id)).map(entry => <ThreatDetails key={entry.id} entry={entry} subject={name} />)}
    {review.findings.filter(entry => entry.elementIds.includes(id)).map(entry => <p key={entry.id}>{entry.ruleId} &middot; {entry.severity}: {entry.message}</p>)}
  </>;
}

function Reader() {
  const [pageId, setPageId] = useState(snapshot.pageId);
  const [dark, setDark] = useState(document.documentElement.dataset.theme === 'dark');
  const page = pages.find(item => item.id === pageId) ?? pages[0];
  const [panel, setPanel] = useState<Panel | null>(() => matchMedia('(max-width: 880px)').matches ? null : paths.length ? 'Workflows' : 'Outline');
  const [selected, setSelected] = useState<string>();
  const [scope, setScope] = useState<string[]>([]);
  const [order, setOrder] = useState<OutlineOrder>('model');
  const [crossings, setCrossings] = useState(false);
  const [options, setOptions] = useState<ExploreOptions>({ direction: 'out', depth: 1 });
  const pane = useRef<HTMLDivElement>(null);
  const sidebar = useRef<HTMLElement>(null);
  const width = useStore(state => state.width), height = useStore(state => state.height);
  const { fitBounds, fitView } = useReactFlow();
  const outline = useMemo(() => buildOutline(page.nodes, page.edges, order), [page, order]);
  const flows = crossings ? outline.flows.filter(flow => flow.crossings.length) : outline.flows;
  const node = page.nodes.find(item => item.id === selected);
  const edge = page.edges.find(item => item.id === selected);
  const flow = edge && outline.flows.find(item => item.id === edge.id);
  const player = useWalkthrough(documentKey, 'snapshot', page.id, page.edges, model.workflowGuide, true, panel === 'Workflows');
  const walking = Boolean(player.current);
  const focused = player.active?.path !== undefined && player.focus;
  const connections = useMemo(() => node && node.type !== 'boundary' && panel === 'Details' && !walking
    ? componentConnections(outline.groups, page.edges, node.id, options.direction, options.depth) : undefined,
  [node, panel, walking, outline, page, options]);
  const scene = useMemo(() => {
    if (focused) return routeScene(page.nodes, page.edges, outline, player.endpoints, player.route);
    if ((!selected && !scope.length) || walking) return { ...page, outline };
    const ids = new Set(selected ? [selected] : scope);
    for (const link of page.edges) if (ids.has(link.id)) { ids.add(link.source); ids.add(link.target); }
    return { outline,
      nodes: page.nodes.map(item => ({ ...item, selected: ids.has(item.id), className: scope.length && ids.has(item.id) ? 'flagged' : undefined })),
      edges: page.edges.map(item => ({ ...item, selected: ids.has(item.id), className: scope.length && ids.has(item.id) ? 'flagged' : undefined })) };
  }, [focused, page, outline, player.endpoints, player.route, selected, walking, scope]);
  const diagram = useDiagramDetail(documentKey, page.id, scene.outline, scene.nodes, scene.edges, width < 620 && height > width,
    walking ? player.endpoints : undefined, connections);
  const { projection } = diagram;
  const lens = useDiagramLens(documentKey, { pageId: page.id, nodes: page.nodes, edges: page.edges, outline,
    projection, decisions: review.triage, currentThreats: analysis?.threats, citations: ledger?.citations });
  const marks = !walking && lens.view.lens !== 'Architecture' ? lens.view : undefined;
  const nodes = useMemo(() => projection?.nodes ?? styleBoundaries(scene.nodes, scene.outline.groups), [projection, scene]);
  const edges = projection?.edges ?? scene.edges;
  const lanes = useMemo(() => projection ? new Map<string, number>() : flowLaneOffsets(page.edges), [projection, page]);
  const labels = useLabelPreview(pane, nodes, edges, true);
  const playingFlow = walking ? outline.flows.find(item => item.id === player.current.id) : undefined;
  const trace = traceRoute(player, playingFlow, projection?.directions);
  const follow = player.follow ? player.current : undefined;

  useLayoutEffect(() => {
    if (!width || !height || !nodes.length) return;
    if (walking && (follow || height > 300)) {
      const bounds = routeBounds(nodes, edges, follow ? [follow] : player.route, projection?.directions);
      if (bounds) void fitBounds(bounds, { padding: follow ? 0.4 : 0.2, duration: follow && !player.reduced ? 260 : 0 });
      return;
    }
    const framed = nodes.filter(item => connections ? connections.distance.has(item.id) : item.selected);
    void fitView({ ...fitOptions, nodes: !walking && framed.length ? framed : undefined });
  }, [page, nodes, width, height, connections, walking, follow, player.route, fitBounds, fitView]);
  useLayoutEffect(() => { if (sidebar.current && (panel === 'Details' || panel === 'Model')) sidebar.current.scrollTop = 0; }, [panel, selected]);

  function reset() {
    player.stop();
    setSelected(undefined);
    setScope([]);
    diagram.inspect(undefined);
    if (panel === 'Details') setPanel(null);
  }
  function select(id: string, sheet = page.id, details = true) {
    player.stop();
    setScope([]);
    diagram.inspect(undefined);
    setPageId(sheet);
    setSelected(id);
    if (details) setPanel('Details');
  }
  function showSheet(id: string) {
    reset();
    setPageId(id);
    if (panel === 'Model' || panel === 'Workflows') setPanel(null);
  }
  function jump(item: SearchItem) { select(item.id, item.pageId); }
  function showScope(ids: string[]) {
    const items = ids.flatMap(id => subjects.get(id) ?? []);
    const sheet = items.find(item => item.pageId === page.id)?.pageId ?? items[0]?.pageId ?? pages.find(item => ids.includes(item.id))?.id;
    if (sheet) setPageId(sheet);
    setSelected(undefined);
    setScope(ids);
  }
  function playFlow(id: string) {
    select(id);
    player.start(page.id, [id]);
  }
  function playWorkflow(path: number, step: number) {
    const steps = paths[path].steps;
    setPageId(steps[step].pageId);
    setScope([]);
    setSelected(undefined);
    diagram.inspect(undefined);
    setPanel('Workflows');
    player.start(steps[step].pageId, steps.map(item => item.id), path, step);
  }
  function stepFlow(delta: number) {
    const at = flows.findIndex(item => item.id === selected);
    const next = at < 0 ? delta > 0 ? 0 : flows.length - 1 : (at + delta + flows.length) % flows.length;
    if (flows[next]) select(flows[next].id, page.id, false);
  }
  const boundary = node?.type === 'boundary' ? findZone(zoneTree(outline.groups), node.id) : undefined;
  const pickFlow = (id: string) => projection ? diagram.inspect({ kind: 'flow', id }) : select(id);
  const panelTitle = panel !== 'Details' ? panel : flow ? 'Data flow' : boundary ? 'Trust boundary' : 'Component Explorer';
  return <main className="app reader">
    <header className="toolbar">
      <ForgeMark />
      <h1 className="toolbar-brand">TMForge</h1>
      <strong className="file-chip" title={snapshot.title}>{snapshot.title}</strong>
      <span className="reader-status">Read-only</span>
      <select aria-label="Diagram page" value={page.id} onChange={event => showSheet(event.target.value)}>
        {pages.map(sheet => <option key={sheet.id} value={sheet.id}>{sheet.name}</option>)}
      </select>
      <button type="button" className="btn btn-icon" title="Toggle dark mode" aria-label="Toggle dark mode" aria-pressed={dark} onClick={() => {
        document.documentElement.dataset.theme = dark ? 'light' : 'dark';
        setDark(!dark);
      }}><StudioIcon name={dark ? 'sun' : 'moon'} /></button>
    </header>
    <nav className="workspace-bar" aria-label="Review views">
      <div className="workspace-views">{panels.map(name => <button type="button" key={name} aria-pressed={panel === name}
        onClick={() => { reset(); setPanel(panel === name ? null : name); }}>
        <StudioIcon name={name === 'Workflows' ? 'branch' : name === 'Outline' ? 'network' : name === 'Threats' ? 'inspect' : 'journal'} />{name}
      </button>)}</div>
      <CanvasSearch items={index.items} onJump={jump} shortcut />
    </nav>
    <div className="body" data-panel={panel ? 'navigator' : 'canvas'} data-walking={walking || undefined}>
      <section className="canvas" aria-label="Diagram">
        {page.nodes.length > 0 && <DiagramDetail view={diagram} outline={outline} edges={page.edges} onSelect={select}
          onChange={(detail, clear) => { if (clear) reset(); diagram.change(detail); }}>
          <LensPicker key={page.id} controller={lens} paused={walking}
            onSelect={ids => select(ids.find(id => subjects.get(id)?.kind === 'flow') ?? ids[0])} />
        </DiagramDetail>}
        <div className="canvas-flow" ref={pane} data-lens={marks?.lens} data-summary={projection ? 'true' : undefined}
          data-exploring={diagram.peer ? 'trace' : connections ? 'true' : undefined}>
          <DfdReadOnlyContext.Provider value={true}>
          <DetailContext.Provider value={{ lens: marks, cards: projection?.cards, crossings: projection?.crossings, distance: diagram.distance,
            peer: diagram.peer, traversed: diagram.traversed, inspect: diagram.inspect, select }}>
          <TraceContext.Provider value={trace}>
          <FlowLanesContext.Provider value={lanes}>
            <ReactFlow<DfdNode, DfdEdge> nodes={nodes} edges={edges.map(item => labels.apply(item, 'preview'))} nodeTypes={nodeTypes} edgeTypes={edgeTypes}
              nodesDraggable={false} nodesConnectable={false} edgesReconnectable={false} elementsSelectable={false} deleteKeyCode={null}
              nodesFocusable={false} edgesFocusable={false} connectionMode={ConnectionMode.Loose} elevateNodesOnSelect={false}
              onNodeClick={(_, item) => { if (!projection && item.type !== 'boundary') select(item.id); }}
              onEdgeClick={(_, item) => pickFlow(item.id)} onPaneClick={reset}
              colorMode={dark ? 'dark' : 'light'} minZoom={0.05} maxZoom={2.5} fitView fitViewOptions={fitOptions}>
              <Background gap={16} color="var(--dots)" bgColor="var(--bg)" />
              <Background id="major" variant={BackgroundVariant.Lines} gap={96} lineWidth={1} color="var(--draft-line)" bgColor="transparent" />
              <Controls showInteractive={false} fitViewOptions={fitOptions} />
            </ReactFlow>
          </FlowLanesContext.Provider>
          </TraceContext.Provider>
          </DetailContext.Provider>
          </DfdReadOnlyContext.Provider>
          {!page.nodes.length && <p className="canvas-empty">No components on this sheet.</p>}
        </div>
        {playingFlow && <WalkthroughBar player={player} flow={playingFlow} onClose={player.stop} />}
        {!walking && <footer className="canvas-footer"><strong>{page.name}</strong>
          <span>{page.nodes.filter(item => item.type !== 'boundary').length} components &middot; {page.edges.length} flows</span>
          <span>{analysis ? 'Analysis included' : 'Saved threats only'}</span>
        </footer>}
      </section>
      <aside className="page-navigator" ref={sidebar} hidden={!panel} aria-label={panelTitle ?? undefined}>
        <div className="navigator-heading"><h2>{panelTitle}</h2>
          <button type="button" className="rail-button" title="Close panel" aria-label="Close panel" onClick={() => { reset(); setPanel(null); }}>&times;</button>
        </div>
        {panel === 'Outline' && <ModelOutline outline={outline} flows={flows} order={order} onOrderChange={setOrder}
          crossingOnly={crossings} onCrossingOnlyChange={setCrossings} selectedFlowId={edge?.id ?? null} selectedObjectId={node?.id ?? null}
          onSelectFlow={select} onSelectObject={select} onStep={stepFlow} />}
        {panel === 'Threats' && <Register onSelect={showScope} />}
        <WorkflowNavigator open={panel === 'Workflows'} review={workflows} pageId={page.id} selectedFlowId={edge?.id ?? null}
          onJump={item => select(item.id, item.pageId, false)} onPlay={playWorkflow} playback={player.active?.path !== undefined ? {
            path: player.active.path, step: player.step, complete: player.complete, seek: step => player.seek(step, false),
          } : undefined} />
        {panel === 'Details' && connections && node && <ComponentExplorer key={node.id} node={node} pageId={page.id} outline={outline}
          connections={connections} options={options} onChange={setOptions} onSelect={select} onPreview={diagram.previewPeer}
          workflows={{ paths, ledger }} review={review} onPlayFlow={playFlow} onPlayWorkflow={playWorkflow} />}
        {panel === 'Details' && flow && edge && <div className="reader-detail">
          <h3>{flow.name}</h3>
          <div className="reader-endpoints"><button className="threat-action" onClick={() => select(edge.source)}>{flow.source}</button>
            <StudioIcon name="forward" /><button className="threat-action" onClick={() => select(edge.target)}>{flow.target}</button></div>
          {flow.crossings.length > 0 && <p>Crosses {flow.crossings.join(', ')}</p>}
          <button className="btn btn-primary walk-start" onClick={() => playFlow(edge.id)}><StudioIcon name="play" />Play flow</button>
          <Properties values={edge.data?.properties} />
          {ledger?.citations.flows.get(edge.data?.properties?.Alias || edge.id)?.map(source => <section key={source.id}>
            <strong>{source.id} &middot; {source.type}</strong><p>{source.claim}</p><small>{source.reference} {source.locator}</small>
          </section>)}
          <RelatedResults id={edge.id} name={flow.name} />
        </div>}
        {panel === 'Details' && boundary && node && <div className="reader-detail">
          <h3>{boundary.name}</h3><Properties values={node.data.properties} />
          {zoneMembers(boundary).map(member => <button key={member.id} className="detail-row" onClick={() => select(member.id)}>{member.name}</button>)}
          <RelatedResults id={node.id} name={boundary.name} />
        </div>}
        {panel === 'Model' && <div className="reader-detail"><h3>{snapshot.title}</h3>
          <p>{analysis ? `${review.threats.length} threats, ${review.findings.length} other findings` : `${saved.length} saved decisions, no analysis included`}</p>
          {snapshot.workflowsOmitted && <p>Workflows omitted: the guide did not match this revision.</p>}
          {pages.map(sheet => {
            const boundaries = sheet.nodes.filter(item => item.type === 'boundary').length;
            return <button className="detail-row" key={sheet.id} aria-current={sheet === page ? 'page' : undefined} onClick={() => showSheet(sheet.id)}>
              <strong>{sheet.name}</strong><small>{sheet.nodes.length - boundaries} components &middot; {sheet.edges.length} flows &middot; {boundaries} boundaries</small>
            </button>;
          })}
          <Properties values={{ 'Disabled packs': model.analysis?.disabledPacks?.join(', '), 'Disabled rules': model.analysis?.disabledRuleIds?.join(', ') }} />
          <Properties values={Object.fromEntries(Object.entries(model.metadata ?? {}).filter(([key, value]) => key.toLowerCase() !== 'title' || value !== snapshot.title))} />
          {!!model.notes?.length && <h3>Model notes</h3>}
          {model.notes?.map(note => <section key={note.id}><strong>{note.addedBy}</strong><small>{note.date}</small><p>{note.message}</p></section>)}
        </div>}
      </aside>
    </div>
  </main>;
}

async function startReader() {
  if (review.triage.length || review.threats.length || review.findings.length) {
    const ids = [...subjects.keys()];
    const aliases = crypto.subtle ? await analysisScope(ids) : new Map(ids.map(id => [scopeKey(id), id]));
    for (const entry of [...review.triage, ...review.threats, ...review.findings]) {
      const targets = entry.elementIds?.length || 'message' in entry ? entry.elementIds ?? [] : threatTargets(entry);
      entry.elementIds = [...new Set(targets.map(id => aliases.get(scopeKey(id)) ?? id))];
    }
  }
  createRoot(document.getElementById('root')!).render(<ReactFlowProvider><Reader /></ReactFlowProvider>);
}

void startReader();

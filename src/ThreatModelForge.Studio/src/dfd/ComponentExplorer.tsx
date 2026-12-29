import { useEffect, useState } from 'react';
import type { Finding, Threat } from './engineClient';
import { StencilIcon, StudioIcon } from './icons';
import { analysisScope, reviewRegister, scopeKey, threatTargets } from './mapping';
import type { componentConnections, LedgerCitation, ModelOutline, ReachDirection, ReviewPath, WorkflowLedger } from './outline';
import { referenceUrl, STATE_BADGE, STRIDE_LABEL } from './ThreatsPanel';
import type { DfdEdge, DfdKind, DfdNode, ThreatTriage } from './types';

export interface ExploreOptions { direction: ReachDirection; depth: number }

const DIRECTIONS = [['in', 'Reached from'], ['both', 'Both'], ['out', 'Reaches']] as const;

interface ExplorerProps {
  node: DfdNode;
  pageId: string;
  outline: ModelOutline;
  connections: ReturnType<typeof componentConnections>;
  options: ExploreOptions;
  workflows: { paths: ReviewPath[]; error?: string; ledger?: Pick<WorkflowLedger, 'citations'> };
  review: {
    triage: ThreatTriage[];
    threats: Threat[];
    findings: Finding[];
    status: 'current' | 'stale' | 'unavailable' | 'not-run';
    pending: boolean;
    analyze?: () => void;
  };
  onChange: (options: ExploreOptions) => void;
  onSelect: (id: string) => void;
  onPreview: (id?: string) => void;
  onPlayFlow: (id: string) => void;
  onPlayWorkflow: (path: number, step: number) => void;
}

export function ThreatDetails({ entry, subject }: { entry: ThreatTriage & Partial<Threat>; subject: string }) {
  const category = entry.categoryName || STRIDE_LABEL[entry.stride ?? entry.category ?? ''] || entry.category;
  return <div className="explorer-entry">
    <small>{[entry.manual ? 'Manual' : entry.ruleId ?? 'Saved decision', category, entry.priority ?? entry.severity].filter(Boolean).join(' / ')}</small>
    <strong>{entry.title || entry.id}</strong>
    <small>{subject}</small>
    <span className={`threat-badge${entry.state === 'Open' ? ' threat-open' : ''}`}>{STATE_BADGE[entry.state] ?? entry.state}</span>
    {entry.description && <p>{entry.description}</p>}
    {entry.mitigation && <p><b>Mitigation:</b> {entry.mitigation}</p>}
    {entry.justification && <p><b>Decision:</b> {entry.justification}</p>}
    {entry.source && Object.entries(entry.source).map(([name, value]) => <small key={name}>{name}: {value}</small>)}
    {entry.references?.map(reference => {
      const url = referenceUrl(reference);
      return url ? <a key={reference} className="threat-ref" href={url} target="_blank" rel="noreferrer">{reference}</a>
        : <span key={reference} className="threat-ref">{reference}</span>;
    })}
  </div>;
}

function ComponentReview({ node, connections, outline, review }: Pick<ExplorerProps, 'node' | 'connections' | 'outline' | 'review'>) {
  const { status, pending, triage } = review;
  const current = status === 'current';
  const direct = [...connections.incoming, ...connections.outgoing];
  const subjects = new Map([[scopeKey(node.id), connections.components.get(node.id)!.item.name]]);
  const flowNames = new Map(outline.flows.map(flow => [flow.id, flow.name]));
  for (const edge of direct) subjects.set(scopeKey(edge.id), flowNames.get(edge.id)!);
  const hasEntries = Boolean(triage.length || review.threats.length || review.findings.length);
  const [aliases, setAliases] = useState<Map<string, string>>();
  useEffect(() => {
    if (!hasEntries || !crypto.subtle) return;
    let live = true;
    const ids = new Set([node.id, ...connections.incoming.map(edge => edge.id), ...connections.outgoing.map(edge => edge.id)]);
    void analysisScope([...ids]).then(scope => { if (live) setAliases(scope); });
    return () => { live = false; };
  }, [node.id, connections, hasEntries]);
  const subject = (ids: string[]) => [...new Set(ids.flatMap(id => {
    const key = scopeKey(id);
    return subjects.get(key) ?? subjects.get(aliases?.get(key) ?? '') ?? [];
  }))].join(', ');
  const threats = reviewRegister(triage, current ? review.threats : undefined).filter(entry => subject(threatTargets(entry)));
  const findings = current ? review.findings.filter(entry => subject(entry.elementIds)) : [];
  return <>
    {!current && <div className="explorer-analysis">
      <span>{status === 'stale' ? 'Results out of date' : status === 'unavailable' ? 'Analysis unavailable' : 'Not analyzed'}</span>
      {status !== 'unavailable' && review.analyze && <button type="button" className="threat-action" disabled={pending} onClick={review.analyze}>
        {pending ? 'Analyzing...' : status === 'stale' ? 'Re-run analysis' : 'Analyze model'}
      </button>}
    </div>}
    {(current || threats.length > 0) && <details open>
      <summary>{current ? 'Threats' : 'Saved threats'} <span>{threats.length}</span></summary>
      {!threats.length && <p>No related threats.</p>}
      {threats.map(entry => <ThreatDetails key={entry.id} entry={entry} subject={subject(threatTargets(entry))} />)}
    </details>}
    {current && <details open>
      <summary>Findings <span>{findings.length}</span></summary>
      {!findings.length && <p>No other findings.</p>}
      {findings.map(entry => <div className="explorer-entry" key={entry.id}>
        <small>{entry.ruleId} &middot; {entry.severity} &middot; {subject(entry.elementIds)}</small>
        {entry.message}
      </div>)}
    </details>}
  </>;
}

export function ComponentExplorer({ node, pageId, outline, connections, options, workflows, review, onChange, onSelect, onPreview, onPlayFlow, onPlayWorkflow }: ExplorerProps) {
  useEffect(() => () => onPreview(), [onPreview]);
  const { components, distance, incoming, outgoing } = connections;
  const { item, group } = components.get(node.id)!;
  const properties = node.data.properties;
  const groups = new Map(outline.groups.map(zone => [zone.id, zone]));
  const lineage = [group];
  for (let parent = group.parentId; parent; parent = groups.get(parent)?.parentId) lineage.unshift(groups.get(parent)!);
  const byHop = new Map<number, string[]>();
  const otherZones = new Set<string>();
  for (const [id, hops] of distance) {
    if (!hops) continue;
    const peers = byHop.get(hops) ?? [];
    peers.push(id);
    byHop.set(hops, peers);
    const zone = components.get(id)!.group;
    if (zone.id && zone.id !== group.id) otherZones.add(zone.id);
  }
  const flows = new Map(outline.flows.map(flow => [flow.id, flow]));
  const incident = new Set([...incoming, ...outgoing].map(edge => edge.id));
  const paths = workflows.paths.flatMap((path, index) => {
    const steps = path.steps.flatMap((flow, step) => flow.pageId === pageId && incident.has(flow.id) ? [step] : []);
    return steps.length ? [{ index, path, steps }] : [];
  });
  const citations = workflows.error ? undefined : workflows.ledger?.citations;
  const sources = new Map<string, { citation: LedgerCitation; subjects: Set<string> }>();
  function cite(subject: string, entries: LedgerCitation[] = []) {
    for (const citation of entries) {
      const source = sources.get(citation.id) ?? { citation, subjects: new Set<string>() };
      source.subjects.add(subject);
      sources.set(citation.id, source);
    }
  }
  if (citations) {
    cite(item.name, citations.elements.get(properties?.Alias || node.id));
    for (const edge of [...incoming, ...outgoing]) cite(flows.get(edge.id)!.name, citations.flows.get(edge.data?.properties?.Alias || edge.id));
    for (const { path, index } of paths) cite(path.name, citations.paths[index]);
  }
  const attributes = Object.entries(properties ?? {}).filter(([key, value]) => value && !['Alias', 'ReviewContext', 'Boundary', 'ServiceGroup'].includes(key));
  const flowRow = (edge: DfdEdge, direction: 'From' | 'To') => {
    const flow = flows.get(edge.id)!;
    const peer = direction === 'From' ? flow.source : flow.target;
    const protocol = edge.data?.properties?.Protocol;
    return <div key={`${direction}:${edge.id}`} className="explorer-line">
      <button type="button" className="detail-row" onClick={() => onSelect(edge.id)}>
        <strong>{flow.name}</strong><small>{direction} {peer}{protocol && <> &middot; {protocol}</>}</small>
        {!!flow.crossings.length && <small className="outline-crossing">Crosses {flow.crossings.join(', ')}</small>}
      </button>
      <button type="button" className="rail-button" aria-label={`Play flow ${flow.name}`} title={`Play ${flow.name}`}
        onClick={() => onPlayFlow(edge.id)}><StudioIcon name="play" /></button>
    </div>;
  };

  return <div className="component-explorer">
    <header><span className={`stencil-glyph glyph-${item.kind}`}><StencilIcon base={node.type ?? 'process'} id={node.data.stencilType} size={22} /></span>
      <div><h3>{item.name}</h3><small>{[properties?.Alias, node.data.stencilType ?? item.kind, item.service].filter(Boolean).join(' / ')}</small></div>
    </header>
    <div className="explorer-zones" role="group" aria-label="Trust boundaries">
      {lineage.map(zone => zone.id ? <button type="button" key={zone.id} className="threat-action"
        style={{ color: `var(--zone-${zone.color})` }} onClick={() => onSelect(zone.id)}>{zone.name}</button>
        : <span key={zone.id}>{zone.name}</span>)}
    </div>
    {properties?.ReviewContext && <p>{properties.ReviewContext}</p>}
    <details open>
      <summary>Connected components <span>{distance.size - 1}</span></summary>
      <div className="detail-levels explorer-direction" role="group" aria-label="Connection direction">
        {DIRECTIONS.map(([direction, label]) => <button type="button" key={direction} aria-pressed={direction === options.direction}
          data-direction={direction} onClick={() => onChange({ ...options, direction })}>
          <StudioIcon name={direction === 'both' ? 'exchange' : 'forward'} />{label}
        </button>)}
      </div>
      <div className="detail-levels" role="group" aria-label="Connection depth">
        {[1, 2, 3, Infinity].map(depth => <button type="button" key={depth} aria-pressed={depth === options.depth}
          aria-label={depth === Infinity ? 'All hops' : depth === 1 ? '1 hop' : `${depth} hops`}
          onClick={() => onChange({ ...options, depth })}>{depth === Infinity ? 'All' : depth === 1 ? '1 hop' : depth}</button>)}
      </div>
      <p aria-live="polite">{distance.size === 1 ? 'No connections in this direction.' : <>{distance.size - 1} {distance.size === 2 ? 'component' : 'components'} &middot; {otherZones.size} other trust {otherZones.size === 1 ? 'zone' : 'zones'}</>}</p>
      {[...byHop].map(([hops, ids]) => <div className="explorer-hops" key={hops}>
        <strong>{hops} {hops === 1 ? 'hop' : 'hops'}</strong>
        {ids.map(id => {
          const peer = components.get(id)!;
          return <button key={id} className="detail-row" type="button" onClick={() => onSelect(id)}
            onMouseEnter={() => onPreview(id)} onMouseLeave={() => onPreview()} onFocus={() => onPreview(id)} onBlur={() => onPreview()}>
            <span className={`glyph-${peer.item.kind}`}><StencilIcon base={peer.item.kind as DfdKind} size={15} /></span>
            <span>{peer.item.name}{peer.group !== group && <small>{peer.group.name}</small>}</span>
          </button>;
        })}
      </div>)}
    </details>
    <details open>
      <summary>Flows <span>{incoming.length} in &middot; {outgoing.length} out</span></summary>
      {!incident.size && <p>No direct flows.</p>}
      {incoming.map(edge => flowRow(edge, 'From'))}
      {outgoing.map(edge => flowRow(edge, 'To'))}
    </details>
    <details open>
      <summary>Workflows <span>{workflows.error ? 'Needs refresh' : paths.length}</span></summary>
      {workflows.error ? <p>{workflows.error}</p> : !paths.length && <p>No declared workflow through this component.</p>}
      {paths.map(({ index, path, steps }) => <div key={index} className="explorer-path">
        <button type="button" className="detail-row" aria-label={`Play workflow ${path.name}`} onClick={() => onPlayWorkflow(index, 0)}>
          <StudioIcon name="play" /><strong>{path.name}</strong>
        </button>
        {steps.map(step => <button type="button" key={step} className="threat-action" title={path.steps[step].name}
          aria-label={`Play ${path.name} from step ${step + 1}`} onClick={() => onPlayWorkflow(index, step)}>Step {step + 1}</button>)}
      </div>)}
    </details>
    <ComponentReview node={node} connections={connections} outline={outline} review={review} />
    {attributes.length > 0 && <details>
      <summary>Component properties <span>{attributes.length}</span></summary>
      <dl>{attributes.map(([key, value]) => <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}</dl>
    </details>}
    {sources.size > 0 && <details>
      <summary>Evidence <span>{sources.size}</span></summary>
      {[...sources.values()].map(({ citation, subjects }) => <div className="explorer-entry" key={citation.id}>
        <strong>{citation.id} &middot; {citation.type}</strong>
        <small>{[...subjects].join(', ')}</small>
        {citation.claim && <p>{citation.claim}</p>}
        <small>{[citation.reference, citation.locator].filter(Boolean).join(' / ')}</small>
      </div>)}
    </details>}
  </div>;
}

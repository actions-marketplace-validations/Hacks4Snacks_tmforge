import { useCallback, useLayoutEffect, useRef, useState } from 'react';
import type { Finding, RuleInfo, Threat } from './engineClient';
import type { ThreatLifecycleState } from './types';

/** STRIDE categories in canonical display order (matches the engine's `StrideCategory`). */
const STRIDE_ORDER: readonly string[] = [
  'Spoofing',
  'Tampering',
  'Repudiation',
  'InformationDisclosure',
  'DenialOfService',
  'ElevationOfPrivilege',
];

/** Human-readable STRIDE headings. */
export const STRIDE_LABEL: Record<string, string> = {
  Spoofing: 'Spoofing',
  Tampering: 'Tampering',
  Repudiation: 'Repudiation',
  InformationDisclosure: 'Information disclosure',
  DenialOfService: 'Denial of service',
  ElevationOfPrivilege: 'Elevation of privilege',
};

const STRIDE_ID: Record<string, string> = {
  Spoofing: 'S',
  Tampering: 'T',
  Repudiation: 'R',
  InformationDisclosure: 'I',
  DenialOfService: 'D',
  ElevationOfPrivilege: 'E',
};

/** Builds a catalog deep-link for a CWE / CAPEC / ATT&CK reference id, or undefined when unrecognized. */
export function referenceUrl(id: string): string | undefined {
  const cwe = /^CWE-(\d+)$/i.exec(id);
  if (cwe) {
    return `https://cwe.mitre.org/data/definitions/${cwe[1]}.html`;
  }
  const capec = /^CAPEC-(\d+)$/i.exec(id);
  if (capec) {
    return `https://capec.mitre.org/data/definitions/${capec[1]}.html`;
  }
  const attack = /^(T\d{4})(?:\.(\d{3}))?$/i.exec(id);
  if (attack) {
    return `https://attack.mitre.org/techniques/${attack[1]}${attack[2] ? `/${attack[2]}` : ''}/`;
  }
  return undefined;
}

/** One element or flow a manually-authored threat can be scoped to. */
export interface ThreatScopeOption {
  /** The element or flow id. */
  id: string;
  /** The display label (name and kind). */
  label: string;
  name: string;
  kind: string;
  pageId: string;
}

/** An author edit to a threat's owned fields. `state` is always carried; the rest are sparse. */
export interface ThreatEdit {
  state: ThreatLifecycleState;
  title?: string;
  category?: string;
  priority?: string;
  description?: string;
  mitigation?: string;
  justification?: string;
}

/** A manually-authored threat the user is creating. */
export interface NewThreatDraft {
  title: string;
  category: string;
  /** The scoped element or flow id, or the empty string for a model-wide threat. */
  scopeId: string;
  priority?: string;
  description?: string;
  mitigation?: string;
}

/** Lifecycle states offered in the editor, in workflow order. */
const STATE_OPTIONS: readonly { value: ThreatLifecycleState; label: string }[] = [
  { value: 'Open', label: 'Open' },
  { value: 'NeedsInvestigation', label: 'Needs investigation' },
  { value: 'Mitigated', label: 'Mitigated' },
  { value: 'Accepted', label: 'Accepted' },
];

/** Priorities offered in the editor, most urgent first. Mirrors the engine's `ThreatPriority`. */
const PRIORITY_OPTIONS: readonly string[] = ['Critical', 'High', 'Medium', 'Low'];

/** The short badge shown for a non-open state (open threats show no badge). */
export const STATE_BADGE: Record<string, string> = {
  NeedsInvestigation: 'Investigating',
  Mitigated: 'Mitigated',
  Accepted: 'Accepted',
};

/**
 * A manual threat has no rule severity, so its leading badge reflects the author's priority instead.
 * This maps that priority onto the shared severity colour scale (Critical/High -> error, Low -> info,
 * else warning).
 */
function severityClassForPriority(priority: string | undefined): string {
  switch (priority) {
    case 'Critical':
    case 'High':
      return 'error';
    case 'Low':
      return 'info';
    default:
      return 'warning';
  }
}

type RegisterRecord = Pick<Finding, 'id' | 'ruleId' | 'severity' | 'elementIds'>;

type ReviewHint = [condition: string, next: string];
const REVIEW_HINTS: Record<string, ReviewHint> = {
  TM1000: ['Isolated component', 'Check its connections'],
  TM1001: ['Incomplete connection', 'Check both endpoints'],
  TM1002: ['Generic flow name', 'Name the transfer'],
  TM1003: ['No trust boundary', 'Review trust zones'],
  TM1004: ['No crossing recorded', 'Check boundary membership'],
  TM1005: ['Few components modeled', 'Check design scope'],
  TM1006: ['No external participant', 'Check external actors'],
  TM1007: ['Outbound storage flow', 'Check transfer direction'],
  TM1008: ['Missing protocol', 'Review the transport'],
  TM1009: ['Protocol missing from description', 'Review flow details'],
  TM1010: ['Missing port', 'Confirm the service port'],
  TM1011: ['Generic component name', 'Name the component'],
  TM1012: ['Default stencil name', 'Name the instance'],
  TM1013: ['Missing data classification', 'Identify the data sent'],
  TM1014: ['Secret storage encryption not established', 'Review encryption at rest'],
  TM1015: ['Authentication not established', 'Check the caller boundary'],
  TM1016: ['Cleartext boundary crossing', 'Review transport protection'],
  TM1017: ['Input validation not established', 'Check incoming data'],
  TM1018: ['Output sanitization not established', 'Check outgoing data'],
  TM1019: ['Process isolation not established', 'Check isolation controls'],
  TM1020: ['Credential store access not established', 'Review access controls'],
  TM1021: ['Audit integrity not established', 'Verify log signing'],
  TM1022: ['Credentials in log storage', 'Check recorded fields'],
  TM1023: ['External identity not established', 'Check caller authentication'],
  TM1024: ['Elevated process privileges', 'Review the execution identity'],
  TM1025: ['Unapproved encryption algorithm', 'Review the cipher'],
  TM1026: ['Identity shared by multiple callers', 'Review caller identities'],
  TM1027: ['Credential caching needs review', 'Check rotation behavior'],
  TM1028: ['Backup not established', 'Review recovery evidence'],
  TM1029: ['Audit destination not recorded', 'Trace the audit path'],
  TM1030: ['Sensitive data sent externally', 'Review recipient and purpose'],
};

function RegisterEntry({ entry, statement, hint, subject, page, threat, current, onChoose, onViewRule, onExplain, children }: {
  entry: RegisterRecord; statement: string; subject: string; page: string; threat?: Threat;
  hint?: ReviewHint;
  onExplain?: () => void;
  onViewRule?: ThreatsPanelProps['onViewRule'];
  current: boolean; onChoose: () => void; children?: React.ReactNode;
}) {
  const readable = threat?.manual ? statement : statement.replace(/\[([^\[\]\n]+?) \([^\[\]\n]*?\) ID=\{?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?\]/gi, '$1');
  const summary = hint?.[0] ?? (readable.length > 180 ? `${readable.slice(0, 177).replace(/\s+\S*$/, '')}...` : readable);
  const severity = threat?.manual ? severityClassForPriority(threat.priority) : entry.severity;
  const entryKey = `${threat ? 'threat' : 'finding'}:${entry.id}`;
  return <div className="threat" data-analysis-key={entryKey} data-current={current || undefined}>
    <button type="button" className="threat-head" data-review-id={threat?.id} aria-current={current || undefined} onClick={onChoose}>
      <strong className="threat-subject">{subject}</strong>
      <span className="threat-title">{summary}</span>
      <span className="threat-meta"><span className={`sev sev-${severity}`} title={threat?.manual ? 'Priority' : 'Severity'}>{threat?.manual ? threat.priority ?? 'Medium' : entry.severity}</span>
        {threat?.manual && <span className="threat-badge threat-badge-manual">Manual</span>}
        {threat && <span className={`threat-badge${threat.state === 'Open' ? ' threat-open' : ''}`}>{STATE_BADGE[threat.state] ?? threat.state}</span>}
        {page && <span className="register-page">{page}</span>}
      </span>
      {hint && <span className="review-next">{hint[1]} <span aria-hidden="true">&rarr;</span></span>}
    </button>
    <div className="register-entry-tools">
      <details className="register-evidence"><summary>Details</summary>
        {summary !== statement && <p>{statement}</p>}
        <dl>
          {entry.ruleId && !onViewRule && <><dt>Rule</dt><dd><code>{entry.ruleId}</code></dd></>}
          <dt>{threat ? 'Threat ID' : 'Finding ID'}</dt><dd><code>{entry.id}</code></dd>
          {entry.elementIds.length > 0 && <><dt>Scope IDs</dt><dd>{entry.elementIds.map(id => <code key={id}>{id}</code>)}</dd></>}
          {threat?.interaction && threat.interaction !== subject && <><dt>Interaction</dt><dd>{threat.interaction}</dd></>}
        </dl>
        {threat && !threat.manual && <p>Priority: {threat.priority ?? 'Medium'}</p>}
        {threat?.description && <p>{threat.description}</p>}
        {threat?.mitigation && <p>Mitigation: {threat.mitigation}</p>}
        {threat?.justification && <p>“{threat.justification}”</p>}
        {threat && threat.references.length > 0 && <div className="threat-meta">{threat.references.map(reference => {
          const url = referenceUrl(reference);
          return url ? <a key={reference} className="threat-ref" href={url} target="_blank" rel="noreferrer">{reference}</a>
            : <span key={reference}>{reference}</span>;
        })}</div>}
      </details>
      {onExplain && <button type="button" className="threat-action" aria-label={`Explain ${entry.ruleId || subject} with Copilot`}
        title="Explain with Copilot" onClick={onExplain}>Explain</button>}
      {entry.ruleId && onViewRule && <button type="button" className="threat-action register-rule-link"
        aria-label={`View rule ${entry.ruleId}`} title="View rule settings" onClick={() => onViewRule(entry.ruleId!, entryKey)}>
        <code>{entry.ruleId}</code>
      </button>}
      {children && <div className="threat-actions">{children}</div>}
    </div>
  </div>;
}

export type ThreatDraftAction = () => { message: string; target: HTMLElement | null } | undefined;
type RegisterDraft = (apply: ThreatDraftAction | null) => void;

function usePendingDraft(changed: boolean, apply: ThreatDraftAction, register: RegisterDraft) {
  const latest = useRef(apply);
  latest.current = apply;
  useLayoutEffect(() => {
    if (!changed) return;
    register(() => latest.current());
    return () => register(null);
  }, [changed, register]);
}

function ThreatEditor({ threat, available, onSave, onCancel, register }: { threat: Threat; available: boolean; onSave: (edit: ThreatEdit) => void; onCancel: () => void; register: RegisterDraft }) {
  const titleInput = useRef<HTMLInputElement>(null);
  const cancelButton = useRef<HTMLButtonElement>(null);
  const [state, setState] = useState<ThreatLifecycleState>(threat.state);
  const [title, setTitle] = useState(threat.title ?? '');
  const [priority, setPriority] = useState(threat.priority ?? 'Medium');
  const [description, setDescription] = useState(threat.description ?? '');
  const [mitigation, setMitigation] = useState(threat.mitigation ?? '');
  const [justification, setJustification] = useState(threat.justification ?? '');
  const [category, setCategory] = useState(threat.category ?? 'Spoofing');

  function changes() {
    const edit: ThreatEdit = { state };
    if (title !== (threat.title ?? '')) {
      edit.title = title;
    }
    if (threat.manual && category !== (threat.category ?? '')) {
      edit.category = category;
    }
    if (priority !== (threat.priority ?? 'Medium')) {
      edit.priority = priority;
    }
    if (description !== (threat.description ?? '')) {
      edit.description = description;
    }
    if (mitigation !== (threat.mitigation ?? '')) {
      edit.mitigation = mitigation;
    }
    if (justification !== (threat.justification ?? '')) {
      edit.justification = justification;
    }
    return edit;
  }

  const changed = state !== threat.state || Object.keys(changes()).length > 1;
  const issue = !available ? 'This threat is no longer in the register. Cancel this edit before continuing.'
    : threat.manual && !title.trim() ? 'Enter a threat title or cancel the threat edit.' : undefined;
  function save() {
    if (issue) return { message: issue, target: available ? titleInput.current : cancelButton.current };
    onSave(changes());
    return undefined;
  }
  usePendingDraft(changed, save, register);

  return (
    <form className="threat-accept threat-edit" aria-label={`Edit ${threat.title}`} onSubmit={(event) => { event.preventDefault(); if (changed) save(); }}>
      <label className="inspector-field">
        <span>Title</span>
        <input ref={titleInput} autoFocus required={threat.manual} value={title} onChange={(event) => setTitle(event.target.value)} />
      </label>
      {threat.manual ? null : (
        <p className="threat-edit-hint">
          Clear the title to restore the wording its rule produces.
        </p>
      )}
      <label className="inspector-field">
        <span>Category</span>
        <select
          value={threat.manual ? category : (threat.category ?? '')}
          disabled={!threat.manual}
          onChange={(event) => setCategory(event.target.value)}
        >
          {threat.manual && !STRIDE_ORDER.includes(category) && <option value={category}>{category}</option>}
          {threat.manual ? (
            STRIDE_ORDER.map((option) => (
              <option key={option} value={option}>
                {STRIDE_LABEL[option] ?? option}
              </option>
            ))
          ) : (
            <option value={threat.category ?? ''}>{threat.categoryName ?? threat.category}</option>
          )}
        </select>
      </label>
      {threat.manual ? null : (
        <p className="threat-edit-hint">
          The category belongs to the rule that detected this threat, so it is not editable here.
        </p>
      )}
      <label className="inspector-field">
        <span>State</span>
        <select value={state} onChange={(event) => setState(event.target.value as ThreatLifecycleState)}>
          {STATE_OPTIONS.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      </label>
      <label className="inspector-field">
        <span>Priority</span>
        <select value={priority} onChange={(event) => setPriority(event.target.value)}>
          {PRIORITY_OPTIONS.map((option) => (
            <option key={option} value={option}>
              {option}
            </option>
          ))}
        </select>
      </label>
      <label className="inspector-field">
        <span>Description</span>
        <textarea className="threat-accept-input" value={description} onChange={(event) => setDescription(event.target.value)} />
      </label>
      <label className="inspector-field">
        <span>Mitigation</span>
        <textarea className="threat-accept-input" value={mitigation} onChange={(event) => setMitigation(event.target.value)} />
      </label>
      {state === 'Accepted' ? (
        <label className="inspector-field">
          <span>Justification</span>
          <textarea
            className="threat-accept-input"
            placeholder="Why is this risk accepted?"
            value={justification}
            onChange={(event) => setJustification(event.target.value)}
          />
        </label>
      ) : null}
      <div className="threat-accept-buttons">
        {!available && <span role="alert">{issue}</span>}
        <button type="submit" className="btn btn-primary" disabled={Boolean(issue) || !changed}>
          Apply changes
        </button>
        <button ref={cancelButton} type="button" className="btn" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

/** The form for authoring a new manual threat. */
function AddThreatForm({ scopeOptions, onAdd, onCancel, register }: { scopeOptions: ThreatScopeOption[]; onAdd: (draft: NewThreatDraft) => void; onCancel: () => void; register: RegisterDraft }) {
  const titleInput = useRef<HTMLInputElement>(null);
  const scopeSelect = useRef<HTMLSelectElement>(null);
  const [title, setTitle] = useState('');
  const [category, setCategory] = useState<string>('Spoofing');
  const [scopeId, setScopeId] = useState('');
  const [priority, setPriority] = useState('Medium');
  const [description, setDescription] = useState('');
  const [mitigation, setMitigation] = useState('');
  const missingScope = Boolean(scopeId) && !scopeOptions.some(option => option.id === scopeId);

  function add() {
    const trimmed = title.trim();
    if (!trimmed) {
      return { message: 'Enter a threat title or cancel the threat edit.', target: titleInput.current };
    }
    if (missingScope) return { message: 'The selected scope no longer exists. Choose another scope or cancel the threat edit.', target: scopeSelect.current };
    const draft: NewThreatDraft = { title: trimmed, category, scopeId, priority };
    if (description.trim()) {
      draft.description = description.trim();
    }
    if (mitigation.trim()) {
      draft.mitigation = mitigation.trim();
    }
    onAdd(draft);
    return undefined;
  }
  usePendingDraft(Boolean(title || description || mitigation || scopeId || category !== 'Spoofing' || priority !== 'Medium'), add, register);

  return (
    <form className="threat-accept threat-edit" onSubmit={(event) => { event.preventDefault(); add(); }}>
      <label className="inspector-field">
        <span>Title</span>
        <input ref={titleInput} required value={title} autoFocus placeholder="Threat statement" onChange={(event) => setTitle(event.target.value)} />
      </label>
      <label className="inspector-field">
        <span>Category</span>
        <select value={category} onChange={(event) => setCategory(event.target.value)}>
          {STRIDE_ORDER.map((option) => (
            <option key={option} value={option}>
              {STRIDE_LABEL[option] ?? option}
            </option>
          ))}
        </select>
      </label>
      <label className="inspector-field">
        <span>Scope</span>
        <select ref={scopeSelect} value={scopeId} onChange={(event) => setScopeId(event.target.value)}>
          <option value="">Model-wide</option>
          {missingScope && <option value={scopeId} disabled>Removed scope: {scopeId}</option>}
          {scopeOptions.map((option) => (
            <option key={option.id} value={option.id}>
              {option.label}
            </option>
          ))}
        </select>
      </label>
      <label className="inspector-field">
        <span>Priority</span>
        <select value={priority} onChange={(event) => setPriority(event.target.value)}>
          {PRIORITY_OPTIONS.map((option) => (
            <option key={option} value={option}>
              {option}
            </option>
          ))}
        </select>
      </label>
      <label className="inspector-field">
        <span>Description</span>
        <textarea className="threat-accept-input" value={description} onChange={(event) => setDescription(event.target.value)} />
      </label>
      <label className="inspector-field">
        <span>Mitigation</span>
        <textarea className="threat-accept-input" value={mitigation} onChange={(event) => setMitigation(event.target.value)} />
      </label>
      <div className="threat-accept-buttons">
        <button type="submit" className="btn btn-primary" disabled={!title.trim() || missingScope}>
          Add threat
        </button>
        <button type="button" className="btn" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

export interface ThreatsPanelProps {
  rules?: RuleInfo[];
  onExplain?: (entry: Finding | Threat) => void;
  linkedRuleId?: string;
  onViewRule?: (id: string, entryKey: string) => void;
  authoredTitleIds?: ReadonlySet<string>;
  onPendingDraft?: RegisterDraft;
  pages: readonly { id: string; name: string }[];
  /** The generated threat register for the current model (rule-derived + manual). */
  threats: Threat[];
  /** Non-threat hygiene findings (structural / naming rules), shown in a trailing section. */
  findings: Finding[];
  /** Narrows the canvas highlights to the elements a threat or finding refers to and reveals them. */
  onSelect: (elementIds: string[]) => void;
  /** Returns the name of the page an item's elements live on, when it is not the active page. */
  offPageLabel: (elementIds: string[]) => string | undefined;
  /** Applies an author edit (state / priority / mitigation / description / justification) to a threat. */
  onEditThreat?: (threat: Threat, edit: ThreatEdit) => void;
  /** Creates a manually-authored threat. */
  onAddThreat?: (draft: NewThreatDraft) => void;
  /** Deletes a manually-authored threat (rule threats cannot be deleted). */
  onDeleteThreat?: (threat: Threat) => void;
  /** The elements and flows a manual threat can be scoped to. */
  scopeOptions: ThreatScopeOption[];
}

/**
 * The Studio analysis panel: one place for the model's analysis. It leads with the categorized threat
 * register (grouped by category, each threat editable inline — author its state, priority, mitigation,
 * and description, or create a threat by hand) and trails with any non-threat hygiene findings.
 * Threats and findings are the same detection — a threat is a threat-bearing finding with a lifecycle
 * — so they share one box rather than two near-identical ones.
 */
export function ThreatsPanel({
  rules = [],
  onExplain,
  linkedRuleId,
  onViewRule,
  authoredTitleIds,
  threats,
  findings,
  onSelect,
  offPageLabel,
  onEditThreat,
  onAddThreat,
  onDeleteThreat,
  scopeOptions,
  pages,
  onPendingDraft,
}: ThreatsPanelProps) {
  const [editing, setEditing] = useState<Threat | null>(null);
  const [adding, setAdding] = useState(false);
  const [pending, setPending] = useState(false);
  const [pageFilter, setPageFilter] = useState('');
  const [stateFilter, setStateFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [query, setQuery] = useState('');
  const search = query.trim().toLowerCase();
  const byId = new Map(scopeOptions.map(option => [option.id, option]));
  const knownRules = new Set(rules.map(rule => rule.id));
  const ruleLink = (entry: Finding | Threat) => entry.ruleId && knownRules.has(entry.ruleId) && !('manual' in entry && entry.manual)
    ? onViewRule : undefined;
  const hintFor = (entry: Finding | Threat) => entry.ruleId && knownRules.has(entry.ruleId)
    && !('manual' in entry && entry.manual) && !authoredTitleIds?.has(entry.id) && Object.hasOwn(REVIEW_HINTS, entry.ruleId)
    ? REVIEW_HINTS[entry.ruleId] : undefined;
  const matchesText = (entry: Finding | Threat) => !search || [entry.id, entry.ruleId, ...(hintFor(entry) ?? []),
    ...entry.elementIds.flatMap(id => [id, byId.get(id)?.label]), ...('message' in entry ? [entry.message]
      : [entry.title, entry.description, entry.categoryName, entry.category, entry.interaction, entry.mitigation, entry.justification, ...entry.references]),
  ].some(value => value?.toLowerCase().includes(search));
  const pageNames = new Map(pages.map(page => [page.id, page.name]));
  const owningPages = (ids: string[]) => new Set(ids.flatMap(id => {
    const page = byId.get(id)?.pageId ?? (pageNames.has(id) ? id : undefined);
    return page ? [page] : [];
  }));
  const matchesPage = (ids: string[]) => {
    if (!pageFilter) return true;
    if (pageFilter === 'model') return ids.length === 0;
    const owners = owningPages(ids);
    return pageFilter === 'unresolved' ? ids.length > 0 && !owners.size : owners.has(pageFilter.slice(5));
  };
  const filteredThreats = linkedRuleId ? threats.filter(threat => !threat.manual && threat.ruleId === linkedRuleId)
    : threats.filter(threat => matchesText(threat) && matchesPage(threat.elementIds) && (!stateFilter || threat.state === stateFilter)
      && (!severityFilter || severityFilter === (threat.manual ? 'unrated' : threat.severity)));
  const filteredFindings = linkedRuleId ? findings.filter(finding => finding.ruleId === linkedRuleId)
    : stateFilter ? [] : findings.filter(finding => matchesText(finding) && matchesPage(finding.elementIds) && (!severityFilter || severityFilter === finding.severity));
  const filtered = !linkedRuleId && Boolean(search || pageFilter || stateFilter || severityFilter);
  const [current, setCurrent] = useState('');
  const panel = useRef<HTMLDivElement>(null);
  const bookmark = useRef<{ id: string; index: number; top: number; focus: boolean; restore: boolean } | null>(null);
  const startEdit = (threat: Threat) => {
    const list = panel.current;
    if (list) {
      const buttons = [...list.querySelectorAll<HTMLButtonElement>('[data-review-id]')];
      const index = buttons.findIndex(button => button.dataset.reviewId === threat.id);
      if (index >= 0) bookmark.current = { id: threat.id, index, top: buttons[index].getBoundingClientRect().top - list.getBoundingClientRect().top, focus: true, restore: false };
    }
    setCurrent(`threat:${threat.id}`);
    setAdding(false);
    setEditing(threat);
  };
  const finishEdit = () => {
    if (bookmark.current) {
      bookmark.current.focus = Boolean(panel.current?.contains(document.activeElement));
      bookmark.current.restore = true;
    }
    setEditing(null);
  };
  useLayoutEffect(() => {
    const anchor = bookmark.current;
    const list = panel.current;
    if (editing || !anchor?.restore || !list) return;
    bookmark.current = null;
    const buttons = [...list.querySelectorAll<HTMLButtonElement>('[data-review-id]')];
    const target = buttons.find(button => button.dataset.reviewId === anchor.id) ?? buttons[Math.min(anchor.index, buttons.length - 1)];
    setCurrent(target ? `threat:${target.dataset.reviewId}` : '');
    if (target) list.scrollTop += target.getBoundingClientRect().top - list.getBoundingClientRect().top - anchor.top;
    if (anchor.focus) (target ?? list.querySelector<HTMLSelectElement>('select'))?.focus({ preventScroll: true });
  }, [editing]);
  const scope = (ids: string[], interaction?: string) => {
    const objects = ids.flatMap(id => byId.get(id) ?? []);
    const owners = [...owningPages(ids)].map(id => pageNames.get(id)).filter(Boolean).join(', ');
    const flow = objects.find(item => item.kind === 'flow');
    const fallback = interaction && !ids.includes(interaction) ? interaction : ids.length ? (owners || 'Unresolved scope') : 'Model-wide';
    const subject = flow?.name ?? (objects.map(item => item.name).join(', ') || fallback);
    return { subject, page: offPageLabel(flow ? [flow.id, ...ids] : ids) ?? (owners === subject ? '' : owners) };
  };
  const choose = (key: string, ids: string[]) => { setCurrent(key); onSelect(ids); };
  const resetFilters = () => { setQuery(''); setPageFilter(''); setStateFilter(''); setSeverityFilter(''); };
  const register = useCallback<RegisterDraft>(apply => {
    setPending(Boolean(apply));
    onPendingDraft?.(apply);
  }, [onPendingDraft]);
  const byCategory = new Map<string, Threat[]>();
  const categoryLabels = new Map<string, string>();
  const categoryStride = new Map<string, string>();
  for (const threat of filteredThreats) {
    const inferredStride =
      threat.stride ?? (!threat.categoryId && STRIDE_ORDER.includes(threat.category) ? threat.category : undefined);
    const key = threat.categoryId ?? (inferredStride ? STRIDE_ID[inferredStride] : threat.category);
    const list = byCategory.get(key) ?? [];
    list.push(threat);
    byCategory.set(key, list);
    categoryLabels.set(key, threat.categoryName ?? STRIDE_LABEL[inferredStride ?? ''] ?? threat.category);
    if (inferredStride) categoryStride.set(key, inferredStride);
  }
  // Known STRIDE categories first, in canonical order; custom categories trail by label then identity.
  const known = STRIDE_ORDER.flatMap((stride) =>
    [...byCategory.keys()].filter((key) => categoryStride.get(key) === stride),
  );
  const knownSet = new Set(known);
  const unknown = [...byCategory.keys()]
    .filter((key) => !knownSet.has(key))
    .sort((left, right) =>
      (categoryLabels.get(left) ?? left).localeCompare(categoryLabels.get(right) ?? right) || left.localeCompare(right),
    );
  const ordered = [...known, ...unknown];

  const openCount = filteredThreats.filter((threat) => threat.state === 'Open').length;
  const triagedCount = filteredThreats.length - openCount;

  return (
    <div className="threats" ref={panel}>
      <div className="threats-head">
        <h3>
          {openCount} open threat{openCount === 1 ? '' : 's'}
          {triagedCount > 0 ? <span className="threats-accepted-count"> · {triagedCount} triaged</span> : null}
        </h3>
        {onAddThreat && <button
          type="button"
          className="threat-action"
          disabled={pending}
          onClick={() => {
            setEditing(null);
            setAdding((value) => !value);
          }}
        >
          {adding ? 'Close' : '+ Add threat'}
        </button>}
      </div>
      {!linkedRuleId && <><input className="queue-search" type="search" aria-label="Search results" placeholder="Search subjects, rules or IDs"
        value={query} disabled={pending} onChange={event => setQuery(event.target.value)} />
      <div className="register-filters" role="group" aria-label="Register filters">
        <label>Page<select aria-label="Filter by page" value={pageFilter} disabled={pending} onChange={event => setPageFilter(event.target.value)}>
          <option value="">All pages</option><option value="model">Model-wide</option>
          {pages.map(page => <option key={page.id} value={`page:${page.id}`}>{page.name}</option>)}
          {((pageFilter === 'unresolved') || [...threats, ...findings].some(item => item.elementIds.length && !owningPages(item.elementIds).size)) && <option value="unresolved">Unresolved scope</option>}
          {pageFilter.startsWith('page:') && !pageNames.has(pageFilter.slice(5)) && <option value={pageFilter}>Removed page</option>}
        </select></label>
        <label>State<select aria-label="Filter by state" value={stateFilter} disabled={pending} onChange={event => setStateFilter(event.target.value)}>
          <option value="">All states</option>{STATE_OPTIONS.map(option => <option value={option.value} key={option.value}>{option.label}</option>)}
        </select></label>
        <label>Severity<select aria-label="Filter by severity" value={severityFilter} disabled={pending} onChange={event => setSeverityFilter(event.target.value)}>
          <option value="">All severities</option><option value="error">Error</option><option value="warning">Warning</option><option value="info">Info</option><option value="unrated">Unrated (manual)</option>
        </select></label>
      </div></>}
      {filtered && <div className="register-matches"><span>{filteredThreats.length + filteredFindings.length} of {threats.length + findings.length} results</span>
        <button type="button" className="threat-action" disabled={pending} onClick={resetFilters}>Reset filters</button></div>}
      {adding && onAddThreat ? (
        <AddThreatForm
          register={register}
          scopeOptions={scopeOptions}
          onAdd={(draft) => {
            onAddThreat(draft);
            setAdding(false);
          }}
          onCancel={() => setAdding(false)}
        />
      ) : null}
      {editing && onEditThreat && <ThreatEditor key={editing.id} threat={editing} available={threats.some(threat => threat.id === editing.id)} register={register}
        onSave={edit => { onEditThreat(editing, edit); finishEdit(); }} onCancel={finishEdit} />}
      {!filteredThreats.length && !filteredFindings.length && <p className="val-empty">{filtered ? 'No results match these filters.' : 'No findings to display.'}</p>}
      {ordered.map((category) => {
        const items = byCategory.get(category) ?? [];
        return (
          <div key={category} className="threat-group">
            <div className="threat-group-head">
              {categoryLabels.get(category) ?? category}
              <span className="threat-count">{items.length}</span>
            </div>
            {items.map(threat => <RegisterEntry key={threat.id} entry={threat} threat={threat} statement={threat.title} hint={hintFor(threat)} onViewRule={ruleLink(threat)}
              onExplain={onExplain && (() => onExplain(threat))}
              {...scope(threat.elementIds, threat.interaction)} current={current === `threat:${threat.id}`} onChoose={() => choose(`threat:${threat.id}`, threat.elementIds)}>
              {onEditThreat && editing?.id !== threat.id && <button type="button" className="threat-action" disabled={pending} onClick={() => startEdit(threat)}>Edit</button>}
              {onDeleteThreat && threat.manual && <button type="button" className="threat-action" disabled={pending} onClick={() => { if (editing?.id === threat.id) finishEdit(); onDeleteThreat(threat); }}>Delete</button>}
            </RegisterEntry>)}
          </div>
        );
      })}
      {filteredFindings.length > 0 ? (
        <div className="threat-group">
          <div className="threat-group-head">
            Other findings
            <span className="threat-count">{filteredFindings.length}</span>
          </div>
          {filteredFindings.map(finding => <RegisterEntry key={finding.id} entry={finding} statement={finding.message} hint={hintFor(finding)} onViewRule={ruleLink(finding)}
            onExplain={onExplain && (() => onExplain(finding))}
            {...scope(finding.elementIds)} current={current === `finding:${finding.id}`} onChoose={() => choose(`finding:${finding.id}`, finding.elementIds)} />)}
        </div>
      ) : null}
    </div>
  );
}

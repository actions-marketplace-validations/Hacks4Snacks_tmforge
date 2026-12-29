import { useLayoutEffect, useRef, useState } from 'react';
import type { RuleBundle, RuleInfo, RulePackInfo } from './engineClient';
import type { TmForgeExpectedRulePack } from './types';

interface AnalysisSettingsProps {
  /** The full rule catalog from the engine. */
  rules: RuleInfo[];
  /** The rule packs from the engine, in presentation order. */
  packs: RulePackInfo[];
  /** Ids of rule packs the model currently skips. */
  disabledPacks: string[];
  /** Ids of individual rules the model currently skips. */
  disabledRuleIds: string[];
  /** The custom rule packs the engine actually loaded, with any load diagnostics. */
  ruleBundle: RuleBundle;
  /** The custom rule packs this model expects, pinned by content fingerprint. */
  expectedPacks: TmForgeExpectedRulePack[];
  linkedRuleId?: string;
  updating?: boolean;
  findingCounts?: ReadonlyMap<string, number>;
  onViewFindings?: (id: string) => void;
  onTogglePack: (packId: string) => void;
  onToggleRule: (ruleId: string) => void;
  onLoadRuleFile: (file: File) => void;
  onClearRuleFile: () => void;
}

/** The first sentence of a rule description, for the compact one-line row. */
function firstSentence(text: string): string {
  const trimmed = text.trim();
  const end = trimmed.indexOf('. ');
  return end > 0 ? trimmed.slice(0, end + 1) : trimmed;
}

/** A short, readable prefix of a content fingerprint (the full value is in the title attribute). */
function shortFingerprint(fingerprint: string): string {
  return fingerprint.length > 12 ? `${fingerprint.slice(0, 12)}\u2026` : fingerprint;
}

/**
 * The custom rule pack loader: pick a `.tmrules.json`, see exactly which packs loaded (id, version,
 * content fingerprint, rule count) and every diagnostic the loader raised. The model records the
 * loaded identity, so analyzing later without that pack is reported rather than passing quietly.
 */
function CustomRulePacks({
  ruleBundle,
  expectedPacks,
  onLoadRuleFile,
  onClearRuleFile,
}: Pick<AnalysisSettingsProps, 'ruleBundle' | 'expectedPacks' | 'onLoadRuleFile' | 'onClearRuleFile'>) {
  const fileRef = useRef<HTMLInputElement | null>(null);
  const loadedIds = new Set(ruleBundle.rulePacks.map((pack) => pack.id));
  const missing = expectedPacks.filter((pack) => pack.id && !loadedIds.has(pack.id));

  return (
    <div className="val-custom-rules">
      <div className="val-custom-rules-actions">
        <button type="button" className="pack-chip" onClick={() => fileRef.current?.click()}>
          Load rule pack...
        </button>
        {ruleBundle.rulePacks.length > 0 || expectedPacks.length > 0 ? (
          <button type="button" className="pack-chip" onClick={onClearRuleFile}>
            Use built-in rules
          </button>
        ) : null}
        <input
          ref={fileRef}
          type="file"
          accept=".tmrules.json,.json"
          style={{ display: 'none' }}
          onChange={(event) => {
            const file = event.target.files?.[0];
            event.target.value = '';
            if (file) {
              onLoadRuleFile(file);
            }
          }}
        />
      </div>
      {ruleBundle.rulePacks.map((pack) => (
        <div key={pack.id} className="val-rule-pack" title={`${pack.dialect} · fingerprint ${pack.fingerprint}`}>
          <strong>{pack.name}</strong>
          <span className="val-rule-pack-meta">
            {pack.id}
            {pack.version ? ` · ${pack.version}` : ''} · {pack.ruleCount} rule(s) ·{' '}
            {shortFingerprint(pack.fingerprint)}
          </span>
        </div>
      ))}
      {missing.map((pack) => (
        <p key={pack.id} className="val-rule-diag">
          This model expects rule pack “{pack.id}”, which is not loaded. Findings will be incomplete.
        </p>
      ))}
      {ruleBundle.diagnostics.map((diagnostic) => (
        <p key={diagnostic} className="val-rule-diag">
          {diagnostic}
        </p>
      ))}
    </div>
  );
}

/**
 * The per-model analysis-rule picker: choose which rule packs and individual rules the model is
 * analyzed against. The selection travels with the model, so the Studio and the CLI agree.
 */
export function AnalysisSettings({
  rules,
  packs,
  disabledPacks,
  disabledRuleIds,
  ruleBundle,
  expectedPacks,
  linkedRuleId,
  updating,
  findingCounts,
  onViewFindings,
  onTogglePack,
  onToggleRule,
  onLoadRuleFile,
  onClearRuleFile,
}: AnalysisSettingsProps) {
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('all');
  const [severity, setSeverity] = useState('all');
  const [collapsedPacks, setCollapsedPacks] = useState<string[]>([]);
  const [collapsedMatches, setCollapsedMatches] = useState<string[]>([]);
  const [openHelpId, setOpenHelpId] = useState<string | null>(null);
  const list = useRef<HTMLDivElement>(null);
  const searchBox = useRef<HTMLInputElement>(null);
  const pendingFocus = useRef<{ source: HTMLInputElement; neighbor?: HTMLInputElement } | null>(null);
  const query = search.trim().toLowerCase();
  const filtered = Boolean(query || status !== 'all' || severity !== 'all');
  const collapsed = query ? collapsedMatches : collapsedPacks;
  const setCollapsed = query ? setCollapsedMatches : setCollapsedPacks;
  useLayoutEffect(() => {
    if (list.current) list.current.scrollTop = 0;
  }, [query, status, severity]);
  useLayoutEffect(() => {
    const focus = pendingFocus.current;
    pendingFocus.current = null;
    if (!focus || focus.source.isConnected) return;
    const target = focus.neighbor?.isConnected ? focus.neighbor : searchBox.current;
    target?.focus({ preventScroll: true });
    target?.scrollIntoView?.({ block: 'nearest' });
  }, [disabledPacks, disabledRuleIds]);
  const toggle = (input: HTMLInputElement, kind: 'rule' | 'pack', id: string) => {
    if (list.current && !linkedRuleId && status !== 'all' && input === document.activeElement) {
      const selector = kind === 'rule' ? '.val-rule input:enabled' : '.val-group-head input';
      const choices = [...list.current.querySelectorAll<HTMLInputElement>(selector)];
      const index = choices.indexOf(input);
      pendingFocus.current = { source: input, neighbor: choices[index + 1] ?? choices[index - 1] };
    }
    if (kind === 'rule') onToggleRule(id);
    else onTogglePack(id);
  };
  const resetFilters = () => {
    setSearch('');
    setStatus('all');
    setSeverity('all');
    searchBox.current?.focus();
  };

  if (packs.length === 0) {
    return (
      <p className="val-empty">
        Connect the engine to choose which rule packs and rules to analyze against.
      </p>
    );
  }

  const disabledPackSet = new Set(disabledPacks);
  const disabledRuleSet = new Set(disabledRuleIds);
  const enabled = (rule: RuleInfo) => !disabledPackSet.has(rule.pack) && !disabledRuleSet.has(rule.id);
  const enabledCount = rules.filter(enabled).length;
  const rulesByPack = new Map<string, RuleInfo[]>();
  for (const rule of rules) {
    const list = rulesByPack.get(rule.pack);
    if (list) {
      list.push(rule);
    } else {
      rulesByPack.set(rule.pack, [rule]);
    }
  }
  const groups = packs.map(pack => {
    const members = rulesByPack.get(pack.id) ?? [];
    const matches = linkedRuleId ? members.filter(rule => rule.id === linkedRuleId) : members.filter(rule =>
      (status === 'all' || enabled(rule) === (status === 'enabled')) &&
      (severity === 'all' || rule.severity === severity) &&
      (!query || [pack.id, pack.name, rule.id, rule.description, rule.helpText].some(text => text.toLowerCase().includes(query))));
    return { pack, members, matches };
  }).filter(group => group.matches.length);
  const matchingCount = groups.reduce((total, group) => total + group.matches.length, 0);

  return (
    <div ref={list} className="val-settings" data-linked={linkedRuleId || undefined}>
      {!linkedRuleId && <div className="rule-filters" role="group" aria-label="Rule filters">
        <div className="rule-summary" role="status">
          <strong>{rules.length} {rules.length === 1 ? 'rule' : 'rules'}</strong> &middot; {enabledCount} enabled &middot; {rules.length - enabledCount} disabled
        </div>
        <input ref={searchBox} type="search" className="queue-search" aria-label="Search rules" placeholder="Search rules or packs"
          value={search} onChange={event => { setSearch(event.target.value); setCollapsedMatches([]); }} />
        <label>Status<select aria-label="Filter rules by status" value={status} onChange={event => setStatus(event.target.value)}>
          <option value="all">All statuses</option>
          <option value="enabled">Enabled</option>
          <option value="disabled">Disabled</option>
        </select></label>
        <label>Severity<select aria-label="Filter rules by severity" value={severity} onChange={event => setSeverity(event.target.value)}>
          <option value="all">All severities</option>
          <option value="error">Error</option>
          <option value="warning">Warning</option>
          <option value="info">Info</option>
        </select></label>
        {filtered && <div className="register-matches">
          <span role="status">{matchingCount} of {rules.length} {rules.length === 1 ? 'rule' : 'rules'}</span>
          <button type="button" className="threat-action" onClick={resetFilters}>Reset filters</button>
        </div>}
      </div>}
      <CustomRulePacks
        ruleBundle={ruleBundle}
        expectedPacks={expectedPacks}
        onLoadRuleFile={onLoadRuleFile}
        onClearRuleFile={onClearRuleFile}
      />
      {!groups.length && <p className="val-empty" role="status">{linkedRuleId ? 'This rule is no longer available.' : 'No matching rules.'}</p>}
      {groups.map(({ pack, members, matches }) => {
        const packEnabled = !disabledPackSet.has(pack.id);
        const expanded = Boolean(linkedRuleId) || !collapsed.includes(pack.id);
        const count = members.filter(enabled).length;
        return (
          <div key={pack.id} className="val-group">
            <div className="val-group-head">
              <input type="checkbox" checked={packEnabled} aria-label={`${pack.name} rule pack`}
                title={`${packEnabled ? 'Disable' : 'Enable'} the ${pack.name} rule pack`} onChange={event => toggle(event.currentTarget, 'pack', pack.id)} />
              {linkedRuleId ? <strong>{pack.name}</strong> : <button type="button" aria-expanded={expanded} onClick={() => setCollapsed(previous => expanded
                ? [...previous, pack.id] : previous.filter(id => id !== pack.id))}>
                <span className={`val-caret${expanded ? ' open' : ''}`} aria-hidden>▸</span>
                {pack.name}
                <span className="pack-chip-count">{count}/{members.length} enabled</span>
              </button>}
            </div>
            {expanded && matches.map((rule) => {
              const ruleEnabled = enabled(rule);
              const helpOpen = linkedRuleId === rule.id || openHelpId === rule.id;
              const checkboxId = `val-rule-toggle-${rule.id}`;
              const helpPanelId = `val-rule-help-${rule.id}`;
              const resultId = `val-rule-result-${rule.id}`;
              const findings = ruleEnabled && !updating ? findingCounts?.get(rule.id) ?? 0 : 0;
              const result = !ruleEnabled ? 'Disabled' : updating ? 'Updating' : !findingCounts ? 'Not evaluated'
                : findings === 0 ? 'No findings' : `${findings} ${findings === 1 ? 'finding' : 'findings'}`;
              return (
                <div key={rule.id} data-analysis-key={rule.id} className={`val-rule-item${helpOpen ? ' is-help-open' : ''}`} tabIndex={linkedRuleId ? -1 : undefined}>
                  <div className={`val-rule${ruleEnabled ? '' : ' is-off'}`}>
                    <input type="checkbox" id={checkboxId} aria-label={`Rule ${rule.id}`} aria-describedby={resultId} checked={ruleEnabled} disabled={!packEnabled}
                      onChange={event => toggle(event.currentTarget, 'rule', rule.id)} onKeyDown={event => {
                        if (event.key === 'Enter') { event.preventDefault(); event.currentTarget.click(); }
                      }} />
                    <span className={`sev-dot sev-${rule.severity}`} aria-hidden />
                    <label htmlFor={checkboxId} className="val-rule-id"><code>{rule.id}</code> <span>{rule.severity}</span></label>
                    {!helpOpen && <label htmlFor={checkboxId} className="val-rule-desc" title={rule.description}>
                      {firstSentence(rule.description)}
                    </label>}
                    <div className="val-rule-actions">
                      <span id={resultId} className="val-rule-result">{findings > 0 && onViewFindings
                        ? <button type="button" className="threat-action" onClick={() => onViewFindings(rule.id)}
                          aria-label={`View findings for ${rule.id} (${findings})`}>{result}</button>
                        : result}</span>
                      {!linkedRuleId && <button type="button" className="val-rule-help" aria-expanded={helpOpen} aria-controls={helpPanelId}
                        aria-label={`${helpOpen ? 'Hide' : 'Show'} help for ${rule.id}`} title={helpOpen ? 'Hide rule help' : 'What does this rule check?'}
                        onClick={() => setOpenHelpId(helpOpen ? null : rule.id)}>?</button>}
                    </div>
                  </div>
                  {helpOpen ? (
                    <div id={helpPanelId} className="val-rule-help-panel">
                      <p className="val-help-label">What it checks</p>
                      <p className="val-help-text">{rule.description}</p>
                      {rule.helpText ? (
                        <>
                          <p className="val-help-label">How to fix</p>
                          <p className="val-help-text">{rule.helpText}</p>
                        </>
                      ) : null}
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>
        );
      })}
    </div>
  );
}

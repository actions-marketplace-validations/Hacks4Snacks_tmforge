import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { assistantContext, buildPrompt, MAX_CHAT_BYTES, parseReply, promptHistory, restoreChat, saveChat, type AssistantMode, type AssistantScope, type AssistantTarget, type CopilotStore, type Evidence, type Exchange, type Proposal } from './assistant';
import { CopilotAccessError, type AskCopilot, type CopilotAccess } from './editorContext';
import type { PropertyDescriptorInfo } from './engineClient';
import { StudioIcon } from './icons';
import type { WorkflowLedger } from './outline';
import type { TmForgeModel } from './types';
import './copilot.css';

interface PanelProps {
  open: boolean;
  ask: AskCopilot;
  store?: CopilotStore;
  pickEvidence?: () => Promise<Evidence[]>;
  target: AssistantTarget;
  explicitTarget?: AssistantTarget;
  pageId: string;
  model: TmForgeModel;
  ledger?: WorkflowLedger;
  revision: string;
  schema: PropertyDescriptorInfo[];
  editing: boolean;
  onApply: (proposal: Proposal, signal: AbortSignal) => Promise<void>;
  onClose: () => void;
}

const setupGuide = 'https://github.com/Hacks4Snacks/tmforge/blob/main/src/ThreatModelForge.Studio/README.md#local-copilot';
const setup = {
  missingGh: ['GitHub CLI is required for sign-in.', 'Get GitHub CLI', 'https://cli.github.com/'],
  missingRuntime: ['GitHub Copilot CLI was not found.', 'Get Copilot CLI', 'https://github.com/github/copilot-cli'],
  missingSdk: ['The selected Python environment needs the GitHub Copilot SDK.', 'Studio setup guide', setupGuide],
  missingPython: ['Studio could not start Python 3.11 or later.', 'Studio setup guide', setupGuide],
} as const;

function DeviceCode({ code }: { code: string }) {
  const input = useRef<HTMLInputElement>(null);
  const [label, setLabel] = useState('Copy code');
  async function copy() {
    try {
      await navigator.clipboard.writeText(code);
      setLabel('Copied');
    } catch {
      input.current?.select();
      setLabel('Selected');
    }
  }
  return <>
    <h3>Enter this code on GitHub</h3>
    <div className="copilot-code">
      <input ref={input} aria-label="One-time code" readOnly value={code} onFocus={event => event.currentTarget.select()} />
      <button autoFocus type="button" className="btn" aria-live="polite" onClick={() => void copy()}>{label}</button>
    </div>
    <a className="btn btn-primary" href="https://github.com/login/device" target="_blank" rel="noopener noreferrer">Open GitHub</a>
    <p className="copilot-waiting" role="status">Waiting for approval on GitHub...</p>
  </>;
}

type SignInState = CopilotAccess | { status: 'checking' } | { status: 'authorizing'; code?: string } | { status: 'failed'; message: string };

const scopeLevel: Record<AssistantScope, number> = { none: 0, selection: 1, page: 2, model: 3 };

function SignIn({ request, initial, onReady }: {
  request: NonNullable<AskCopilot['access']>;
  initial?: CopilotAccess;
  onReady: (access: CopilotAccess) => void;
}) {
  const [state, setState] = useState<SignInState>(initial ?? { status: 'checking' });
  const action = state.status === 'checking' ? 'status' : state.status === 'authorizing' ? 'login' : undefined;
  useEffect(() => {
    if (!action) {
      const recheck = () => { if (document.visibilityState === 'visible') setState({ status: 'checking' }); };
      document.addEventListener('visibilitychange', recheck);
      return () => document.removeEventListener('visibilitychange', recheck);
    }
    const controller = new AbortController();
    const { signal } = controller;
    const receive = (code: string) => { if (!signal.aborted) setState({ status: 'authorizing', code }); };
    void request(action, receive, signal).then(result => {
      if (signal.aborted) return;
      if (result.status === 'ready') onReady(result);
      else setState(result);
    }, failure => {
      if (!signal.aborted) setState({ status: 'failed', message: failure instanceof Error ? failure.message : 'Could not connect to Copilot.' });
    });
    return () => controller.abort();
  }, [action, request, onReady]);

  if (state.status === 'checking') return <div className="copilot-access"><p role="status" className="copilot-waiting">Connecting to Copilot...</p></div>;
  if (state.status === 'authorizing') return <div className="copilot-access">
    {state.code ? <DeviceCode code={state.code} /> : <p className="copilot-waiting" role="status">Starting GitHub sign-in...</p>}
    <button type="button" className="threat-action" onClick={() => setState({ status: 'signedOut' })}>Cancel sign-in</button>
  </div>;

  const prerequisite = state.status in setup ? setup[state.status as keyof typeof setup] : undefined;
  return <div className="copilot-access">
    {prerequisite ? <>
      <h3>Set up Copilot</h3>
      <p>{prerequisite[0]}</p>
      <a className="btn btn-primary" href={prerequisite[2]} target="_blank" rel="noopener noreferrer">{prerequisite[1]}</a>
    </> : state.status === 'noAccess' || state.status === 'modelsUnavailable' ? <>
      <h3>Signed in{state.login && ` as @${state.login}`}</h3>
      {state.status === 'noAccess' ? <>
        <p>No Copilot models are enabled for this account. Check your Copilot plan or organization policy.</p>
        <a className="btn" href="https://github.com/settings/copilot" target="_blank" rel="noopener noreferrer">Copilot settings</a>
      </> : <p role="alert">Could not check available Copilot models. Check your connection and try again.</p>}
    </> : state.status === 'failed' ? <>
      <h3>Copilot unavailable</h3><p role="alert">{state.message}</p>
    </> : <>
      <h3>Sign in to Copilot</h3>
      <p>Use an account with Copilot access. This also signs in GitHub CLI on this computer.</p>
      {state.status === 'expired' && <p role="alert">The code expired. Sign in again for a new code.</p>}
      {state.status === 'denied' && <p role="alert">GitHub authorization was denied.</p>}
      {state.status === 'loginFailed' && <p role="alert">GitHub sign-in did not finish. Check your connection and try again.</p>}
      <button autoFocus type="button" className="btn btn-primary" onClick={() => setState({ status: 'authorizing' })}>Sign in with GitHub</button>
    </>}
    <button type="button" className="threat-action" onClick={() => setState({ status: 'checking' })}><StudioIcon name="replay" />Check again</button>
  </div>;
}

function Preview({ proposal, model, pageId }: { proposal: Proposal; model: TmForgeModel; pageId: string }) {
  if ('model' in proposal) return <ul className="copilot-model-edits">{proposal.edits.map(({ path, label, before, after }, index) =>
    <li key={index}><details>
      <summary><strong>{label}</strong></summary>
      <small>{path}</small>
      {before !== undefined && <del>{before}</del>}
      {after !== undefined && <ins>{after}</ins>}
    </details></li>)}</ul>;
  if ('draft' in proposal) {
    const { name, boundaries, elements, flows } = proposal.draft;
    const names = new Map([...boundaries, ...elements].map(item => [item.alias, item.name]));
    return <>
      <strong>New page: {name}</strong>
      <ul>
        {boundaries.map(zone => <li key={zone.alias}>Boundary: {zone.name}</li>)}
        {elements.map(item => <li key={item.alias}>{item.name} ({item.kind}){item.boundary && ` in ${names.get(item.boundary)}`}</li>)}
        {flows.map((flow, index) => <li key={index}>{names.get(flow.from)} &rarr; {names.get(flow.to)}: {flow.name}</li>)}
      </ul>
    </>;
  }
  const page = model.diagrams?.find(item => item.id === pageId) ?? model;
  return <ul>{proposal.changes.map(({ id, field, value }) => {
    const item = [...page.elements, ...page.flows].find(object => object.id === id)!;
    const previous = field === 'name' ? item.name : item.properties?.[field];
    return <li key={`${id}:${field}`}><strong title={id}>{item.name}</strong> / {field === 'name' ? 'Name' : field}
      <del>{previous ?? '(unset)'}</del><ins>{value}</ins>
    </li>;
  })}</ul>;
}

export function CopilotPanel({ open, ask, store, pickEvidence, target, explicitTarget, model, ledger, revision, pageId, schema, editing, onApply, onClose }: PanelProps) {
  const [access, setAccess] = useState<CopilotAccess>();
  const connected = !ask.access || access?.status === 'ready';
  const [mode, setMode] = useState<AssistantMode>('Ask');
  const [scope, setScope] = useState<AssistantScope>('selection');
  const [question, setQuestion] = useState('');
  const [sources, setSources] = useState<Evidence[]>([]);
  const [conversation, setConversation] = useState(() => restoreChat(store));
  const [allowWiderHistory, setAllowWiderHistory] = useState(false);
  const { turns, followUp } = conversation;
  const setTurns = (entries: Exchange[]) => setConversation(current => ({ ...current, turns: entries }));
  const [pending, setPending] = useState<{ proposal: Proposal; revision: string; pageId: string; ledger?: WorkflowLedger }>();
  const [busy, setBusy] = useState<'sending' | 'applying' | 'reading'>();
  const [error, setError] = useState('');
  const [storageUnavailable, setStorageUnavailable] = useState(false);
  const request = useRef<AbortController | null>(null);
  const input = useRef<HTMLTextAreaElement>(null);
  const picker = useRef<HTMLInputElement>(null);
  const log = useRef<HTMLDivElement>(null);
  const titleId = useId();
  const effectiveMode = editing ? mode : 'Ask';
  const hasTarget = target.ids.length > 0 || Boolean(target.finding);
  const effectiveScope = effectiveMode === 'Draft' || (scope === 'selection' && !hasTarget) ? 'none' : scope;
  const context = assistantContext(model, pageId, target, effectiveScope, schema, ledger);
  const label = effectiveScope === 'model' ? 'Entire model' : effectiveScope === 'page' ? 'Current page' : effectiveScope === 'none' ? 'No model data'
    : context.finding ? `Finding: ${context.finding.rule ?? context.finding.statement}`
    : context.objects.map(item => item.name).join(', ');
  const history = open && connected && !busy ? promptHistory(effectiveMode, question.trim(), context, schema, sources, turns) : [];
  const widerHistory = history.some(turn => scopeLevel[turn.shared ?? 'model'] > scopeLevel[effectiveScope]);
  const includeHistory = followUp && (!widerHistory || allowWiderHistory);
  const stale = pending && (revision !== pending.revision || pageId !== pending.pageId || ledger !== pending.ledger);
  const ready = connected && question.trim() && !pending && !busy && (effectiveMode !== 'Edit' || context.model || context.objects.length > 0);

  useLayoutEffect(() => { setAllowWiderHistory(false); }, [effectiveScope, open]);
  useEffect(() => {
    if (!store || busy) return;
    try {
      saveChat(store, turns, followUp);
      setStorageUnavailable(false);
    } catch { setStorageUnavailable(true); }
  }, [store, turns, followUp, busy]);

  useLayoutEffect(() => {
    if (!open) { setAccess(undefined); return; }
    return () => { request.current?.abort(); };
  }, [open]);
  useLayoutEffect(() => {
    if (!open || !explicitTarget) return;
    setScope('selection');
    setMode('Ask');
    if (explicitTarget.finding) setQuestion(current => current || 'Explain this finding, suggest mitigations and identify missing evidence.');
    input.current?.focus();
  }, [open, explicitTarget]);
  useLayoutEffect(() => {
    if (open && connected && !busy && !pending) input.current?.focus();
  }, [open, connected, busy, pending]);
  useEffect(() => {
    if (!open || !log.current) return;
    const preview = log.current.querySelector<HTMLElement>('.copilot-preview');
    if (preview && !error) preview.scrollIntoView?.({ block: 'nearest' });
    else log.current.scrollTop = log.current.scrollHeight;
  }, [open, connected, turns, pending, error]);

  async function attach(files: File[] = []) {
    const controller = new AbortController();
    request.current = controller;
    setError('');
    setBusy('reading');
    try {
      if (files.length + sources.length > 5 || files.some(file => file.size > 48000)) throw new Error('Choose up to five text files, each up to 48 KB.');
      const additions = pickEvidence ? await pickEvidence() : await Promise.all(files.map(async file => ({ name: file.name, text: await file.text() })));
      if (controller.signal.aborted) return;
      if (additions.length + sources.length > 5) throw new Error('Choose up to five text files.');
      if (additions.some(file => /[\0\ufffd]/.test(file.text))) throw new Error('Choose UTF-8 text files.');
      setSources([...sources, ...additions]);
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Could not read the selected files.');
    } finally { request.current = null; setBusy(undefined); }
  }

  async function send() {
    if (!ready) return;
    const controller = new AbortController();
    request.current = controller;
    const exchange = { question: question.trim(), scope: label, shared: effectiveScope, mode: effectiveMode, answer: '' };
    const previous = turns.slice(-19);
    setBusy('sending');
    setError('');
    let reply = '';
    let replyBytes = 0;
    const encoder = new TextEncoder();
    try {
      const prompt = buildPrompt(effectiveMode, exchange.question, context, schema, sources, includeHistory ? history : []);
      setTurns([...previous, exchange]);
      setQuestion('');
      await ask(prompt, chunk => {
        if (controller.signal.aborted) return;
        replyBytes += encoder.encode(chunk).length;
        if (replyBytes > MAX_CHAT_BYTES) throw new Error('Reply exceeded 64 KiB.');
        reply += chunk;
        if (effectiveMode === 'Ask') setTurns([...previous, { ...exchange, answer: reply }]);
      }, controller.signal);
      controller.signal.throwIfAborted();
      const { answer, proposal } = parseReply(effectiveMode, reply, context, schema);
      setTurns([...previous, { ...exchange, answer, outcome: proposal ? 'proposed' : undefined }]);
      setSources([]);
      if (proposal) setPending({ proposal, pageId, revision, ledger });
    } catch (failure) {
      setTurns(turns);
      setQuestion(exchange.question);
      if (controller.signal.aborted) return;
      if (ask.access && failure instanceof CopilotAccessError) setAccess(failure.access);
      else setError(failure instanceof Error ? failure.message : 'Could not reach Copilot.');
    } finally {
      request.current = null;
      setBusy(undefined);
    }
  }

  function finishProposal(outcome: 'accepted' | 'rejected') {
    setTurns(turns.map((turn, index) => index === turns.length - 1 ? { ...turn, outcome } : turn));
    setPending(undefined);
    setError('');
  }

  async function accept() {
    if (!pending || stale || busy || !editing) return;
    const controller = new AbortController();
    request.current = controller;
    setError('');
    setBusy('applying');
    try {
      await onApply(pending.proposal, controller.signal);
      finishProposal('accepted');
    } catch (failure) {
      if (!controller.signal.aborted) setError(failure instanceof Error ? failure.message : 'Could not apply changes.');
    } finally {
      request.current = null;
      setBusy(undefined);
    }
  }

  const suggestions = effectiveMode === 'Draft' ? ['Draft a diagram from the attached sources.']
    : effectiveMode === 'Edit' && context.model ? ['Repair workflows after my changes. Preserve the intended routes and ask about ambiguous steps.', 'Update the diagram from the attached sources.']
    : effectiveMode === 'Edit' ? ['Suggest clearer names.', 'Draft a review context note.']
    : context.finding ? ['Explain this finding.', 'Suggest mitigations and evidence to verify them.']
    : !context.objects.length ? ['What should I model first?', 'Review the attached architecture notes.']
    : ['Explain the data flow.', 'What evidence is missing?', 'Which trust boundaries matter here?'];
  return <aside className="copilot-panel" aria-labelledby={titleId} hidden={!open} onKeyDown={event => {
    if (event.key === 'Escape' && !event.defaultPrevented) { event.stopPropagation(); onClose(); }
  }}>
    <header><StudioIcon name="bolt" /><div className="copilot-title"><h2 id={titleId}>GitHub Copilot</h2>
      {access?.status === 'ready' && <small role="status" title={access.login}>Connected{access.login && ` as @${access.login}`}</small>}
    </div>
      {(connected || turns.length > 0) && <button type="button" className="threat-action" disabled={Boolean(busy)} onClick={() => {
        setConversation({ turns: [], followUp: true }); setSources([]); setPending(undefined); setQuestion(''); setScope('selection'); setMode('Ask'); setError(''); input.current?.focus();
      }}>Clear chat</button>}
      <button type="button" className="rail-button" title="Close Copilot" aria-label="Close Copilot" onClick={onClose}>&times;</button>
    </header>
    {open && ask.access && !connected && <SignIn request={ask.access} initial={access} onReady={setAccess} />}
    {connected && <>
    {!pending && <div className="copilot-modes" role="group" aria-label="Copilot mode">
      {(['Ask', 'Edit', 'Draft'] as const).map(option => <button type="button" key={option} aria-pressed={option === effectiveMode}
        title={option === 'Ask' ? 'Ask about shared context' : option === 'Edit' ? 'Propose changes within the shared scope' : 'Propose a new diagram page'}
        disabled={Boolean(busy || (!editing && option !== 'Ask'))} onClick={() => { setMode(option); setError(''); input.current?.focus(); }}>{option}</button>)}
    </div>}
    <div className="copilot-log" ref={log}>
      {storageUnavailable && <p>Chat storage is unavailable. This conversation is in memory only.</p>}
      {!turns.length && <div className="copilot-suggestions">{suggestions.map(prompt => <button type="button" key={prompt}
        onClick={() => { setQuestion(prompt); input.current?.focus(); }}>{prompt}</button>)}</div>}
      {turns.map((turn, index) => <div className="copilot-turn" key={index}>
        <div className="copilot-question"><small>{turn.scope}{turn.outcome && ` / ${turn.outcome}`}</small>{turn.question}</div>
        {turn.answer && <div className="copilot-answer">{turn.answer}</div>}
      </div>)}
      {busy && <div role="status">{busy === 'sending' ? 'Responding...' : busy === 'reading' ? 'Reading files...' : 'Checking changes...'}</div>}
      {pending && <section className="copilot-preview" aria-label="Proposed changes">
        <h3>{'model' in pending.proposal ? `Entire model (${pending.proposal.edits.length} changes)` : 'changes' in pending.proposal ? `Proposed edits (${pending.proposal.changes.length})` : 'Proposed diagram'}</h3>
        {ledger && 'model' in pending.proposal && pending.proposal.replacesPaths && <p>Switch to the embedded workflows. The attached ledger file will not change.</p>}
        {stale ? <p role="alert">The diagram changed. Reject this proposal and ask again.</p> : <Preview proposal={pending.proposal} model={model} pageId={pageId} />}
      </section>}
      {error && <p role="alert">{error}</p>}
    </div>
    {pending ? <div className="copilot-decisions">
      <button className="btn btn-primary" type="button" disabled={Boolean(stale || busy || !editing)} onClick={() => void accept()}>Accept</button>
      <button className="btn" type="button" disabled={Boolean(busy)} onClick={() => finishProposal('rejected')}>Reject</button>
    </div> : <form className="copilot-composer" onSubmit={event => { event.preventDefault(); void send(); }}>
      <div className="copilot-scope">
        <select aria-label="Shared model context" value={effectiveScope} title={label} disabled={Boolean(busy || pending || effectiveMode === 'Draft')}
          onChange={event => setScope(event.target.value as AssistantScope)}>
          <option value="none">No model data</option>
          {hasTarget && <option value="selection">{effectiveScope === 'selection' ? label : 'Selection'}</option>}
          <option value="page">Current page</option>
          <option value="model">Entire model</option>
        </select>
        <input type="file" hidden multiple ref={picker} aria-label="Select source files" onChange={event => {
          const files = Array.from(event.target.files ?? []); event.target.value = '';
          if (files.length) void attach(files);
        }} />
        <button className="btn" type="button" disabled={Boolean(busy) || sources.length >= 5}
          title="Attach text sources for review" onClick={() => pickEvidence ? void attach() : picker.current?.click()}>Attach</button>
      </div>
      {effectiveMode === 'Edit' && !context.model && <button type="button" className="threat-action" disabled={Boolean(busy)}
        onClick={() => { setScope('model'); setError(''); input.current?.focus(); }}>Edit entire model</button>}
      {effectiveMode === 'Edit' && context.model && turns.length > 0 && !question && <button type="button" className="threat-action" disabled={Boolean(busy)}
        onClick={() => { setQuestion(suggestions[0]); input.current?.focus(); }}><StudioIcon name="branch" />Repair workflows</button>}
      {sources.map((source, index) => <button key={index} type="button" className="copilot-source" disabled={Boolean(busy)}
        aria-label={`Remove ${source.name}`} onClick={() => setSources(sources.filter((_, position) => position !== index))}>{source.name} &times;</button>)}
      {history.length > 0 && <label><input type="checkbox" disabled={Boolean(busy)} checked={includeHistory} onChange={event => {
        setAllowWiderHistory(widerHistory && event.target.checked);
        setConversation({ turns, followUp: event.target.checked });
      }} /> Include {history.length} previous {history.length === 1 ? 'reply' : 'replies'}{widerHistory && ' from broader context'}</label>}
      <details><summary>Context sent to Copilot</summary><pre>{JSON.stringify({ context, sources, history: includeHistory ? history : [] }, null, 2)}</pre></details>
      <div className="copilot-input">
        <textarea ref={input} rows={3} aria-label="Message Copilot" placeholder={effectiveMode === 'Ask' ? 'Ask Copilot' : effectiveMode === 'Draft' ? 'Describe the new diagram' : 'Describe the change'}
          disabled={Boolean(busy || pending)} value={question} onChange={event => setQuestion(event.target.value)} onKeyDown={event => {
            if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) { event.preventDefault(); if (!event.repeat) void send(); }
          }} />
        {busy === 'sending' ? <button type="button" className="btn btn-icon" title="Stop" aria-label="Stop response" onClick={() => request.current?.abort()}>&#9632;</button>
          : <button className="btn btn-primary btn-icon" type="submit" disabled={!ready} title="Send to Copilot" aria-label="Send to Copilot">&uarr;</button>}
      </div>
    </form>}
    </>}
  </aside>;
}

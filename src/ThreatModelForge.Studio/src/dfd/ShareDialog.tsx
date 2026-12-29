import { useEffect, useId, useRef, useState } from 'react';
import { loadWasmEngine, offlineEngine, type PreflightResult } from './engineClient';
import { pagesFromModel } from './mapping';
import { workflowDiagnostics } from './outline';
import { createShareUrl, readShareFragment } from './shareLink';
import type { InteractiveOptions, InteractiveRequest } from './interactive';
import type { TmForgeModel } from './types';

export type ShareRequest =
  | InteractiveRequest
  | { mode: 'create'; json: string; pageUrl: string }
  | { mode: 'open'; fragment: string; hasWorkspace: boolean };

interface ShareDialogProps {
  request: ShareRequest;
  onClose: () => void;
  onOpen: (model: TmForgeModel) => void;
  onDownload: (json: string) => void;
}

export function ShareDialog({ request, onClose, onOpen, onDownload }: ShareDialogProps) {
  const titleId = useId();
  const panel = useRef<HTMLDivElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const linkInput = useRef<HTMLInputElement>(null);
  const [result, setResult] = useState<{
    pending: boolean; url?: string; model?: TmForgeModel; preflight?: PreflightResult; error?: string;
  }>({ pending: true });
  const [copyError, setCopyError] = useState('');
  const [copied, setCopied] = useState(false);
  const exportRun = useRef<AbortController | null>(null);

  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    cancel.current?.focus();
    return () => previous?.focus();
  }, []);

  useEffect(() => {
    if (request.mode === 'interactive') {
      setResult({ pending: false });
      return () => exportRun.current?.abort();
    }
    let active = true;
    setResult({ pending: true });
    setCopied(false);
    setCopyError('');
    void (async () => {
      try {
        if (request.mode === 'create') {
          const url = await createShareUrl(request.json, request.pageUrl);
          if (active) setResult({ pending: false, url });
          return;
        }
        const json = await readShareFragment(request.fragment);
        if (!active || json === null) return;
        const localEngine = await loadWasmEngine();
        if (!active) return;
        if (!localEngine) {
          throw new Error('Opening a shared model requires the in-browser engine. Enable WebAssembly or ask the sender for a model file. Nothing was sent to the server.');
        }
        const preflight = await localEngine.preflight(new TextEncoder().encode(json), 'tmforge-json');
        if (!active) return;
        if (!preflight.success) {
          setResult({ pending: false, preflight });
          return;
        }
        const model = await offlineEngine.read(json);
        if (model.version !== '0.1' || !Array.isArray(model.elements) || !Array.isArray(model.flows)) {
          throw new Error('This link does not contain a supported Studio model. Ask the sender for a model file.');
        }
        const diagnostics = workflowDiagnostics(preflight.diagnostics, model.workflowGuide, pagesFromModel(model));
        if (active) setResult({ pending: false, model, preflight: { ...preflight, diagnostics } });
      } catch (error) {
        if (active) setResult({ pending: false, error: error instanceof Error ? error.message : 'Could not read the share link.' });
      }
    })();
    return () => { active = false; };
  }, [request]);

  const copyLink = async () => {
    if (!result.url) return;
    try {
      await navigator.clipboard.writeText(result.url);
      setCopied(true);
      setCopyError('');
    } catch {
      setCopyError('Clipboard access is unavailable. Copy the selected link or download the model.');
      linkInput.current?.focus();
      linkInput.current?.select();
    }
  };

  const interactive = request.mode === 'interactive' ? request : undefined;
  const close = () => { exportRun.current?.abort(); onClose(); };
  async function download(options: InteractiveOptions) {
    if (!interactive || result.pending) return;
    const run = new AbortController();
    exportRun.current = run;
    setResult({ pending: true });
    try {
      await interactive.download(options, run.signal);
      if (!run.signal.aborted) onClose();
    } catch (error) {
      if (!run.signal.aborted) setResult({ pending: false, error: error instanceof Error ? error.message : 'Could not export the interactive model.' });
    }
  }

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby={titleId}
      onClick={close}
      onKeyDown={(event) => {
        event.stopPropagation();
        if (event.key === 'Escape') {
          event.preventDefault();
          close();
        }
        if (event.key === 'Tab') {
          const controls = panel.current?.querySelectorAll<HTMLElement>('button:not(:disabled), input:not(:disabled)');
          const first = controls?.[0];
          const last = controls?.[controls.length - 1];
          if (event.shiftKey && document.activeElement === first) {
            event.preventDefault();
            last?.focus();
          } else if (!event.shiftKey && document.activeElement === last) {
            event.preventDefault();
            first?.focus();
          }
        }
      }}>
      <div ref={panel} className="modal preflight-modal" onClick={(event) => event.stopPropagation()}>
        <header className="merge-head"><h2 id={titleId}>{interactive ? 'Export interactive threat model' : request.mode === 'create' ? 'Share model' : 'Open shared model'}</h2></header>
        {request.mode === 'interactive' ? <form className="interactive-options" onSubmit={event => {
          event.preventDefault();
          const selected = new FormData(event.currentTarget);
          void download({ analysis: selected.has('analysis'), notes: selected.has('notes'), evidence: selected.has('evidence') });
        }}>
          <strong>{request.filename}</strong>
          <p>{request.pages} {request.pages === 1 ? 'sheet' : 'sheets'} &middot; {request.paths} declared {request.paths === 1 ? 'workflow' : 'workflows'} &middot; Offline HTML</p>
          <p>Anyone with the file can read the model, including all properties, metadata and saved threat decisions. The file is not encrypted.</p>
          {request.workflowError && <p role="alert">Workflows omitted: {request.workflowError}</p>}
          {request.analysis === 'offline' ? <p>Engine offline. Only saved threats will be included.</p>
            : <label><input type="checkbox" name="analysis" defaultChecked disabled={result.pending} />
              {request.analysis === 'current' ? 'Include current analysis results' : 'Run analysis and include the results'}</label>}
          {request.hasNotes && <label><input type="checkbox" name="notes" disabled={result.pending} />Include model notes and authors</label>}
          {request.hasEvidence && <label><input type="checkbox" name="evidence" disabled={result.pending} />Include attached ledger citations and source locations</label>}
          {result.error && <p role="alert">{result.error}</p>}
          <div className="preflight-actions share-actions">
            <button type="button" ref={cancel} className="btn" onClick={close}>Cancel</button>
            <button type="submit" className="btn btn-primary" disabled={result.pending}>{result.pending ? 'Preparing...' : 'Download HTML'}</button>
          </div>
        </form> : <>
        {request.mode === 'create' ? (
          <p className="merge-intro">Anyone with this link can read the full model. It is not encrypted and may remain in browser history, clipboard, and chat logs.</p>
        ) : (
          <p className="merge-intro">{request.hasWorkspace
            ? 'Opening this model replaces the current workspace, including unsaved changes. Cancel to keep your work.'
            : 'This link contains a model shared with you. Open it in this workspace?'}</p>
        )}
        {result.pending && <p role="status">{request.mode === 'create' ? 'Preparing link...' : 'Checking shared model locally...'}</p>}
        {result.error && <p role="alert">{result.error}</p>}
        {result.url && <label className="share-link-field">Share link
          <input ref={linkInput} readOnly value={result.url} onFocus={(event) => event.target.select()} />
        </label>}
        {result.preflight && result.preflight.diagnostics.length > 0 && (
          <ol className="preflight-diagnostics">
            {result.preflight.diagnostics.map((diagnostic, index) => (
              <li key={`${diagnostic.code}:${index}`}>
                <div className="preflight-diagnostic-head"><strong>{diagnostic.severity}</strong><code>{diagnostic.code}</code></div>
                <code className="preflight-path">{diagnostic.path}</code>
                <p>{diagnostic.message}</p>
              </li>
            ))}
          </ol>
        )}
        {copyError && <p role="alert">{copyError}</p>}
        {copied && <p role="status">Link copied.</p>}
        <div className="preflight-actions share-actions">
          <button ref={cancel} className="btn" onClick={onClose}>{request.mode === 'open' ? 'Cancel' : 'Close'}</button>
          {request.mode === 'create' && <button className="btn" onClick={() => onDownload(request.json)}>Download model</button>}
          {request.mode === 'create' && <button className="btn btn-primary" disabled={!result.url} onClick={copyLink}>Copy link</button>}
          {request.mode === 'open' && <button className="btn btn-primary" disabled={!result.model} onClick={() => result.model && onOpen(result.model)}>Open model</button>}
        </div>
        </>}
      </div>
    </div>
  );
}

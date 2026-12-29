import type { Finding, Threat } from './engineClient';
import { compactWorkflowGuide, type LedgerCitation, type ReviewPath, type WorkflowLedger } from './outline';
import type { TmForgeModel } from './types';

export interface InteractiveOptions {
  analysis: boolean;
  notes: boolean;
  evidence: boolean;
}

export interface InteractiveRequest {
  mode: 'interactive';
  filename: string;
  pages: number;
  paths: number;
  workflowError?: string;
  analysis: 'current' | 'available' | 'offline';
  hasNotes: boolean;
  hasEvidence: boolean;
  download: (options: InteractiveOptions, signal: AbortSignal) => Promise<void>;
}

export interface InteractiveSnapshot {
  title: string;
  pageId: string;
  model: TmForgeModel;
  analysis?: { threats: Threat[]; findings: Finding[] };
  workflowsOmitted?: boolean;
  citations?: {
    elements: [string, LedgerCitation[]][];
    flows: [string, LedgerCitation[]][];
    paths: LedgerCitation[][];
  };
}

export function interactiveSnapshot(model: TmForgeModel, title: string, pageId: string,
  workflows: { paths: ReviewPath[]; ledger?: WorkflowLedger; error?: string }, options: InteractiveOptions,
  analysis?: InteractiveSnapshot['analysis']): InteractiveSnapshot {
  const { paths, ledger, error } = workflows;
  const citations = options.evidence && !error && ledger?.citations;
  return {
    title, pageId,
    model: { ...model, notes: options.notes ? model.notes : undefined,
      workflowGuide: !error && paths.length ? compactWorkflowGuide(paths) : undefined },
    analysis: options.analysis ? analysis : undefined,
    workflowsOmitted: Boolean(error) || undefined,
    citations: citations ? { elements: [...citations.elements], flows: [...citations.flows], paths: citations.paths } : undefined,
  };
}

export async function interactiveHtml(snapshot: InteractiveSnapshot): Promise<Blob> {
  const { script, style } = await import('virtual:tmforge-reader');
  const nonce = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(18))));
  const data = JSON.stringify(snapshot).replaceAll('<', '\\u003c');
  return new Blob([`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<title>TMForge | Interactive threat model</title>
<script nonce="${nonce}">
  (() => {
    const param = new URLSearchParams(window.location.search).get("scoutTheme");
    const theme =
      param || (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    document.documentElement.setAttribute("data-theme", theme);
  })();
</script>
<style>`, style.replace(/<\/style/gi, '<\\/style'), `</style>
</head>
<body>
<div id="root"><noscript>Open this HTML file in a browser with JavaScript enabled to explore the model.</noscript></div>
<script type="application/json" id="tmforge-snapshot">`, data, `</script>
<script nonce="${nonce}">`, script.replace(/<\/script/gi, '<\\/script'), `</script>
</body>
</html>`], { type: 'text/html;charset=utf-8' });
}

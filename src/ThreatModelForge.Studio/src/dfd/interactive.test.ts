import { expect, it } from 'vitest';
import { interactiveHtml, interactiveSnapshot } from './interactive';
import { pagesFromModel } from './mapping';
import { buildReviewIndex, readWorkflowLedger, resolveEmbeddedPaths, resolveReviewPaths } from './outline';
import type { TmForgeModel } from './types';

it('embeds the reader, styles, icons and inert model data in a single HTML document', async () => {
  const title = '</script><script>notCode()</script><img src="remote"> & \u2603';
  const model: TmForgeModel = { schema: 'tmforge-json', version: '0.1', elements: [
    { id: 'api', kind: 'process', name: title, x: 0, y: 0, properties: { StencilType: 'azure-app-service' } },
  ], flows: [], notes: [{ id: 1, message: title, date: '2026-12-18' }] };
  const snapshot = { title, pageId: 'main', model };
  const blob = await interactiveHtml(snapshot);
  expect(blob.type).toBe('text/html;charset=utf-8');
  const html = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = reject;
    reader.readAsText(blob);
  });
  const document = new DOMParser().parseFromString(html, 'text/html');
  expect(document.querySelectorAll('script[src], link, img, iframe')).toHaveLength(0);
  expect(document.querySelectorAll('script')).toHaveLength(3);
  expect(document.querySelector('style')?.textContent).toContain('.react-flow');
  const runtime = document.scripts[2].textContent!;
  expect(runtime.includes('data:image/svg+xml')).toBe(true);
  expect(runtime.includes('jsxDEV')).toBe(false);
  expect(runtime.includes('notCode()')).toBe(false);
  expect(JSON.parse(document.getElementById('tmforge-snapshot')!.textContent!)).toEqual(snapshot);
  const policy = document.querySelector('meta[http-equiv="Content-Security-Policy"]')!.getAttribute('content');
  expect(policy).toContain("default-src 'none'");
  for (const script of document.querySelectorAll('script[nonce]')) expect(policy).toContain(`'nonce-${script.getAttribute('nonce')}'`);
});

it('retains only validated workflow bindings, saved triage and the selected review material', () => {
  const model: TmForgeModel = {
    schema: 'tmforge-json', version: '0.1',
    elements: [{ id: 'sender', kind: 'external', x: 0, y: 0, name: 'Customer' }, { id: 'receiver', kind: 'process', x: 300, y: 0, name: 'Web' }],
    flows: [{ id: 'flow', name: 'Place order', source: 'sender', target: 'receiver', properties: { Alias: 'F1' } }],
    threats: [{ id: 'manual:1', manual: true, state: 'Accepted', justification: 'Reviewed' }],
    workflowGuide: { version: 1, stale: true, paths: [{ name: 'Obsolete', flowIds: ['removed'] }] },
    notes: [{ id: 1, message: 'Private note', date: '2026-12-18' }],
  };
  const pages = pagesFromModel(model);
  const { flows } = buildReviewIndex(pages);
  const ledger = readWorkflowLedger({ schemaVersion: 1, elements: model.elements,
    flows: [{ id: 'F1', sourceId: 'sender', targetId: 'receiver', name: 'Place order', evidenceIds: ['E001'] }],
    evidence: [{ id: 'E001', type: 'source', reference: 'internal.ts' }],
    workflowPaths: [{ name: 'Checkout', flowIds: ['F1'], evidenceIds: ['E001'] }],
  });
  const paths = resolveReviewPaths(ledger, flows);
  const analysis = { threats: [], findings: [{ id: 'hygiene', elementIds: ['flow'], severity: 'info' as const, message: 'Analyze only' }] };
  const snapshot = interactiveSnapshot(model, 'Review', pages[0].id, { paths, ledger }, { evidence: false, notes: false, analysis: false }, analysis);
  expect(snapshot.model.threats).toEqual(model.threats);
  expect(JSON.stringify(snapshot)).not.toMatch(/Obsolete|internal\.ts|Private note|Analyze only/);
  expect(resolveEmbeddedPaths(snapshot.model.workflowGuide!, flows)).toEqual(paths);
  const full = { analysis: true, evidence: true, notes: true };
  const included = interactiveSnapshot(model, 'Review', pages[0].id, { paths, ledger }, full, analysis);
  expect(included.analysis).toEqual(analysis);
  expect(included.model.notes?.[0].message).toBe('Private note');
  expect(included.citations?.flows[0][1][0].reference).toBe('internal.ts');
  const stale = interactiveSnapshot(model, 'Review', pages[0].id, { paths: [], ledger, error: 'Mismatch' }, full);
  expect(stale.workflowsOmitted).toBe(true);
  expect(stale.model.workflowGuide).toBeUndefined();
  expect(stale.citations).toBeUndefined();
  expect(model.workflowGuide?.stale).toBe(true);
});

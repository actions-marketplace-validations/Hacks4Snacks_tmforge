import assert from 'node:assert/strict';
import { readFile, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { test } from 'node:test';
import { EngineWorker, MAX_DOCUMENT_BYTES, MAX_REQUEST_BYTES, ModelPreflightError } from '../engine';

const runtime = resolve(__dirname, '../../engine/_framework');
const sourceWorker = resolve(__dirname, '../engine-worker.mjs');

test('bundled WASM inspects the real webshop deterministically without a .NET process', async () => {
  const worker = new EngineWorker(runtime, 30000, sourceWorker);
  try {
    const bytes = await readFile(resolve(__dirname, '../../../../examples/webshop.tm7'));
    const before = Buffer.from(bytes);
    const first = await worker.inspect(bytes, 'tm7');
    const second = await worker.inspect(bytes, 'tm7');
    assert.deepEqual(first, second);
    assert.equal(first.pages.length, 1);
    assert.match(first.pages[0].svg, /<svg/);
    assert.match(first.pages[0].svg, /Orders API/);
    assert.ok(first.analysis?.findings.some(finding => finding.ruleId === 'TM1029'));
    assert.ok(first.analysis?.findings.some(finding => finding.elementIds.length));
    assert.deepEqual(bytes, before);
  } finally { worker.dispose(); }
});

test('invalid model input reports errors, then the same worker can inspect another model', async () => {
  const worker = new EngineWorker(runtime, 30000, sourceWorker);
  try {
    const invalid = await worker.inspect(Buffer.from('{"schema":"tmforge-json","elements":[],"flows":[{"id":"broken","source":"a","target":"b"}]}'), 'tmforge-json');
    assert.equal(invalid.pages.length, 0);
    assert.equal(invalid.analysis, null);
    assert.ok(invalid.diagnostics.some(diagnostic => diagnostic.severity === 'error'));
    const valid = await worker.inspect(Buffer.from('{"schema":"tmforge-json","elements":[{"id":"api","kind":"process","name":"API","x":10,"y":20}],"flows":[]}'), 'tmforge-json');
    assert.equal(valid.pages.length, 1);
    assert.ok(valid.analysis?.findings.length);
    assert.ok(!valid.analysis?.findings.some(finding => finding.id === 'engine-error'));
  } finally { worker.dispose(); }
});

test('document limits and disposal fail explicitly without starting an engine', async () => {
  const worker = new EngineWorker('/not/a/runtime', 100, sourceWorker);
  await assert.rejects(worker.inspect(new Uint8Array(MAX_DOCUMENT_BYTES + 1)), /8 MiB/);
  await assert.rejects(worker.invoke('constructor'), /Unsupported/);
  await assert.rejects(worker.invoke('ReadFile', []), /Unsupported/);
  await assert.rejects(worker.invoke('Analyze', ['x'.repeat(MAX_REQUEST_BYTES + 1)]), /16 MiB/);
  worker.dispose();
  await assert.rejects(worker.inspect(new Uint8Array()), /closed/);
  await assert.rejects(worker.invoke('Formats'), /closed/);
});

test('bundled worker supports Studio catalogs, analysis and native export', async () => {
  const worker = new EngineWorker(runtime, 30000, sourceWorker);
  try {
    const formats = JSON.parse(await worker.invoke('Formats')) as { id: string }[];
    assert.ok(formats.some(format => format.id === 'tmforge-json'));
    assert.ok((JSON.parse(await worker.invoke('Stencils')) as unknown[]).length > 0);
    assert.equal(await worker.invoke('Detect', [Buffer.from('not a model').toString('base64')]), '');
    const bytes = await readFile(resolve(__dirname, '../../../../examples/webshop.tm7'));
    const model = await worker.invoke('ReadFile', [bytes.toString('base64'), 'tm7']);
    const analysis = JSON.parse(await worker.invoke('Analysis', [model])) as { findings: unknown[] };
    assert.ok(analysis.findings.length > 0);
    const exported = Buffer.from(await worker.invoke('ExportTm7', [model]), 'base64');
    assert.equal((await worker.inspect(exported, 'tm7')).pages.length, 1);
  } finally { worker.dispose(); }
});

test('bundled worker keeps a rationale-only edit separate from a reclassified finding', async () => {
  const worker = new EngineWorker(runtime, 30000, sourceWorker);
  try {
    const bytes = await readFile(resolve(__dirname, '../../../../examples/webshop.tm7'));
    const original = await worker.invoke('ReadFile', [bytes.toString('base64'), 'tm7']);
    const model = JSON.parse(original);
    const analysis = JSON.parse(await worker.invoke('Analysis', [original]));
    const { id } = analysis.threats.find((item: { ruleId: string }) => item.ruleId === 'TM1021');
    const reviewed = (justification: string) => ({ ...model, threats: [{ id, state: 'Accepted', justification }] });
    const compare = async (baseline: unknown, proposed: unknown) => JSON.parse(await worker.invoke('Compare', [
      JSON.stringify({ baseline, proposed, includeDecisions: true }),
    ]));
    const accepted = await compare(model, reviewed('First'));
    assert.equal(accepted.decisionsAvailable, true);
    assert.deepEqual(accepted.changes.map((change: { section: string; threatId: string }) => [change.section, change.threatId]),
      [['decisions', id], ['findings', id]]);
    const revision = await compare(reviewed('First'), reviewed('Revised'));
    assert.equal(revision.changes.length, 1);
    assert.deepEqual(revision.changes[0].properties, [{ key: 'justification', from: 'First', to: 'Revised' }]);
    assert.equal(await worker.invoke('SaveTm7', [bytes.toString('base64'), original]), bytes.toString('base64'));
  } finally { worker.dispose(); }
});

test('expanded authoring packs preserve stencil identities and unevidenced controls through TM7', async () => {
  const worker = new EngineWorker(runtime, 30000, sourceWorker);
  const roles = [
    ['network-firewall', 'process'], ['aws-account', 'boundary'], ['aws-s3', 'datastore'],
    ['gcp-service-account', 'external'], ['signing-service', 'process'], ['audit-log', 'datastore'],
    ['message-queue', 'datastore'], ['k8s-admission-webhook', 'process'], ['azure-api-management', 'process'],
  ];
  try {
    const packs = JSON.parse(await worker.invoke('StencilPacks')) as { id: string; count: number }[];
    assert.equal(packs[0].id, 'generic');
    assert.equal(packs[0].count, 5);
    for (const id of ['network', 'aws', 'supply-chain', 'gcp']) assert.ok(packs.some(pack => pack.id === id), id);
    const catalog = JSON.parse(await worker.invoke('Stencils')) as { id: string; label: string }[];
    assert.deepEqual(catalog.filter(stencil => stencil.label === 'Container Registry').map(stencil => stencil.id), ['container-registry']);
    const { model } = await worker.applyManifest({ schema: 'tmforge-manifest', version: 1, name: 'Authoring packs',
      elements: roles.map(([stencil]) => ({ alias: stencil, stencil })),
    });
    const native = await worker.invoke('ExportTm7', [JSON.stringify(model)]);
    const reopened = JSON.parse(await worker.invoke('ReadFile', [native, 'tm7']));
    const elements = reopened.elements as { kind: string; properties: Record<string, string> }[];
    for (const [id, kind] of roles) {
      const element = elements.find(candidate => candidate.properties.Alias === id);
      assert.ok(element, id);
      assert.equal(element.kind, kind, id);
      assert.equal(element.properties.StencilType, id);
      if (kind === 'datastore') assert.equal(element.properties.Encrypted, 'Unknown');
      if (kind === 'external' || kind === 'process') assert.equal(element.properties.AuthenticationScheme, 'Unknown');
      if (id === 'audit-log') assert.equal(element.properties.StoresLogData, 'Yes');
    }
  } finally { worker.dispose(); }
});

test('rejected rule replacements preserve the active WASM pack and its fingerprint', async () => {
  const worker = new EngineWorker(runtime, 30000, sourceWorker);
  try {
    const source = { name: 'policy.json', json: await readFile(resolve(__dirname, '../../../../examples/corporate-policy.tmrules.json'), 'utf8') };
    const original = JSON.parse(await worker.invoke('SetRules', [JSON.stringify([source])]));
    assert.equal(original.rulePacks[0].id, 'example-corporate');
    assert.ok(original.rulePacks[0].fingerprint);
    const malformed = { name: 'malformed.json', json: '{' };
    for (const candidate of [[malformed], [source, malformed]]) {
      await assert.rejects(worker.invoke('SetRules', [JSON.stringify(candidate)]), /malformed\.json/);
      assert.deepEqual(JSON.parse(await worker.invoke('RuleBundle')), original);
      assert.match(await worker.invoke('Rules'), /CORP-1/);
    }
    assert.deepEqual(JSON.parse(await worker.invoke('SetRules', [''])).rulePacks, []);
    assert.doesNotMatch(await worker.invoke('Rules'), /CORP-1/);
  } finally { worker.dispose(); }
});

test('moving and resetting a label attachment preserves native flow identity, properties and analysis', async () => {
  const worker = new EngineWorker(runtime, 30000, sourceWorker);
  try {
    const source = (await readFile(resolve(__dirname, '../../../../examples/webshop.tm7'))).toString('base64');
    const original = await worker.invoke('ReadFile', [source, 'tm7']);
    const model = JSON.parse(original);
    const baseline = { ...model.flows[0] };
    for (const flow of [model.flows[0], model.diagrams[0].flows[0]]) flow.labelAnchor = 0;
    const canonical = JSON.stringify(model);
    assert.deepEqual((await worker.readModel(canonical)).model.flows, model.flows);
    assert.equal(await worker.invoke('Analysis', [canonical]), await worker.invoke('Analysis', [original]));
    const saved = await worker.invoke('SaveTm7', [source, canonical]);
    const restored = await worker.invoke('ReadFile', [saved, 'tm7']);
    assert.deepEqual(JSON.parse(restored).flows[0], { ...baseline, labelAnchor: 0 });
    assert.equal(await worker.invoke('SaveTm7', [saved, restored]), saved);
    const reset = await worker.invoke('SaveTm7WithPrevious', [source, original, saved]);
    assert.deepEqual(JSON.parse(await worker.invoke('ReadFile', [reset, 'tm7'])).flows[0], baseline);
  } finally { worker.dispose(); }
});

test('a bend-only native edit round-trips through the bundled worker without changing analysis', async () => {
  const worker = new EngineWorker(runtime, 30000, sourceWorker);
  try {
    const content = (await readFile(resolve(__dirname, '../../../../examples/webshop.tm7'))).toString('base64');
    const original = await worker.invoke('ReadFile', [content, 'tm7']);
    const model = JSON.parse(original);
    const before = { ...model.flows[0] };
    for (const flow of [model.flows[0], model.diagrams[0].flows[0]]) flow.bendOffset = { x: -23, y: 48 };
    const canonical = JSON.stringify(model);
    assert.deepEqual((await worker.readModel(canonical)).model.flows, model.flows);
    assert.equal(await worker.invoke('Analysis', [canonical]), await worker.invoke('Analysis', [original]));
    const saved = await worker.invoke('SaveTm7', [content, canonical]);
    assert.notEqual(saved, content);
    const restored = await worker.invoke('ReadFile', [saved, 'tm7']);
    assert.deepEqual(JSON.parse(restored).flows[0], { ...before, bendOffset: { x: -23, y: 48 } });
    assert.equal(await worker.invoke('SaveTm7', [saved, restored]), saved);
    const reset = await worker.invoke('SaveTm7WithPrevious', [content, original, saved]);
    assert.deepEqual(JSON.parse(await worker.invoke('ReadFile', [reset, 'tm7'])).flows[0], before);
  } finally { worker.dispose(); }
});

test('bundled WASM saves, reports and clears model notes without changing analysis', async () => {
  const worker = new EngineWorker(runtime, 30000, sourceWorker);
  try {
    const bytes = await readFile(resolve(__dirname, '../../../../examples/webshop.tm7'));
    const content = bytes.toString('base64');
    const baseline = await worker.invoke('ReadFile', [content, 'tm7']);
    const model = JSON.parse(baseline);
    const notes = [{ id: 7, message: 'Scope <review>\nEvidence & assumptions', date: '2026-09-30T12:00:00.1234567Z', addedBy: 'Reviewer' }];
    model.notes = notes;
    const json = JSON.stringify(model);
    assert.equal(await worker.invoke('Analysis', [json]), await worker.invoke('Analysis', [baseline]));
    const saved = await worker.invoke('SaveTm7', [content, json]);
    const restored = await worker.invoke('ReadFile', [saved, 'tm7']);
    assert.deepEqual(JSON.parse(restored).notes, notes);
    assert.equal(await worker.invoke('SaveTm7', [saved, restored]), saved);
    const report = Buffer.from(await worker.invoke('Report', [restored, 'html']), 'base64').toString();
    assert.match(report, /Scope &lt;review&gt;/);
    const canonical = await worker.invoke('ConvertModel', [restored, 'tmforge-json']);
    assert.deepEqual(JSON.parse(Buffer.from(canonical, 'base64').toString()).notes, notes);
    model.notes = [];
    const cleared = await worker.invoke('SaveTm7WithPrevious', [content, JSON.stringify(model), saved]);
    assert.deepEqual(JSON.parse(await worker.invoke('ReadFile', [cleared, 'tm7'])).notes ?? [], []);
    const undone = await worker.invoke('SaveTm7WithPrevious', [content, json, cleared]);
    assert.deepEqual(JSON.parse(await worker.invoke('ReadFile', [undone, 'tm7'])).notes, notes);
  } finally { worker.dispose(); }
});

test('Copilot manifest candidates have stable identities and reject invalid topology without a CLI', async () => {
  const worker = new EngineWorker(runtime, 30000, sourceWorker);
  const manifest = {
    schema: 'tmforge-manifest', version: 1, name: 'Copilot draft',
    elements: [
      { alias: 'api', kind: 'process', name: 'API', props: { AuthenticationScheme: 'Unknown' } },
      { alias: 'data', kind: 'store', name: 'Data', props: { StoresCredentials: 'Yes', Encrypted: 'Unknown' } },
    ],
    flows: [{ alias: 'write', from: 'api', to: 'data', name: 'Write', props: { Protocol: 'Unknown' } }],
  };
  try {
    const first = await worker.applyManifest(manifest);
    assert.deepEqual(await worker.applyManifest(manifest), first);
    const elements = first.model.elements as { id: string; properties: Record<string, string> }[];
    assert.equal(elements.length, 2);
    assert.equal(new Set(elements.map(element => element.id)).size, 2);
    assert.ok(elements.some(element => element.properties.Encrypted === 'Unknown'));
    const inspection = await worker.inspect(Buffer.from(JSON.stringify(first.model)), 'tmforge-json');
    assert.equal(inspection.pages.length, 1);
    assert.ok(inspection.analysis?.findings.some(finding => /not evidenced/.test(finding.message)));
    await assert.rejects(worker.applyManifest({ ...manifest, flows: [{ from: 'api', to: 'missing' }] }), /missing/i);
    await assert.rejects(worker.applyManifest({ ...manifest, elements: [{ alias: 'api', kind: 'process', properties: {} }] }), /properties/i);
    await assert.rejects(worker.applyManifest({ schema: 'tmforge-rules', version: 2 }), /schema|manifest/i);
    await assert.rejects(worker.applyManifest({ name: 'x'.repeat(MAX_DOCUMENT_BYTES) }), /8 MiB/);
  } finally { worker.dispose(); }
});

test('native saves retain source bytes, opaque XML and previous native edits', async () => {
  const worker = new EngineWorker(runtime, 30000, sourceWorker);
  try {
    const source = await readFile(resolve(__dirname, '../../../../examples/webshop.tm7'));
    const original = Buffer.from(source.toString().replace('</ThreatModel>', '<Extension xmlns="urn:tmforge:test">kept</Extension></ThreatModel>'));
    const content = original.toString('base64');
    const baseline = await worker.invoke('ReadFile', [content, 'tm7']);
    assert.deepEqual(Buffer.from(await worker.invoke('SaveTm7', [content, baseline]), 'base64'), original);
    for (const xml of [
      '<WrongRoot xmlns="http://schemas.datacontract.org/2004/07/ThreatModeling.Model"/>',
      '<ThreatModel xmlns="urn:untrusted"/>',
      '<!DOCTYPE ThreatModel [<!ENTITY data SYSTEM "file:///not-read">]><ThreatModel>&data;</ThreatModel>',
    ]) {
      const invalid = Buffer.from(xml).toString('base64');
      await assert.rejects(worker.invoke('SaveTm7', [invalid, baseline]), /native TM7 XML is invalid/);
      await assert.rejects(worker.invoke('SaveTm7WithPrevious', [content, baseline, invalid]), /native TM7 XML is invalid/);
    }
    const edited = JSON.parse(baseline);
    const page = edited.diagrams[0];
    page.elements.find((element: { name: string }) => element.name === 'Orders API').name = 'Native VS Code API';
    edited.elements = page.elements;
    const first = await worker.invoke('SaveTm7', [content, JSON.stringify(edited)]);
    assert.match(Buffer.from(first, 'base64').toString(), /<Extension xmlns="urn:tmforge:test">kept<\/Extension>/);
    const next = JSON.parse(await worker.invoke('ReadFile', [first, 'tm7']));
    next.diagrams[0].name = 'Edited page';
    const second = await worker.invoke('SaveTm7WithPrevious', [content, JSON.stringify(next), first]);
    const restored = JSON.parse(await worker.invoke('ReadFile', [second, 'tm7']));
    assert.equal(restored.diagrams[0].name, 'Edited page');
    assert.ok(restored.elements.some((element: { name: string }) => element.name === 'Native VS Code API'));
    assert.match(Buffer.from(second, 'base64').toString(), /<Extension xmlns="urn:tmforge:test">kept<\/Extension>/);
  } finally { worker.dispose(); }
});

test('TM7 endpoint errors remain strict until explicitly recovered into a valid copy', async () => {
  const worker = new EngineWorker(runtime, 30000, sourceWorker);
  try {
    const source = await readFile(resolve(__dirname, '../../../../examples/webshop.tm7'), 'utf8');
    const broken = source.replace(/(<Lines\b[\s\S]*?<TargetGuid\b[^>]*>)[^<]+(<\/TargetGuid>)/,
      (_match, opening, closing) => `${opening}00000000-0000-0000-0000-000000000000${closing}`);
    assert.ok(broken !== source, 'The fixture must detach a connector before testing recovery.');
    await assert.rejects(worker.readModel(broken, 'tm7'), error => {
      assert.ok(error instanceof ModelPreflightError);
      assert.equal(error.preflight.success, false);
      assert.equal(error.preflight.canRecover, true);
      assert.ok(error.preflight.diagnostics.some(item => item.code === 'model.unresolved-endpoint'));
      return true;
    });
    const recovered = await worker.invoke('RecoverTm7', [Buffer.from(broken).toString('base64')]);
    const checked = await worker.readModel(recovered);
    assert.equal((checked.model.flows as unknown[]).length, 3);
    assert.equal((checked.model.elements as unknown[]).length, 7);
    await assert.rejects(worker.readModel(broken, 'tm7'), ModelPreflightError);
    await assert.rejects(worker.invoke('RecoverTm7', [Buffer.from('<ThreatModel>').toString('base64')]), /recovery requires/);
  } finally { worker.dispose(); }
});

test('timeouts stop a stalled worker and reject all queued requests', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'tmforge-worker-'));
  const workerPath = join(directory, 'stalled.mjs');
  await writeFile(workerPath, "import { parentPort } from 'node:worker_threads'; parentPort.on('message', () => {});");
  const worker = new EngineWorker(runtime, 100, workerPath);
  try {
    const results = await Promise.allSettled([worker.inspect(new Uint8Array()), worker.inspect(new Uint8Array())]);
    assert.ok(results.every(result => result.status === 'rejected' && /timed out/.test(result.reason.message)));
    await assert.rejects(worker.inspect(new Uint8Array()), /timed out/);
  } finally {
    worker.dispose();
    await rm(directory, { recursive: true, force: true });
  }
});

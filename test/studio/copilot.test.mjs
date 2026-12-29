import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { copilotMiddleware } from '../../src/ThreatModelForge.Studio/scripts/copilot.mjs';

test('only a same-origin Studio send starts a bounded Copilot turn', async context => {
  let launches = 0;
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  context.after(() => server.close());
  const authority = `127.0.0.1:${server.address().port}`;
  const origin = `http://${authority}`;
  const endpoint = `${origin}/copilot/chat`;
  const headers = { origin, 'x-tmforge-studio': 'copilot', 'content-type': 'text/plain' };
  server.on('request', copilotMiddleware(authority, () => {
    launches++;
    return spawn(process.execPath, ['-e', 'process.stdin.pipe(process.stdout)']);
  }));
  const send = (body, extra) => fetch(endpoint, { method: 'POST', headers: { ...headers, ...extra }, body });
  assert.equal((await fetch(endpoint)).status, 403);
  assert.equal((await send('test', { origin: 'https://other.invalid' })).status, 403);
  assert.equal((await send('test', { 'x-tmforge-studio': '' })).status, 403);
  assert.equal((await send('x'.repeat(65537))).status, 413);
  assert.equal(launches, 0);
  const frames = '{"text":"synthetic"}\n{"done":true}\n';
  const response = await send(frames);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(response.headers.get('content-type'), 'application/x-ndjson');
  assert.equal(await response.text(), frames);
  assert.equal(launches, 1);
});

test('status and sign-in require same-origin empty POSTs and use fixed worker arguments', async context => {
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  context.after(() => server.close());
  const authority = `127.0.0.1:${server.address().port}`;
  const origin = `http://${authority}`;
  const launches = [];
  server.on('request', copilotMiddleware(authority, args => {
    launches.push(args);
    return spawn(process.execPath, ['-e', 'console.log(JSON.stringify({status:"signedOut"}))']);
  }));
  for (const operation of ['status', 'login']) {
    const url = `${origin}/copilot/${operation}`;
    const headers = { origin, 'x-tmforge-studio': 'copilot', 'content-type': 'text/plain' };
    assert.equal((await fetch(url)).status, 403);
    assert.equal((await fetch(url, { method: 'POST', headers: { ...headers, origin: 'https://other.invalid' } })).status, 403);
    assert.equal((await fetch(url, { method: 'POST', headers, body: 'unexpected diagram' })).status, 400);
    const response = await fetch(url, { method: 'POST', headers });
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.deepEqual(await response.json(), { status: 'signedOut' });
  }
  assert.deepEqual(launches, [['--status'], ['--login']]);
});

test('missing Python is reported without disclosing the executable path', async context => {
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  context.after(() => server.close());
  const authority = `127.0.0.1:${server.address().port}`;
  const origin = `http://${authority}`;
  server.on('request', copilotMiddleware(authority, () => spawn(`${process.execPath}.tmforge-missing-python`)));
  const response = await fetch(`${origin}/copilot/status`, { method: 'POST',
    headers: { origin, 'x-tmforge-studio': 'copilot', 'content-type': 'text/plain' } });
  assert.deepEqual(await response.json(), { status: 'missingPython' });
});

for (const operation of ['chat', 'login']) test(`disconnecting during ${operation} stops the active worker`, async context => {
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  context.after(() => server.close());
  const authority = `127.0.0.1:${server.address().port}`;
  const origin = `http://${authority}`;
  let child;
  server.on('request', copilotMiddleware(authority, () => {
    child = spawn(process.execPath, ['-e', 'process.stdout.write("first"); process.stdin.resume(); setInterval(() => {}, 10000)']);
    return child;
  }));
  context.after(() => child?.kill());
  const controller = new AbortController();
  const send = () => fetch(`${origin}/copilot/${operation}`, { method: 'POST', body: operation === 'chat' ? 'synthetic' : undefined, signal: controller.signal,
    headers: { origin, 'x-tmforge-studio': 'copilot', 'content-type': 'text/plain' } });
  const response = await send();
  assert.equal((await response.body.getReader().read()).done, false);
  assert.equal((await send()).status, 429);
  const closed = once(child, 'close', { signal: AbortSignal.timeout(6000) });
  controller.abort();
  await closed;
});

if (process.env.TMFORGE_COPILOT_BROWSER) test('sign in, review and undo synthetic Copilot proposals in Studio', async context => {
  const { chromium } = createRequire(import.meta.url)('playwright-core');
  const browser = await chromium.launch({ channel: 'chrome' });
  context.after(() => browser.close());
  for (const [width, height] of [[1380, 820], [390, 844], [700, 400], [320, 650]]) {
    const page = await browser.newPage({ viewport: { width, height }, colorScheme: width === 390 ? 'dark' : 'light', serviceWorkers: 'block' });
    const button = name => page.getByRole('button', { name, exact: true });
    const input = page.getByLabel('Message Copilot');
    const requests = [];
    let answer = 'Synthetic answer';
    let checks = 0;
    let signedIn = false;
    page.setDefaultTimeout(6000);
    await page.addInitScript(() => {
      Object.defineProperty(navigator, 'clipboard', { value: { writeText: async text => { window.copied = text; } } });
      const send = window.fetch;
      window.fetch = (url, options) => {
        if (url !== '/copilot/login') return send(url, options);
        const body = new ReadableStream({ start(controller) {
          const write = frame => controller.enqueue(new TextEncoder().encode(JSON.stringify(frame) + '\n'));
          write({ userCode: 'ABCD-1234', url: 'https://other.invalid' });
          window.approve = () => { write({ status: 'ready', login: 'studio-test' }); controller.close(); };
        } });
        return Promise.resolve(new Response(body, { headers: { 'Content-Type': 'application/x-ndjson' } }));
      };
    });
    await page.route('**/copilot/**', route => {
      if (route.request().url().endsWith('/copilot/status')) {
        checks++;
        assert.equal(route.request().postData(), null);
        const status = signedIn ? { status: 'ready', login: 'studio-test' } : { status: 'signedOut' };
        return route.fulfill({ contentType: 'application/x-ndjson', body: JSON.stringify(status) + '\n' });
      }
      assert(route.request().url().endsWith('/copilot/chat'));
      requests.push(JSON.parse(route.request().postData().split('\n').at(-1)));
      return route.fulfill({ contentType: 'application/x-ndjson', body: `${JSON.stringify({ text: answer })}\n{"done":true}\n` });
    });
    await page.goto(process.env.TMFORGE_COPILOT_BROWSER);
    await page.locator('.engine-pill.online').waitFor();
    const model = { schema: 'tmforge-json', version: '0.1', elements: [
      { id: 'entry', kind: 'external', name: 'Customer', x: 30, y: 100, width: 120, height: 80 },
      { id: 'orders', kind: 'process', name: 'Orders', x: 380, y: 100, width: 120, height: 90 },
    ], flows: [{ id: 'request', source: 'entry', target: 'orders', name: 'Submit' }] };
    await page.locator('input[type=file][accept*=".tm7"]').setInputFiles({ name: 'synthetic.tmforge.json',
      mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(model)) });
    const orders = page.locator('.react-flow__node').filter({ hasText: 'Orders' });
    await orders.click({ button: 'right' });
    assert.equal(checks, 0);
    await button('Ask Copilot').click();
    await button('Sign in with GitHub').waitFor();
    assert.equal(checks, 1);
    assert.equal(await input.count(), 0);
    if (process.env.TMFORGE_SHOTS) await page.screenshot({ path: `${process.env.TMFORGE_SHOTS}/sign-in-${width}.png` });
    await button('Sign in with GitHub').click();
    const code = page.getByLabel('One-time code');
    assert.equal(await code.inputValue(), 'ABCD-1234');
    assert(await code.evaluate(element => element.scrollWidth <= element.clientWidth));
    assert.equal(await page.getByRole('link', { name: 'Open GitHub' }).getAttribute('href'), 'https://github.com/login/device');
    await button('Copy code').click();
    await button('Copied').waitFor();
    assert.equal(await page.evaluate(() => window.copied), 'ABCD-1234');
    assert(await page.locator('.copilot-access').evaluate(element => element.scrollWidth <= element.clientWidth));
    if (process.env.TMFORGE_SHOTS) await page.screenshot({ path: `${process.env.TMFORGE_SHOTS}/code-${width}.png` });
    signedIn = true;
    await page.evaluate(() => window.approve());
    await page.getByText('Connected as @studio-test').waitFor();
    await input.waitFor();
    assert(await input.evaluate(element => element === document.activeElement));
    assert.equal(requests.length, 0);
    await input.fill('Explain this selection');
    await button('Send to Copilot').click();
    await page.getByText('Synthetic answer', { exact: true }).waitFor();
    assert.deepEqual(requests[0].context.objects.map(item => item.name), ['Orders']);
    await button('Edit').click();
    answer = JSON.stringify({ summary: 'More precise name', changes: [{ id: requests[0].context.objects[0].id, field: 'name', value: 'Orders API' }] });
    await input.fill('Rename to Orders API');
    await input.press('Enter');
    await button('Accept').waitFor();
    assert(await button('Undo').isDisabled());
    assert(await page.evaluate(() => document.documentElement.scrollWidth === document.documentElement.clientWidth));
    if (process.env.TMFORGE_SHOTS) await page.screenshot({ path: `${process.env.TMFORGE_SHOTS}/proposal-${width}.png` });
    await button('Accept').click();
    await page.locator('.dfd-label').filter({ hasText: /^Orders API$/ }).waitFor();
    await button('Undo').click();
    await page.locator('.dfd-label').filter({ hasText: /^Orders$/ }).waitFor();
    await button('Copilot').click();
    await button('Edit').click();
    await button('Edit entire model').click();
    assert.equal(await page.getByText('Changes applied.', { exact: true }).count(), 0);
    const shared = JSON.parse(await page.locator('.copilot-composer pre').textContent());
    const original = shared.context.model.diagrams[0].flows[0];
    assert.equal(shared.history.at(-1).outcome, 'accepted');
    await button('Repair workflows').click();
    assert.match(await input.inputValue(), /Repair workflows/);
    assert.equal(requests.length, 2);
    answer = JSON.stringify({ summary: 'Route Submit via Queue', edits: [
      { path: ['diagrams', 0, 'elements', '-'], value: { id: 'queue', kind: 'process', name: 'Queue', x: 200, y: 280 } },
      { path: ['diagrams', 0, 'flows', 0, 'target'], value: 'queue' },
      { path: ['diagrams', 0, 'flows', '-'], value: { id: 'deliver', name: 'Deliver', source: 'queue', target: original.target } },
      { path: ['workflowPaths'], value: [{ name: 'Delivery', flowIds: [original.id, 'deliver'] }] },
    ] });
    await input.fill('Add a queue and repair the delivery workflow');
    await input.press('Enter');
    await button('Accept').waitFor();
    assert.equal(await page.locator('.react-flow__node').count(), 2);
    const endpoint = page.locator('.copilot-model-edits details').filter({ hasText: 'Change Submit: target' });
    await endpoint.locator('summary').click();
    assert.equal(await endpoint.locator('del').innerText(), JSON.stringify(original.target));
    assert.equal(await endpoint.locator('ins').innerText(), '"queue"');
    assert(await page.locator('.copilot-preview').evaluate(element => element.scrollWidth <= element.clientWidth));
    if (process.env.TMFORGE_SHOTS) await page.screenshot({ path: `${process.env.TMFORGE_SHOTS}/workflow-${width}.png` });
    await button('Accept').click();
    await page.locator('.copilot-panel[hidden], .copilot-panel [role=alert]').waitFor({ state: 'attached' });
    assert.deepEqual(await page.locator('.copilot-panel [role=alert]').allTextContents(), []);
    await page.locator('.dfd-label').filter({ hasText: /^Queue$/ }).waitFor();
    await page.waitForFunction(() => JSON.parse(localStorage.getItem('tmforge.studio.workspace.v2'))?.model.workflowGuide?.paths?.[0]?.flowIds.length === 2);
    await button('Workflows').click();
    await page.getByText('Embedded in model').waitFor();
    await button('Workflows').click();
    await button('Undo').click();
    assert.equal(await button('Workflows').count(), 0);
    assert.equal(await page.locator('.react-flow__node').count(), 2);
    await button('Copilot').click();
    await button('Draft').click();
    answer = JSON.stringify({ summary: 'New diagram', draft: { name: 'Billing', elements: [
      { alias: 'api', kind: 'process', name: 'Billing API' }, { alias: 'store', kind: 'store', name: 'Invoices' }],
      flows: [{ from: 'api', to: 'store', name: 'Write invoice' }] } });
    await input.fill('Draft a billing diagram');
    await button('Send to Copilot').click();
    await button('Accept').click();
    await page.getByRole('tab', { name: /Billing/, selected: true }).waitFor();
    assert.equal(requests.at(-1).context.objects.length, 0);
    assert.deepEqual(requests.at(-1).history, []);
    await button('Undo').click();
    assert.equal(await page.getByRole('tab', { name: /Billing/ }).count(), 0);
    await button('Submit').click({ button: 'right' });
    await button('Ask Copilot').click();
    await input.fill('Explain the transfer');
    answer = 'Synthetic flow explanation';
    await input.press('Enter');
    await page.getByText(answer, { exact: true }).waitFor();
    assert.deepEqual(requests.at(-1).context.objects.map(item => [item.kind, item.from, item.to]), [['flow', 'Customer', 'Orders']]);
    await button('Close Copilot').click();
    await button('Analyze').click();
    await page.getByRole('button', { name: /Explain .* with Copilot/ }).first().click();
    await input.waitFor();
    assert.match(await input.inputValue(), /Explain this finding/);
    const count = requests.length;
    answer = 'Synthetic mitigation';
    await button('Send to Copilot').click();
    await page.getByText(answer, { exact: true }).waitFor();
    assert.equal(requests.length, count + 1);
    assert(requests.at(-1).context.finding.statement);
    assert.equal(requests.at(-1).context.objects.length, 0);
    assert(await page.evaluate(() => document.documentElement.scrollWidth === document.documentElement.clientWidth));
    await page.waitForFunction(() => !JSON.parse(localStorage.getItem('tmforge.studio.workspace.v2'))?.model.workflowGuide);
    const recovery = await page.evaluate(() => localStorage.getItem('tmforge.studio.workspace.v2'));
    assert(!recovery.includes('Synthetic mitigation'));
    await page.reload();
    await page.locator('.engine-pill.online').waitFor();
    await button('Copilot').click();
    await input.waitFor();
    await page.getByText('Synthetic mitigation', { exact: true }).waitFor();
    await page.getByText('Route Submit via Queue', { exact: true }).waitFor();
    assert.equal(await page.getByLabel('Shared model context').inputValue(), 'none');
    assert.equal(await button('Accept').count(), 0);
    assert.equal(requests.length, count + 1);
    await button('Clear chat').click();
    await page.reload();
    await button('Copilot').click();
    await input.waitFor();
    assert.equal(await page.locator('.copilot-turn').count(), 0);
    if (width === 1380) {
      answer = 'First document only';
      await input.fill('Remember this');
      await input.press('Enter');
      await page.getByText(answer, { exact: true }).waitFor();
      await button('Close Copilot').click();
      model.elements[0].name = 'New customer';
      await page.locator('input[type=file][accept*=".tm7"]').setInputFiles({ name: 'synthetic.tmforge.json',
        mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(model)) });
      await page.locator('.dfd-label').filter({ hasText: /^New customer$/ }).waitFor();
      await button('Copilot').click();
      await input.waitFor();
      assert.equal(await page.locator('.copilot-turn').count(), 0);
    }
    await page.close();
  }
});

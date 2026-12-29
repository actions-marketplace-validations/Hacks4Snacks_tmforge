import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const sample = fileURLToPath(new URL('../../examples/webshop.tm7', import.meta.url));

async function checkExportMenu(page) {
  const more = page.getByRole('button', { name: 'More commands' });
  const compact = await more.isVisible();
  if (compact) await more.click();
  const trigger = page.getByRole('button', { name: 'Export', exact: true });
  await trigger.click();
  const menu = page.getByRole('menu');
  const rows = menu.getByRole('menuitem');
  const anchor = await menu.boundingBox();
  assert(anchor.width <= 300);
  assert.equal(await rows.count(), 5);
  for (const name of ['Model formats', 'Analysis findings']) {
    const group = menu.getByRole('menuitem', { name, exact: true });
    await group.click();
    await page.getByRole('menu', { name }).waitFor();
    const bounds = await menu.boundingBox();
    assert.deepEqual([bounds.x, bounds.y, bounds.width], [anchor.x, anchor.y, anchor.width]);
    assert(await menu.evaluate(list => list.scrollWidth <= list.clientWidth));
    assert(await rows.last().evaluate(row => {
      const rect = row.getBoundingClientRect();
      return row.contains(document.elementFromPoint(rect.left + rect.width / 2, rect.bottom - 2));
    }), `${name} clips its last item`);
    await menu.getByRole('menuitem', { name: 'Back to Export' }).click();
    assert(await group.evaluate(item => item === document.activeElement));
  }
  await page.keyboard.press('Escape');
  assert(await trigger.evaluate(button => button === document.activeElement));
  if (compact) {
    assert(await page.getByRole('button', { name: 'Review', exact: true }).isVisible());
    await page.keyboard.press('Escape');
    assert(await more.evaluate(button => button === document.activeElement));
  }
}

export async function checkReview(page, origin = 'http://localhost:5199/') {
  const button = name => page.getByRole('button', { name, exact: true });
  const width = page.viewportSize().width;
  await page.goto(origin);
  await page.locator('.engine-pill.online').waitFor();
  await button('Explore webshop').click();
  const example = page.getByRole('dialog', { name: 'Webshop review' });
  await example.getByText('2 warnings').waitFor();
  assert.equal(await example.locator('.webshop-path li').count(), 3);
  assert.doesNotMatch(await example.innerText(), /unknown field/i);
  await button('Play checkout').click();
  await example.locator('.walk-packet').waitFor();
  await button('Pause walkthrough').click();
  await button('Next walkthrough step').click();
  assert.match(await example.locator('.walk-caption').innerText(), /Place order/);
  await button('Close walkthrough').click();
  await page.waitForFunction(() => document.activeElement?.textContent === 'Play checkout');
  await example.getByRole('button', { name: 'View finding' }).click();
  assert.match(await example.locator('.review-properties').innerText(), /reclassified|accepted/i);
  await example.getByRole('button', { name: 'View decision' }).click();
  assert.match(await example.locator('.review-properties').innerText(), /justification/);
  await page.waitForFunction(() => document.activeElement?.classList.contains('review-change'));
  await page.keyboard.press('Escape');
  await example.waitFor({ state: 'detached' });
  await button('Explore webshop').waitFor();
  assert.equal(await page.locator('.react-flow__node').count(), 0);
  await page.locator('input[type=file][accept*=".tm7"]').setInputFiles(sample);
  await page.waitForFunction(() => document.querySelectorAll('.edge-label').length === 4 && document.querySelector('.edge-leader'));
  const demoSearch = page.getByRole('combobox', { name: 'Search model and actions' });
  await demoSearch.fill('explore webshop');
  await demoSearch.press('Enter');
  await example.getByRole('button', { name: 'Play checkout' }).click();
  await example.locator('.walk-packet').waitFor();
  await button('Close review').click();
  await example.waitFor({ state: 'detached' });
  assert.equal(await page.locator('.canvas .edge-label').count(), 4);
  await checkExportMenu(page);
  const labels = page.locator('button.edge-label');
  for (const label of await labels.all()) await label.click({ trial: true });
  const diagram = page.locator('.canvas-flow');
  if (width > 880) {
    const expanded = await diagram.boundingBox();
    await button('Collapse stencils').click();
    assert((await diagram.boundingBox()).width > expanded.width);
    await button('Place Process').click({ trial: true });
    await button('Expand stencils').click();
  }
  const studioSearch = page.getByRole('combobox', { name: 'Search model and actions' });
  await page.keyboard.press('ControlOrMeta+k');
  assert(await studioSearch.evaluate(input => input === document.activeElement));
  await studioSearch.fill('fit diagram');
  await studioSearch.press('Enter');
  const sheetFits = () => {
    const pane = document.querySelector('.canvas-flow').getBoundingClientRect();
    return Array.from(document.querySelectorAll('.react-flow__node')).every(node => {
      const rect = node.getBoundingClientRect();
      return rect.left >= pane.left && rect.right <= pane.right && rect.top >= pane.top && rect.bottom <= pane.bottom;
    });
  };
  await page.waitForFunction(sheetFits);
  if (width === 1400) {
    const desktop = page.viewportSize();
    await page.setViewportSize({ width: 320, height: 660 });
    await page.waitForFunction(sheetFits);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth === document.documentElement.clientWidth), true);
    await page.setViewportSize(desktop);
    await page.waitForFunction(sheetFits);
  }
  const outline = page.getByRole('button', { name: /^Outline/ });
  await outline.click();
  await page.getByRole('complementary', { name: 'Model outline' }).waitFor();
  assert.equal(await page.locator('.palette').isVisible(), false);
  await page.waitForFunction(sheetFits, undefined, { timeout: 2000 });
  await button('Close navigator').press('Escape');
  assert(await outline.evaluate(trigger => trigger === document.activeElement));
  assert.equal(await button('Undo').isDisabled(), true);
  await page.locator('.save-status.clean').waitFor({ state: 'attached' });
  const tidyOption = async name => {
    if (await button('More commands').isVisible()) await button('More commands').click();
    await button('Tidy options').click();
    await page.getByRole('menuitem', { name }).click();
  };
  await tidyOption('Show original labels');
  await page.locator('.edge-leader').first().waitFor({ state: 'detached' });
  await tidyOption('Preview clear labels');
  await page.locator('.edge-leader').first().waitFor({ state: 'attached' });
  await tidyOption('Keep preview positions');
  await page.locator('.save-status.dirty').waitFor({ state: 'attached' });
  await button('Undo').click();
  await page.locator('.save-status.clean').waitFor({ state: 'attached' });
  const rulesTab = page.getByRole('tab', { name: 'Rules', exact: true });
  const resultsTab = page.getByRole('tab', { name: 'Results', exact: true });
  const settings = page.locator('.val-settings');
  const ruleSearch = page.getByRole('searchbox', { name: 'Search rules' });
  const auditRule = page.getByRole('checkbox', { name: 'Rule TM1021', exact: true });
  const status = page.getByLabel('Filter rules by status');
  const severity = page.getByLabel('Filter rules by severity');
  const shapes = page.locator('.react-flow__node:visible');
  await button('Analysis Rules').click();
  await auditRule.waitFor();
  assert.equal(await resultsTab.isDisabled(), true);
  assert.equal(await page.locator('.palette').isVisible(), false);
  assert.equal(await settings.evaluate(node => node.scrollWidth <= node.clientWidth), true);
  assert.equal(await page.locator('.queue-nav').evaluate(node => node.scrollWidth <= node.clientWidth), true);
  if (width <= 720) assert.equal(await shapes.count(), 0);
  const total = await settings.locator('.val-rule').count();
  const summary = settings.locator('.rule-summary');
  const auditPack = settings.getByRole('button', { name: /Data Protection/ });
  await auditPack.click();
  assert.equal(await auditRule.count(), 0);
  await ruleSearch.fill('TM1021');
  assert.equal(await auditRule.isVisible(), true);
  assert.equal(await settings.locator('.register-matches span').innerText(), `1 of ${total} rules`);
  await button('Reset filters').click();
  assert.equal(await auditRule.count(), 0);
  await auditPack.click();
  await status.selectOption('enabled');
  await auditRule.press('Space');
  assert.equal(await page.locator(':focus').getAttribute('aria-label'), 'Rule TM1022');
  assert.equal(await summary.innerText(), `${total} rules \u00b7 ${total - 1} enabled \u00b7 1 disabled`);
  await page.keyboard.press('ControlOrMeta+z');
  assert.equal(await auditRule.isChecked(), true);
  assert.equal(await summary.innerText(), `${total} rules \u00b7 ${total} enabled \u00b7 0 disabled`);
  await ruleSearch.fill('TM10');
  await severity.selectOption('warning');
  await button('Show help for TM1029').click();
  const scroll = await settings.evaluate(node => { node.scrollTop = 190; return node.scrollTop; });
  assert(scroll > 0);
  await button('Analyze').click();
  const search = page.getByRole('searchbox', { name: 'Search results' });
  await search.fill('TM1021');
  if (width <= 720) assert.equal(await shapes.count(), 0);
  const entry = page.getByRole('button', { name: /Audit Log.*Verify log signing/i });
  const toRule = button('View rule TM1021');
  const toFindings = button('View findings for TM1021 (1)');
  const backToRules = page.getByRole('button', { name: /Back to rules/ });
  const backToResults = page.getByRole('button', { name: /Back to results/ });
  await toRule.focus();
  const resultScroll = await page.locator('.threats').evaluate(node => node.scrollTop);
  await page.keyboard.press('Enter');
  await page.locator('.val-rule-item:focus').waitFor();
  assert.deepEqual(await settings.locator('.val-rule-id code').allTextContents(), ['TM1021']);
  assert.equal(await settings.getByText('How to fix').isVisible(), true);
  await toFindings.press('Enter');
  assert.equal(await page.locator('.threat-head').count(), 1);
  assert.equal(await entry.evaluate(node => node === document.activeElement), true);
  await backToRules.press('Enter');
  assert.equal(await toFindings.evaluate(node => node === document.activeElement), true);
  await auditRule.uncheck();
  await button('Analyze').waitFor();
  assert.equal(await settings.locator('.val-rule-result').innerText(), 'Disabled');
  await button('Undo').click();
  await toFindings.waitFor();
  await backToResults.press('Enter');
  assert.equal(await toRule.evaluate(node => node === document.activeElement), true);
  assert.equal(await page.locator('.threats').evaluate(node => node.scrollTop), resultScroll);
  assert.equal(await search.inputValue(), 'TM1021');
  await resultsTab.press('ArrowLeft');
  assert.equal(await ruleSearch.inputValue(), 'TM10');
  assert.equal(await status.inputValue(), 'enabled');
  assert.equal(await severity.inputValue(), 'warning');
  assert.equal(await button('Hide help for TM1029').isVisible(), true);
  assert.equal(await settings.evaluate(node => node.scrollTop), scroll);
  await toFindings.focus();
  const ruleScroll = await settings.evaluate(node => node.scrollTop);
  await page.keyboard.press('Enter');
  await backToRules.press('Enter');
  assert.equal(await toFindings.evaluate(node => node === document.activeElement), true);
  assert.equal(await settings.evaluate(node => node.scrollTop), ruleScroll);
  assert.equal(await ruleSearch.inputValue(), 'TM10');
  await rulesTab.press('ArrowRight');
  await entry.press('Enter');
  const inspect = button('Inspect properties');
  await page.waitForFunction(() => document.activeElement?.getAttribute('aria-label') === 'Inspect properties');
  assert.match(await page.locator('.queue-context').innerText(), /Write audit events.*Orders API.*Audit Log/);
  assert.equal(await page.locator('.react-flow__minimap').count(), 0);
  await page.waitForFunction(() => {
    const node = document.querySelector('.react-flow__node.selected');
    if (!node) return false;
    const bounds = node.getBoundingClientRect();
    return node.contains(document.elementFromPoint(bounds.left + bounds.width / 2, bounds.top + bounds.height / 2));
  });
  if (width <= 720) assert.equal(await search.isVisible(), false);
  await inspect.press('Enter');
  const property = page.getByLabel('Stores audit logs');
  await property.waitFor();
  if (width <= 720) assert.equal(await shapes.count(), 0);
  assert.equal(await property.inputValue(), 'Yes');
  assert.equal(await search.isVisible(), width > 1100);
  await property.press('Escape');
  await page.waitForFunction(() => document.activeElement?.classList.contains('threat-head'));
  assert.equal(await entry.evaluate(node => node === document.activeElement), true);
  if (width <= 720) assert.equal(await shapes.count(), 0);
  assert.equal(await search.inputValue(), 'TM1021');
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth === document.documentElement.clientWidth), true);
  await button('Exit review').click();
  await page.getByRole('button', { name: 'Minimap' }).waitFor();
  assert.equal(await button('Undo').isDisabled(), true);

  const longName = 'ReviewTransfer'.repeat(8);
  const authored = { schema: 'tmforge-json', version: '0.1', elements: [
    { id: 'source', kind: 'external', name: 'Customer', x: 40, y: 100, width: 120, height: 80 },
    { id: 'target', kind: 'process', name: 'Orders', x: 480, y: 100, width: 120, height: 80 },
  ], flows: [
    { id: 'fixed', source: 'source', target: 'target', name: 'Hand-placed', sourceHandle: 'r', targetHandle: 'l',
      labelOffset: { x: 23, y: -38 }, labelAnchor: 0.3, waypoints: [{ x: 320, y: 50 }] },
    { id: 'other', source: 'source', target: 'target', name: longName },
  ] };
  await page.locator('input[type=file][accept*=".tm7"]').setInputFiles({
    name: 'authored.tmforge.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(authored)),
  });
  const fixed = page.locator('.edge-label-wrap[data-flow-id="fixed"]');
  await fixed.waitFor();
  const ledger = { schemaVersion: 1, evidence: [{ id: 'E001', type: 'source' }], elements: authored.elements,
    flows: authored.flows.map(flow => ({ id: flow.id, name: flow.name, sourceId: flow.source, targetId: flow.target })),
    workflowPaths: [{ name: 'Place an order and confirm payment at checkout', flowIds: ['other'], evidenceIds: ['E001'] }] };
  await page.getByLabel('Open workflow ledger').setInputFiles({
    name: 'analysis.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(ledger)),
  });
  await button('Workflows').click();
  const navigator = page.getByRole('region', { name: 'Workflow navigator' });
  assert.equal(await navigator.evaluate(node => node.scrollWidth <= node.clientWidth), true, 'Workflow paths overflow horizontally');
  await button('Workflows').click();
  const position = () => fixed.evaluate(label => label.style.transform);
  const preview = await position();
  await tidyOption('Show original labels');
  assert.equal(await position(), preview);
  await tidyOption('Preview clear labels');
  await button('Hand-placed').press('Enter');
  await page.waitForFunction(() => document.querySelector('[data-flow-id="fixed"] button')?.getAttribute('aria-pressed') === 'true');
  assert.equal(await position(), preview);
  await button('Analyze').click();
  await search.fill(longName);
  await page.locator('.threat-head').first().waitFor();
  assert.equal(await page.locator('.threats').evaluate(node => node.scrollWidth <= node.clientWidth), true);
  assert.equal(await button('Undo').isDisabled(), true);
}

export async function checkDiagramDetail(page, origin = 'http://localhost:5199/') {
  const button = name => page.getByRole('button', { name, exact: true });
  const levels = page.getByRole('group', { name: 'Diagram detail' });
  const choose = async level => {
    const select = levels.locator('select');
    if (await select.isVisible()) await select.selectOption(level);
    else await levels.getByRole('button', { name: level }).click();
  };
  const model = { schema: 'tmforge-json', version: '0.1', elements: [
    { id: 'rp', kind: 'boundary', name: 'Resource provider', x: 290, y: 30, width: 710, height: 430 },
    { id: 'front', kind: 'boundary', name: 'Frontends', x: 320, y: 80, width: 230, height: 340 },
    { id: 'back', kind: 'boundary', name: 'Backends', x: 720, y: 80, width: 240, height: 340, properties: { BoundaryColor: 'violet' } },
    { id: 'user', kind: 'external', name: 'Client', x: 30, y: 200, width: 140, height: 80 },
    { id: 'api', kind: 'process', name: 'Gateway', x: 360, y: 180, width: 140, height: 120 },
    { id: 'orders', kind: 'process', name: 'Orders', x: 770, y: 128, width: 140, height: 110, properties: { ServiceGroup: 'Fulfillment' } },
    { id: 'worker', kind: 'process', name: 'Worker', x: 770, y: 285, width: 140, height: 110, properties: { ServiceGroup: 'Fulfillment' } },
    { id: 'store', kind: 'datastore', name: 'Records', x: 1110, y: 200, width: 150, height: 80 },
  ], flows: [
    { id: 'enter', name: 'Submit', source: 'user', target: 'api' },
    { id: 'call', name: 'Order', source: 'api', target: 'orders', properties: { DataType: 'Customer Content' } },
    { id: 'reply', name: 'Status', source: 'worker', target: 'api' },
    { id: 'internal', name: 'Dispatch', source: 'orders', target: 'worker' },
    { id: 'write', name: 'Save order', source: 'worker', target: 'store' },
  ] };
  await page.goto(origin);
  await page.locator('input[type=file][accept*=".tm7"]').setInputFiles({
    name: 'detail.tmforge.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(model)),
  });
  await button('2 flows').waitFor();
  const colors = () => page.locator('.canvas .dfd-boundary').evaluateAll(regions => regions.map(region => getComputedStyle(region).borderColor).sort());
  const initial = await colors();
  assert.equal(new Set(initial).size, 3);
  assert.equal(await page.locator('.canvas .outer-boundary').count(), 1);
  assert.equal(await page.locator('.canvas .react-flow__edge-path[marker-start][marker-end]').count(), 1);
  assert.equal(await button('2 flows').getAttribute('title'), 'Crosses Frontends, Backends');
  const lens = page.getByRole('combobox', { name: 'Architectural lens' });
  const camera = () => page.locator('.canvas .react-flow__viewport').evaluate(view => view.style.transform);
  await page.locator('.canvas .react-flow__controls-fitview').click();
  await page.waitForFunction(() => {
    const pane = document.querySelector('.canvas-flow').getBoundingClientRect();
    const nodes = [...document.querySelectorAll('.canvas .react-flow__node')].map(node => node.getBoundingClientRect());
    const top = Math.min(...nodes.map(node => node.top)), bottom = Math.max(...nodes.map(node => node.bottom));
    return Math.abs(top + bottom - pane.top - pane.bottom) < 4;
  });
  const originalCamera = await camera();
  await lens.selectOption('Trust');
  const bundle = page.locator('.edge-label-wrap[data-flow-id="call"]');
  assert.equal(await bundle.getAttribute('data-lens-count'), '2');
  assert.equal(await page.locator('.edge-label-wrap[data-lens-tone]').count(), 3);
  assert(await page.locator('.detail-card').evaluateAll(cards => cards.every(card => getComputedStyle(card).opacity === '1')));
  assert(await page.locator('.diagram-detail').evaluate(bar => bar.scrollWidth <= bar.clientWidth && bar.offsetHeight < 50));
  await lens.selectOption('Data');
  assert.equal(await bundle.getAttribute('data-lens-status'), 'Mixed');
  await page.getByRole('button', { name: /Data lens details/ }).click();
  const dataPanel = page.getByRole('dialog', { name: 'Data lens details' });
  await dataPanel.getByRole('searchbox').fill('Customer Content');
  assert.equal(await dataPanel.locator('.detail-row').count(), 1);
  assert.equal(await bundle.getAttribute('data-lens-status'), 'Classified');
  assert(await dataPanel.evaluate(panel => panel.scrollWidth <= panel.clientWidth));
  await page.keyboard.press('Escape');
  assert(await page.locator('.lens-tally').evaluate(button => button === document.activeElement));
  await lens.selectOption('Architecture');
  assert.equal(await page.locator('.canvas [data-lens-tone]').count(), 0);
  assert.equal(await camera(), originalCamera);
  if (page.viewportSize().width === 1400) {
    const baseline = { ...model, elements: model.elements.map(item => item.id === 'api' ? { ...item, name: 'Old gateway' } : item) };
    await lens.selectOption('Changes');
    await button('Compare with baseline').click();
    const review = page.getByRole('dialog', { name: 'Model Review' });
    await review.getByLabel('baseline file').setInputFiles({
      name: 'prior.tmforge.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(baseline)),
    });
    await review.getByRole('button', { name: 'Compare', exact: true }).click();
    await review.locator('.review-change').first().waitFor();
    await button('Close review').click();
    assert.equal(await page.locator('.canvas [data-id="api"] .detail-card').getAttribute('data-lens-status'), 'Modified');
    await lens.selectOption('Architecture');
  }
  const totals = page.getByRole('group', { name: 'Sheet totals and zoom' });
  assert.deepEqual(await totals.locator(':scope > span').allTextContents(), ['5components', '5flows', '3boundaries']);
  await button('2 flows').click();
  const panel = page.locator('.detail-panel');
  assert.match(await panel.innerText(), /Crosses Frontends · Backends/);
  assert.doesNotMatch(await panel.innerText(), /Resource provider/);
  await page.keyboard.press('Escape');
  await choose('Zones');
  await button('Detail for Resource provider').click();
  await button('One card').click();
  await page.locator('.detail-card').filter({ hasText: 'Resource provider' }).click();
  assert.match(await panel.innerText(), /Dispatch/);
  await panel.getByRole('button', { name: 'Services', exact: true }).click();
  await page.locator('.detail-card').filter({ hasText: 'Fulfillment' }).click();
  await button('Show its components').click();
  await button('Dispatch').waitFor();
  await choose('Components');
  await page.locator('.canvas .dfd-node').first().waitFor();
  await page.waitForFunction(count => document.querySelectorAll('.canvas .react-flow__edge-path').length === count, model.flows.length);
  assert.deepEqual(await colors(), initial);
  assert.equal(await page.locator('.canvas .react-flow__node').count(), model.elements.length);
  assert.equal(await page.locator('.canvas .react-flow__edge').count(), model.flows.length);
  if (page.viewportSize().width > 880) {
    const positions = () => page.locator('.canvas .react-flow__node').evaluateAll(nodes => Object.fromEntries(nodes.map(node => {
      const transform = new DOMMatrixReadOnly(node.style.transform);
      return [node.dataset.id, [transform.e, transform.f]];
    })));
    const before = await positions();
    const label = page.locator('[data-id="rp"] .dfd-boundary-label');
    await label.click();
    await page.locator('.inspector').waitFor();
    await label.hover();
    const box = await label.boundingBox();
    await page.mouse.down();
    await page.mouse.move(box.x + box.width / 2 + 60, box.y + box.height / 2 + 40, { steps: 5 });
    await page.mouse.up();
    await page.waitForFunction(start => new DOMMatrixReadOnly(document.querySelector('.canvas [data-id="rp"]').style.transform).e !== start, before.rp[0]);
    const after = await positions();
    const delta = id => after[id].map((value, index) => value - before[id][index]);
    assert.notDeepEqual(delta('rp'), [0, 0]);
    for (const id of ['front', 'back', 'api', 'orders', 'worker']) assert.deepEqual(delta(id), delta('rp'));
    for (const id of ['user', 'store']) assert.deepEqual(delta(id), [0, 0]);
    await button('Undo').click();
    await page.locator('.save-status.clean').waitFor({ state: 'attached' });
    assert.deepEqual(await positions(), before);
  }
  await button('Overview').click();
  await button('2 flows').waitFor();
  await page.waitForFunction(() => {
    const pane = document.querySelector('.canvas-flow').getBoundingClientRect();
    const cards = [...document.querySelectorAll('.detail-card')].map(card => card.getBoundingClientRect());
    const left = Math.min(...cards.map(card => card.left)), right = Math.max(...cards.map(card => card.right));
    return Math.abs((pane.left + pane.right) - (left + right)) < 4;
  });
  const ledger = { schemaVersion: 1, evidence: [{ id: 'E001', type: 'source', reference: 'orders.ts' }], elements: model.elements,
    flows: model.flows.map(({ id, source, target, name }) => ({ id, name, sourceId: source, targetId: target })),
    workflowPaths: [{ name: 'Order retry', flowIds: ['enter', 'call', 'internal', 'reply', 'call'], evidenceIds: ['E001'] }] };
  await page.getByLabel('Open workflow ledger').setInputFiles({ name: 'analysis.json',
    mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(ledger)) });
  await button('Workflows').waitFor();
  await page.locator('.detail-card').filter({ hasText: 'Gateway' }).click();
  if (await button('Inspector').isVisible()) await button('Inspector').click();
  await button('Explore').click();
  const explorer = page.getByRole('complementary', { name: 'Component Explorer' });
  await page.locator('.canvas [data-id="orders"] .explorer-hop').waitFor();
  assert.equal(await page.locator('.canvas .explorer-hop').count(), 1);
  assert.equal(await page.locator('.canvas .edge-label-wrap[data-reached]').count(), 1);
  await button('Both').click();
  await button('2 hops').click();
  await page.waitForFunction(() => document.querySelectorAll('.canvas .edge-label-wrap[data-reached]').length === 5);
  assert.equal(await page.locator('.canvas [data-id="store"] .explorer-hop').innerText(), '2');
  assert.match(await explorer.innerText(), /2 in · 1 out/);
  assert.equal(await explorer.getByRole('button', { name: /^Play Order retry from step/ }).count(), 4);
  assert(await explorer.evaluate(element => element.scrollWidth <= element.clientWidth), 'Component Explorer overflows horizontally');
  const framing = await camera();
  const peer = explorer.locator('.explorer-hops button').filter({ hasText: 'Records' });
  await peer.focus();
  await page.locator('.canvas [data-id="store"] [data-peer]').waitFor();
  assert.deepEqual(await totals.locator('.sheet-trace > *').allTextContents(), ['Gateway', '2 hops', 'Records']);
  assert(await totals.evaluate(element => element.scrollWidth <= element.clientWidth));
  assert.deepEqual(await page.locator('.canvas .edge-label-wrap[data-reached]').evaluateAll(labels => labels.map(label => label.dataset.flowId).sort()), ['reply', 'write']);
  assert.equal(await camera(), framing);
  await peer.blur();
  await page.waitForFunction(() => document.querySelectorAll('.canvas .edge-label-wrap[data-reached]').length === 5);
  await button('Play Order retry from step 5').click();
  const player = page.getByRole('region', { name: 'Flow walkthrough' });
  assert.match(await player.innerText(), /Step 5 of 5/);
  assert.match(await player.innerText(), /Gateway → Orders/);
  await button('Close walkthrough').click();
  await page.locator('.detail-card').filter({ hasText: 'Fulfillment' }).waitFor();
  assert.equal(await page.locator('.explorer-hop').count(), 0);
  await totals.getByTitle('Reset zoom to 100%').click();
  await button('Zoom 100%, reset to 100%').waitFor();
  assert(await button('Undo').isDisabled());
  assert(await page.locator('.save-status.clean').isVisible());
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth));
}

export async function checkWalkthrough(page, origin = 'http://localhost:5199/') {
  const button = name => page.getByRole('button', { name, exact: true });
  const model = { schema: 'tmforge-json', version: '0.1', elements: [
    { id: 'outer', kind: 'boundary', name: 'Platform', x: 290, y: 20, width: 620, height: 310 },
    { id: 'zone', kind: 'boundary', name: 'Compute', x: 320, y: 75, width: 560, height: 220 },
    { id: 'client', kind: 'external', name: 'Client', x: 20, y: 125, width: 140, height: 80 },
    { id: 'api', kind: 'process', name: 'Gateway', x: 350, y: 120, width: 140, height: 120, properties: { ServiceGroup: 'Orders' } },
    { id: 'worker', kind: 'process', name: 'Worker', x: 700, y: 120, width: 140, height: 120, properties: { ServiceGroup: 'Orders' } },
  ], flows: [
    { id: 'send', source: 'client', target: 'api', name: 'Submit', properties: { ReviewContext: 'The gateway receives the order.' } },
    { id: 'invoke', source: 'api', target: 'worker', name: 'Dispatch', sourceHandle: 'r', targetHandle: 'l', waypoints: [{ x: 590, y: 230 }] },
    { id: 'return', source: 'worker', target: 'api', name: 'Acknowledge', sourceHandle: 'l', targetHandle: 'r' },
  ] };
  const ledger = { schemaVersion: 1, evidence: [{ id: 'E001', type: 'source' }], elements: model.elements,
    flows: model.flows.map(({ id, source, target, name }) => ({ id, name, sourceId: source, targetId: target })),
    workflowPaths: [{ name: 'Process order', flowIds: ['send', 'invoke', 'return'], evidenceIds: ['E001'] }] };
  await page.goto(origin);
  await page.locator('input[type=file][accept*=".tm7"]').setInputFiles({ name: 'playback.tmforge.json',
    mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(model)) });
  await page.locator('.detail-card').filter({ hasText: 'Orders' }).waitFor();
  await page.getByLabel('Open workflow ledger').setInputFiles({ name: 'analysis.json',
    mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(ledger)) });
  await button('Workflows').click();
  await button('Play workflow').click();
  const transport = page.getByRole('region', { name: 'Flow walkthrough' });
  const marker = page.locator('.walk-packet');
  await marker.waitFor();
  const first = await marker.getAttribute('transform');
  await page.waitForFunction(before => document.querySelector('.walk-packet')?.getAttribute('transform') !== before, first);
  await button('Pause walkthrough').click();
  assert.match(await transport.innerText(), /The gateway receives the order/);
  assert.match(await transport.innerText(), /Crosses Platform, Compute/);
  const held = await marker.getAttribute('transform');
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  assert.equal(await marker.getAttribute('transform'), held);
  const slider = page.getByRole('slider', { name: 'Walkthrough step' });
  await slider.press('End');
  const reverse = page.locator('.walk-trace[data-step-flow="return"][data-direction="reverse"]');
  await reverse.waitFor();
  assert.match(await transport.innerText(), /Worker → Gateway/);
  assert.equal(await page.locator('.edge-label-wrap[data-walk="active"]').innerText(), 'Acknowledge');
  assert(await reverse.evaluate(group => {
    const route = group.querySelector('path');
    const end = route.getPointAtLength(route.getTotalLength());
    const point = group.querySelector('circle').transform.baseVal.consolidate().matrix;
    return Math.hypot(point.e - end.x, point.f - end.y) < 1;
  }));
  assert(await transport.evaluate(element => element.scrollWidth <= element.clientWidth));
  await page.getByLabel('Playback speed').selectOption('2');
  await button('Resume walkthrough').click();
  await button('Replay walkthrough').waitFor();
  await button('Replay walkthrough').click();
  assert.match(await transport.innerText(), /Step 1 of 3/);
  await button('Close walkthrough').click();
  await page.locator('.detail-card').filter({ hasText: 'Orders' }).waitFor();
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await button('Play workflow').click();
  for (const id of ['send', 'invoke']) {
    const stroke = page.locator(`.walk-trace[data-step-flow="${id}"] .walk-trail`);
    await stroke.waitFor({ state: 'attached' });
    assert(await stroke.evaluate(path => path.getTotalLength() > 0 && getComputedStyle(path).stroke !== 'none'));
    assert.equal(await marker.count(), 0);
  }
  await button('Close walkthrough').click();
  assert(await button('Undo').isDisabled());
  assert(await page.locator('.save-status.clean').isVisible());
  await page.emulateMedia({ reducedMotion: 'no-preference' });
  await button('Workflows').click();
  const detail = page.getByRole('group', { name: 'Diagram detail' });
  if (await detail.locator('select').isVisible()) await detail.locator('select').selectOption('Components');
  else await detail.getByRole('button', { name: 'Components' }).click();
  const authored = page.locator('.react-flow__edge[data-id="invoke"] .react-flow__edge-path');
  const original = await authored.getAttribute('d');
  assert.match(original, /590,230/);
  await button('Dispatch').click();
  if (await button('Inspector').isVisible()) await button('Inspector').click();
  await button('Play flow').click();
  await marker.waitFor();
  assert.equal(await page.locator('.walk-trail').getAttribute('d'), original);
  assert.match(await transport.innerText(), /Step 1 of 1/);
  await button('Close walkthrough').click();
  assert.equal(await authored.getAttribute('d'), original);
  assert(await button('Undo').isDisabled());
}

export async function checkWorkflowAuthor(browser, origin = 'http://localhost:5199/') {
  const dir = await mkdtemp(join(tmpdir(), 'tmforge-workflow-'));
  const context = await browser.newContext({ viewport: { width: 1400, height: 800 } });
  context.setDefaultTimeout(8000);
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  const button = name => page.getByRole('button', { name, exact: true });
  const item = name => page.getByRole('menuitem', { name, exact: true });
  const open = async path => {
    await page.goto(origin);
    await page.locator('.engine-pill.online').waitFor();
    await page.locator('input[type=file][accept*=".tm7"]').setInputFiles(path);
    await page.waitForFunction(() => document.querySelectorAll('.canvas .edge-label').length === 4);
  };
  const download = async (label, name) => {
    await button('Export').click();
    const event = page.waitForEvent('download');
    if (label === 'Interactive threat model HTML') {
      await item(label).click();
      await button('Download HTML').click();
    } else {
      await item('Model formats').click();
      await item(label).click();
      if (label === 'TMForge JSON') {
        const review = page.getByRole('dialog', { name: 'Review export' });
        await Promise.race([event, review.waitFor()]);
        if (await review.isVisible()) {
          assert.match(await review.innerText(), /template|register/i);
          await review.getByRole('button', { name: 'Continue', exact: true }).click();
        }
      }
    }
    const path = join(dir, name);
    await (await event).saveAs(path);
    return path;
  };
  try {
    await open(sample);
    await button('Review').click();
    await item('Record workflow').click();
    const draft = page.getByRole('dialog', { name: 'Record workflow' });
    await draft.getByLabel('Workflow name').fill('Checkout audit');
    const first = draft.getByRole('button', { name: 'Add step: Browse & checkout' });
    await first.waitFor();
    const id = await first.evaluate(label => label.closest('[data-flow-id]').dataset.flowId);
    const point = await draft.locator(`.react-flow__edge[data-id="${id}"] .react-flow__edge-path`).evaluate(path => {
      const position = path.getPointAtLength(path.getTotalLength() * 0.25).matrixTransform(path.getScreenCTM());
      return { x: position.x, y: position.y };
    });
    await page.mouse.click(point.x, point.y);
    await draft.getByText('Next from Web App').waitFor();
    assert(await draft.getByRole('button', { name: 'Flow: Write audit events' }).isDisabled());
    await button('Add step: Place order').click();
    assert.equal(await draft.locator('.record-choices button').count(), 2);
    await button('Add step: Write audit events').click();
    assert.deepEqual(await draft.locator('.workflow-steps .outline-name').allTextContents(), ['Browse & checkout', 'Place order', 'Write audit events']);
    await draft.getByText('Flow note', { exact: false }).click();
    await draft.getByRole('textbox', { name: /Review context/ }).fill('Checkout audit recorded');
    for (const [width, height] of [[1400, 800], [390, 844], [700, 400], [320, 660]]) {
      await page.setViewportSize({ width, height });
      assert(await draft.evaluate(dialog => [...dialog.querySelectorAll('.review-header,.record-rail,.record-body,.record-key')]
        .every(el => el.scrollWidth <= el.clientWidth)), `Workflow author overflow at ${width}x${height}`);
      assert(await draft.locator('.canvas-flow').evaluate(el => el.clientHeight > 100 && el.clientWidth > 200));
    }
    await button('Preview').click();
    await draft.locator('.walk-packet').waitFor();
    await button('Pause walkthrough').click();
    await button('Next walkthrough step').click();
    assert.match(await draft.locator('.walk-caption').innerText(), /Place order/);
    await page.keyboard.press('Escape');
    assert(await button('Preview').evaluate(control => control === document.activeElement));
    await button('Save workflow').click();
    await page.setViewportSize({ width: 1400, height: 800 });
    await button('Play workflow').waitFor();
    assert(await button('Undo').isEnabled());
    await page.getByRole('button', { name: /^Step 2: Place order/ }).click();
    await button('Branch from step 2').click();
    const branch = page.getByRole('dialog', { name: 'Branch workflow' });
    assert.deepEqual(await branch.locator('.workflow-steps .outline-name').allTextContents(), ['Browse & checkout', 'Place order']);
    await branch.getByLabel('Workflow name').fill('Checkout storage');
    await branch.getByRole('group', { name: 'Available flows' }).getByRole('button', { name: /Read\/write orders/ }).press('Enter');
    await button('Save workflow').click();
    assert.equal(await page.getByLabel('Declared workflow').inputValue(), '1');
    const json = await download('TMForge JSON', 'recording.tmforge.json');
    const native = await download('Microsoft TMT TM7', 'recording.tm7');
    const html = await download('Interactive threat model HTML', 'recording.html');
    for (const path of [json, native, html]) {
      const viewer = await browser.newPage({ viewport: { width: 1400, height: 800 }, offline: path === html });
      viewer.setDefaultTimeout(8000);
      viewer.on('pageerror', error => errors.push(error.message));
      try {
        if (path === html) {
          await viewer.goto(pathToFileURL(path).href);
          assert.equal(await viewer.getByRole('button', { name: /Edit workflow|New workflow|Record workflow/ }).count(), 0);
        } else {
          await viewer.goto(origin);
          await viewer.locator('.engine-pill.online').waitFor();
          await viewer.locator('input[type=file][accept*=".tm7"]').setInputFiles(path);
          await viewer.getByRole('button', { name: 'Workflows', exact: true }).click();
        }
        await viewer.getByRole('button', { name: 'Play workflow' }).click();
        await viewer.getByRole('button', { name: 'Pause walkthrough' }).click();
        await viewer.getByRole('button', { name: 'Next walkthrough step' }).click();
        await viewer.getByRole('button', { name: 'Next walkthrough step' }).click();
        assert.match(await viewer.locator('.walk-caption').innerText(), /Step 3 of 3.*Write audit events/s);
        assert.equal(await viewer.locator('.walk-note').innerText(), 'Checkout audit recorded');
        await viewer.getByRole('button', { name: 'Close walkthrough' }).click();
        await viewer.getByRole('button', { name: /^Related view: .*Checkout storage/ }).click();
        assert.deepEqual(await viewer.locator('.workflow-steps .outline-name').allTextContents(), ['Browse & checkout', 'Place order', 'Read/write orders']);
      } finally { await viewer.close(); }
    }
    assert.deepEqual(errors, []);
  } finally {
    await context.close();
    await rm(dir, { recursive: true, force: true });
  }
}

export async function checkInteractiveExport(browser, origin = 'http://localhost:5199/') {
  const dir = await mkdtemp(join(tmpdir(), 'tmforge-reader-'));
  const path = join(dir, 'model.interactive.html');
  const elements = [
    { id: 'cloud', name: 'Cloud', kind: 'boundary', x: 240, y: 0, width: 660, height: 340 },
    { id: 'site', name: 'Compute', kind: 'boundary', x: 270, y: 60, width: 600, height: 256 },
    { id: 'client', name: 'Client', kind: 'external', x: 0, y: 120 },
    { id: 'api', name: 'Gateway', kind: 'process', x: 320, y: 120, properties: { ServiceGroup: 'Delivery', StencilType: 'azure-app-service' } },
    { id: 'worker', name: 'Worker', kind: 'process', x: 650, y: 120, properties: { ServiceGroup: 'Delivery' } },
  ];
  const flows = [
    { id: 'send', source: 'client', target: 'api', name: 'Send' },
    { id: 'dispatch', source: 'api', target: 'worker', name: 'Dispatch' },
    { id: 'reply', source: 'worker', target: 'api', name: 'Reply' },
  ];
  const title = 'Delivery </script><img src="https://invalid.test/">';
  const model = { schema: 'tmforge-json', version: '0.1', elements, flows, metadata: { Title: title },
    notes: [{ id: 1, message: 'Private author note', date: '2026-12-18' }],
    diagrams: [{ id: 'main', name: 'Runtime', elements, flows }, { id: 'other', name: 'Storage', flows: [],
      elements: [{ id: 'db', kind: 'datastore', name: 'History store', x: 100, y: 100 }] }] };
  const ledger = { schemaVersion: 1, elements: elements.map(item => ({ ...item, evidenceIds: item.id === 'api' ? ['E001'] : [] })),
    evidence: [{ id: 'E001', type: 'source', reference: 'orders.ts' }],
    flows: flows.map(({ id, source, target, name }) => ({ id, name, sourceId: source, targetId: target })),
    workflowPaths: [{ name: 'Retry', flowIds: ['send', 'dispatch', 'reply', 'dispatch'], evidenceIds: ['E001'] }] };
  const author = await browser.newPage({ viewport: { width: 1400, height: 800 } });
  author.setDefaultTimeout(10000);
  try {
    await author.addInitScript(data => localStorage.setItem('tmforge.studio.workspace.v2', JSON.stringify({ model: data, activePageId: 'main' })), model);
    await author.goto(origin);
    await author.locator('.engine-pill.online').waitFor();
    await author.getByLabel('Open workflow ledger').setInputFiles({ name: 'analysis.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(ledger)) });
    await author.getByRole('button', { name: 'Workflows', exact: true }).waitFor();
    await author.getByRole('button', { name: /^Export/ }).click();
    await author.getByRole('menuitem', { name: /^Interactive threat model/ }).click();
    const evidence = author.getByLabel(/Include attached ledger citations/);
    assert.equal(await evidence.isChecked(), false);
    await evidence.check();
    const download = author.waitForEvent('download');
    await author.getByRole('button', { name: 'Download HTML' }).click();
    const file = await download;
    assert.match(file.suggestedFilename(), /\.interactive\.html$/);
    await file.saveAs(path);
    assert(await author.getByRole('button', { name: 'Undo', exact: true }).isDisabled());
    await author.close();
    for (const [width, height, colorScheme] of [[1400, 800, 'light'], [390, 844, 'dark']]) {
      const page = await browser.newPage({ viewport: { width, height }, colorScheme, offline: true });
      const errors = [];
      page.setDefaultTimeout(7000);
      page.on('request', request => { if (/^https?:/.test(request.url())) errors.push(request.url()); });
      page.on('pageerror', error => errors.push(error.message));
      page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
      const button = name => page.getByRole('button', { name, exact: true });
      await page.goto(pathToFileURL(path).href);
      await page.locator('.detail-card[data-summary="Service"]').waitFor();
      assert.equal(await page.locator('.file-chip').innerText(), title);
      assert.equal(await page.locator('html').getAttribute('data-theme'), colorScheme);
      assert.equal(await page.locator('.outer-boundary').count(), 1);
      assert.equal(await page.locator('script[src],link,input[type=file],[contenteditable=true],.react-flow__node.draggable').count(), 0);
      assert(!(await page.locator('#tmforge-snapshot').textContent()).includes('Private author note'));
      const lens = page.getByLabel('Architectural lens');
      assert.equal(await lens.locator('option').count(), 7);
      assert.equal(await lens.getByText('Changes').count(), 0);
      await lens.selectOption('Evidence');
      await page.getByRole('button', { name: /Evidence lens details/ }).click();
      const details = page.getByRole('dialog', { name: 'Evidence lens details' });
      await details.getByRole('button', { name: /^Cited/ }).click();
      assert.equal(await details.locator('.detail-row').count(), 1);
      assert.match(await details.innerText(), /orders\.ts/);
      await button('Close lens details').click();
      assert.equal(await page.locator('.detail-card[data-summary="Service"]').getAttribute('data-lens-status'), 'Cited');
      await lens.selectOption('Architecture');
      await page.locator('.detail-card[data-summary="Service"]').click();
      await button('Gateway Delivery').click();
      await page.locator('.component-explorer').waitFor();
      assert(await page.locator('.component-explorer img').evaluate(icon => icon.complete && icon.naturalWidth > 0));
      await button('Both').click();
      assert.equal(await page.locator('.explorer-hop').count(), 2);
      await page.locator('.component-explorer summary').filter({ hasText: 'Evidence' }).click();
      assert.match(await page.locator('.component-explorer').innerText(), /orders\.ts/);
      await button('Play Retry from step 3').click();
      await page.locator('.walk-trace[data-step-flow="reply"][data-direction="reverse"]').waitFor();
      await button('Pause walkthrough').click();
      await button('Next walkthrough step').click();
      assert.match(await page.locator('.walk-caption').innerText(), /Step 4 of 4/);
      await button('Close walkthrough').click();
      await button('Threats').click();
      await page.locator('.threat-head').filter({ hasText: /Gateway|Client|Worker|Dispatch|Reply|Send/ }).first().click();
      await page.locator('.react-flow__node.flagged').first().waitFor();
      assert.equal(await page.getByRole('button', { name: /Edit|Delete|Add threat|Replace ledger|Use other ledger/ }).count(), 0);
      const search = page.locator('.canvas-search-input');
      await search.fill('History store');
      await search.press('Enter');
      await page.locator('.dfd-datastore').waitFor();
      assert.equal(await page.getByLabel('Diagram page').inputValue(), 'other');
      await button('Toggle dark mode').click();
      assert.notEqual(await page.locator('html').getAttribute('data-theme'), colorScheme);
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth));
      assert.deepEqual(errors, []);
      await page.close();
    }
  } finally {
    if (!author.isClosed()) await author.close();
    await rm(dir, { recursive: true, force: true });
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { chromium } = createRequire(import.meta.url)('playwright-core');
  const browser = await chromium.launch({ channel: 'chrome' });
  try {
    await checkWorkflowAuthor(browser, process.argv[2]);
    console.log('Visual workflow authoring: passed');
    await checkInteractiveExport(browser, process.argv[2]);
    console.log('Offline interactive HTML: passed');
    for (const colorScheme of ['light', 'dark']) {
      for (const [width, height] of [[1400, 800], [1024, 768], [390, 844], [700, 400]]) {
        const page = await browser.newPage({ viewport: { width, height }, colorScheme, deviceScaleFactor: width === 700 ? 2 : 1 });
        page.setDefaultTimeout(15000);
        await checkReview(page, process.argv[2]);
        await checkDiagramDetail(page, process.argv[2]);
        await checkWalkthrough(page, process.argv[2]);
        console.log(`${colorScheme} ${width}x${height}: passed`);
        await page.close();
      }
    }
  } finally {
    await browser.close();
  }
}

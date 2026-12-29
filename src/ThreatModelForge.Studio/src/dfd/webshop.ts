import manifest from '../../../../examples/webshop.manifest.json';
import type { IEngineClient } from './engineClient';
import { pagesFromModel } from './mapping';
import { buildReviewIndex } from './outline';
import type { TmForgeModel } from './types';

export type WebshopReview = Awaited<ReturnType<typeof webshopReview>>;

export async function webshopReview(engine: IEngineClient) {
  const aliases = new Map([['customer:web', 'F1'], ['web:api', 'F2'], ['api:db', 'F3'], ['api:audit', 'F4']]);
  const baseline = await engine.applyManifest(JSON.stringify({ ...manifest,
    flows: manifest.flows.map(flow => ({ ...flow, alias: aliases.get(`${flow.from}:${flow.to}`) })),
  }));
  const { flows } = buildReviewIndex(pagesFromModel(baseline));
  const steps = ['F1', 'F2', 'F4'].map(alias => {
    const flow = flows.find(item => item.alias === alias);
    if (!flow) throw new Error('The webshop workflow is unavailable.');
    return flow;
  });
  const analysis = await engine.runAnalysis(baseline);
  const audit = analysis.threats.find(threat => threat.ruleId === 'TM1021');
  if (!audit) throw new Error('The webshop example requires the built-in audit integrity rule.');
  const proposed: TmForgeModel = { ...baseline, threats: [{ id: audit.id, state: 'Accepted',
    justification: 'Example decision: accept the unsigned audit log for the test environment only. Verify signing before production.' }] };
  const result = await engine.compare(baseline, proposed);
  return { baseline, proposed, result, steps, warnings: analysis.findings.filter(finding => finding.severity === 'warning').length };
}

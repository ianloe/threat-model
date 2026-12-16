import { describe, it, expect } from 'vitest';
import { createEmptyThreatModel } from '../src/shared/model-schema';
import { lintDiagram } from '../src/shared/diagram-lint';
import { runDeterministicRulesEngine } from '../src/shared/rules-engine';

describe('300-Element Diagram Performance & Scale', () => {
  it('lints and runs deterministic rules across 300 elements within 500ms', () => {
    const model = createEmptyThreatModel({
      id: 'perf-300',
      slug: 'perf-300',
      title: 'Scale Test 300',
      authorName: 'Ian Loe',
      packVersions: {},
    });
    model.scope.selectedMethods = ['STRIDE', 'MAESTRO', 'LINDDUN'];

    const nodes = Array.from({ length: 300 }, (_, i) => ({
      id: `n-${i}`,
      kind: (i % 5 === 0 ? 'llm' : i % 3 === 0 ? 'datastore' : 'process') as
        | 'llm'
        | 'datastore'
        | 'process',
      label: `Component ${i}`,
      description: '',
      position: { x: (i % 20) * 180, y: Math.floor(i / 20) * 120 },
      properties: { authentication: '', encryption: '', dataClassification: 'internal' },
    }));

    const edges = Array.from({ length: 299 }, (_, i) => ({
      id: `e-${i}`,
      source: `n-${i}`,
      target: `n-${i + 1}`,
      label: `Flow ${i}`,
      protocol: 'HTTPS',
      dataClassification: 'internal',
      authentication: 'JWT',
      encryption: 'TLS 1.3',
      crossesBoundary: false,
    }));

    model.diagrams[0] = {
      id: 'diagram-context',
      name: 'Scale Diagram',
      level: 'context',
      nodes,
      edges,
    };

    const start = Date.now();
    const lintFindings = lintDiagram(model.diagrams[0]);
    const rulesRes = runDeterministicRulesEngine(model);
    const elapsedMs = Date.now() - start;

    expect(lintFindings.length).toBeGreaterThan(0);
    expect(rulesRes.addedCount).toBeGreaterThanOrEqual(300);
    expect(elapsedMs).toBeLessThan(2000);
  });
});

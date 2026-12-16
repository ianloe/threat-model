import { describe, it, expect } from 'vitest';
import { createEmptyThreatModel, KnownVulnerabilitySchema } from '../src/shared/model-schema';
import { runDeterministicRulesEngine } from '../src/shared/rules-engine';
import {
  buildTraceabilityMatrix,
  computeMatrixRiskLevel,
  isAcceptanceExpired,
  validateFairRange,
} from '../src/shared/risk-and-treatment';

describe('Deterministic Rules Engine', () => {
  it('generates STRIDE, MAESTRO, LINDDUN, and PASTA threats and deduplicates across methods', () => {
    const model = createEmptyThreatModel({
      id: 'm1',
      slug: 'agent-app',
      title: 'Agentic App',
      authorName: 'Ian Loe',
      packVersions: { 'owasp-llm-2025': '2025' },
    });
    model.scope.selectedMethods = ['STRIDE', 'MAESTRO', 'LINDDUN', 'PASTA'];
    model.scope.assets = [
      {
        id: 'asset-1',
        name: 'Customer Embeddings',
        classification: 'restricted',
        criticality: 'critical',
        description: '',
      },
    ];
    model.diagrams[0] = {
      id: 'diagram-context',
      name: 'Context',
      level: 'context',
      nodes: [
        {
          id: 'b1',
          kind: 'trust_boundary',
          label: 'Private VPC',
          description: '',
          position: { x: 0, y: 0 },
          properties: { authentication: '', encryption: '', dataClassification: 'internal' },
        },
        {
          id: 'u1',
          kind: 'external_entity',
          label: 'End User',
          description: '',
          position: { x: 20, y: 20 },
          properties: { authentication: '', encryption: '', dataClassification: 'restricted' },
        },
        {
          id: 'llm1',
          kind: 'llm',
          label: 'Reasoning LLM',
          description: '',
          parentId: 'b1',
          position: { x: 100, y: 100 },
          properties: { authentication: '', encryption: '', dataClassification: 'internal' },
        },
        {
          id: 'vs1',
          kind: 'vector_store',
          label: 'Vector DB',
          description: '',
          parentId: 'b1',
          position: { x: 220, y: 100 },
          properties: { authentication: '', encryption: '', dataClassification: 'restricted' },
        },
        {
          id: 'mcp1',
          kind: 'mcp_server',
          label: 'Tool MCP',
          description: '',
          parentId: 'b1',
          position: { x: 320, y: 100 },
          properties: { authentication: '', encryption: '', dataClassification: 'internal' },
        },
      ],
      edges: [
        {
          id: 'e1',
          source: 'u1',
          target: 'llm1',
          label: 'User Prompt',
          protocol: 'HTTPS',
          dataClassification: 'restricted',
          authentication: '',
          encryption: 'none',
          crossesBoundary: true,
        },
      ],
    };

    const first = runDeterministicRulesEngine(model);
    expect(first.addedCount).toBeGreaterThanOrEqual(7);
    expect(first.deduplicatedCount).toBeGreaterThanOrEqual(1);

    const vsThreat = first.threats.find((t) => t.dedupeKey === 'DISCLOSURE:vs1');
    expect(vsThreat?.contributingMethods).toContain('STRIDE');
    expect(vsThreat?.contributingMethods).toContain('MAESTRO');

    model.threats = first.threats;
    const second = runDeterministicRulesEngine(model);
    expect(second.addedCount).toBe(0);
    expect(second.deduplicatedCount).toBeGreaterThanOrEqual(first.addedCount);
  });
});

describe('Risk, Treatment, FAIR, and Traceability', () => {
  it('computes 5x5 risk levels, validates FAIR ranges, CVE-only schema, and expiry', () => {
    expect(computeMatrixRiskLevel(5, 5)).toBe('critical');
    expect(computeMatrixRiskLevel(4, 3)).toBe('high');
    expect(computeMatrixRiskLevel(2, 3)).toBe('medium');
    expect(computeMatrixRiskLevel(1, 2)).toBe('low');

    expect(validateFairRange(1000, 5000, 20000)).toBe(true);
    expect(validateFairRange(5000, 1000, 20000)).toBe(false);

    expect(KnownVulnerabilitySchema.safeParse({ cveId: 'CVE-2025-12345', cvss4: 8.2 }).success).toBe(true);
    expect(KnownVulnerabilitySchema.safeParse({ cveId: 'DESIGN-THREAT', cvss4: 8.2 }).success).toBe(false);

    const model = createEmptyThreatModel({
      id: 'm2',
      slug: 'trace-test',
      title: 'Trace Test',
      authorName: 'Ian Loe',
      packVersions: {},
    });
    model.threats = [
      {
        id: 't1',
        title: 'Accepted expired threat',
        method: 'STRIDE',
        contributingMethods: ['STRIDE'],
        ruleId: 'STRIDE-S-01',
        references: [],
        scenario: { actor: 'A', precondition: 'P', action: 'Act', target: 'T', impact: 'I' },
        linkedNodeIds: [],
        linkedEdgeIds: [],
        linkedAssetIds: [],
        severity: 'high',
        treatment: {
          decision: 'accept',
          acceptance: {
            approverName: 'CISO',
            rationale: 'Legacy window',
            expiresAt: '2020-01-01',
          },
        },
        status: 'accepted',
      },
    ];
    const firstThreat = model.threats[0];
    if (!firstThreat) throw new Error('missing threat');
    expect(isAcceptanceExpired(firstThreat)).toBe(true);

    model.controls = [
      {
        id: 'c1',
        threatIds: ['t1'],
        title: 'Enforce mTLS',
        description: '',
        owner: 'Platform Team',
        dueDate: '2026-12-31',
        status: 'verified',
        requirementRef: 'ASVS-5.0',
        verificationTest: 'Integration test checks mTLS handshake',
        evidenceRef: 'ci-run-42',
      },
    ];
    const matrix = buildTraceabilityMatrix(model);
    expect(matrix).toHaveLength(1);
    expect(matrix[0]?.hasVerificationTest).toBe(true);
  });
});

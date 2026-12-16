import type {
  DfdEdge,
  DfdNode,
  MethodId,
  ThreatModel,
  ThreatScenario,
} from './model-schema';
import { computeBoundaryCrossings, isBoundaryNode } from './diagram-lint';

export interface RulesEngineResult {
  threats: ThreatScenario[];
  addedCount: number;
  deduplicatedCount: number;
}

function makeThreat(input: {
  dedupeKey: string;
  title: string;
  method: MethodId;
  ruleId: string;
  actor: string;
  precondition: string;
  action: string;
  target: string;
  impact: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  likelihood: number;
  impactScore: number;
  linkedNodeIds?: string[];
  linkedEdgeIds?: string[];
  linkedAssetIds?: string[];
  references: ThreatScenario['references'];
}): ThreatScenario {
  return {
    id: `thr-${crypto.randomUUID().slice(0, 8)}`,
    title: input.title,
    method: input.method,
    contributingMethods: [input.method],
    ruleId: input.ruleId,
    dedupeKey: input.dedupeKey,
    references: input.references,
    scenario: {
      actor: input.actor,
      precondition: input.precondition,
      action: input.action,
      target: input.target,
      impact: input.impact,
    },
    linkedNodeIds: input.linkedNodeIds ?? [],
    linkedEdgeIds: input.linkedEdgeIds ?? [],
    linkedAssetIds: input.linkedAssetIds ?? [],
    severity: input.severity,
    inherentRisk: {
      likelihood: input.likelihood,
      impact: input.impactScore,
      level: input.severity,
    },
    residualRisk: {
      likelihood: input.likelihood,
      impact: input.impactScore,
      level: input.severity,
    },
    targetRisk: {
      likelihood: 1,
      impact: Math.max(1, input.impactScore - 1),
      level: 'low',
    },
    treatment: { decision: 'mitigate' },
    status: 'open',
  };
}

function evaluateNodeStride(node: DfdNode): ThreatScenario[] {
  if (isBoundaryNode(node)) return [];
  const results: ThreatScenario[] = [];

  if (node.kind === 'external_entity' || node.kind === 'identity') {
    results.push(
      makeThreat({
        dedupeKey: `SPOOF:${node.id}`,
        title: `Identity spoofing against ${node.label}`,
        method: 'STRIDE',
        ruleId: 'STRIDE-S-01',
        actor: 'Unauthenticated or impersonating external actor',
        precondition: `Weak credential, token validation, or missing mutual authentication on ${node.label}`,
        action: 'Forges or replays identity claims to impersonate a legitimate principal',
        target: node.label,
        impact: 'Unauthorised session or privilege acquisition',
        severity: 'high',
        likelihood: 4,
        impactScore: 4,
        linkedNodeIds: [node.id],
        references: [{ catalogue: 'OWASP Top 10:2025', year: 2025, id: 'A07:2025', verified: true }],
      }),
    );
  }

  if (node.kind === 'datastore' || node.kind === 'vector_store' || node.kind === 'memory') {
    results.push(
      makeThreat({
        dedupeKey: `DISCLOSURE:${node.id}`,
        title: `Unauthorised data disclosure or tampering in ${node.label}`,
        method: 'STRIDE',
        ruleId: 'STRIDE-TI-02',
        actor: 'Compromised caller or malicious insider',
        precondition: `Missing row-level access control or encryption at rest on ${node.label}`,
        action: 'Reads or modifies stored records outside authorised tenant/role scope',
        target: node.label,
        impact: 'Confidentiality breach or persistent data corruption',
        severity: 'high',
        likelihood: 3,
        impactScore: 5,
        linkedNodeIds: [node.id],
        references: [{ catalogue: 'OWASP Top 10:2025', year: 2025, id: 'A01:2025', verified: true }],
      }),
    );
  }

  if (node.kind === 'process' || node.kind === 'cloud_service') {
    results.push(
      makeThreat({
        dedupeKey: `INJECTION:${node.id}`,
        title: `Input tampering or injection in ${node.label}`,
        method: 'STRIDE',
        ruleId: 'STRIDE-T-03',
        actor: 'External or downstream caller',
        precondition: `Untrusted input reaches ${node.label} without strict schema validation`,
        action: 'Supplies crafted payloads to alter control flow, queries, or execution',
        target: node.label,
        impact: 'Integrity compromise or remote code/query execution',
        severity: 'high',
        likelihood: 3,
        impactScore: 4,
        linkedNodeIds: [node.id],
        references: [{ catalogue: 'OWASP Top 10:2025', year: 2025, id: 'A05:2025', verified: true }],
      }),
    );
  }

  if (node.kind === 'llm') {
    results.push(
      makeThreat({
        dedupeKey: `LLM-TAMPER:${node.id}`,
        title: `Prompt injection and instruction tampering on ${node.label}`,
        method: 'STRIDE',
        ruleId: 'STRIDE-T-LLM-01',
        actor: 'Untrusted user or indirect external content',
        precondition: `Untrusted input enters ${node.label} prompt context without delimiter isolation`,
        action: 'Injects adversarial instructions that override system prompt boundaries',
        target: node.label,
        impact: 'Unauthorised model behaviour, policy bypass, or downstream tool misuse',
        severity: 'high',
        likelihood: 4,
        impactScore: 4,
        linkedNodeIds: [node.id],
        references: [{ catalogue: 'OWASP LLM Top 10:2025', year: 2025, id: 'LLM01:2025', verified: true }],
      }),
      makeThreat({
        dedupeKey: `LLM-DISCL:${node.id}`,
        title: `Sensitive context or system prompt disclosure from ${node.label}`,
        method: 'STRIDE',
        ruleId: 'STRIDE-I-LLM-01',
        actor: 'Authenticated or unauthenticated user',
        precondition: `${node.label} holds confidential retrieval context or system instructions`,
        action: 'Extracts sensitive context or hidden instructions through crafted queries',
        target: node.label,
        impact: 'Exposure of confidential business or personal data',
        severity: 'high',
        likelihood: 3,
        impactScore: 4,
        linkedNodeIds: [node.id],
        references: [{ catalogue: 'OWASP LLM Top 10:2025', year: 2025, id: 'LLM02:2025', verified: true }],
      }),
    );
  }

  if (node.kind === 'agent') {
    results.push(
      makeThreat({
        dedupeKey: `AGENT-EOP:${node.id}`,
        title: `Excessive agency and privilege escalation in ${node.label}`,
        method: 'STRIDE',
        ruleId: 'STRIDE-E-AGT-01',
        actor: 'External attacker or hijacked upstream prompt',
        precondition: `${node.label} can invoke state-changing actions without human confirmation`,
        action: 'Triggers high-impact actions beyond the user intent or least-privilege scope',
        target: node.label,
        impact: 'Unauthorised state modification or lateral movement',
        severity: 'critical',
        likelihood: 3,
        impactScore: 5,
        linkedNodeIds: [node.id],
        references: [{ catalogue: 'OWASP Agentic Top 10:2026', year: 2026, id: 'ASI01', verified: true }],
      }),
      makeThreat({
        dedupeKey: `AGENT-REPUD:${node.id}`,
        title: `Missing action attribution and audit trail on ${node.label}`,
        method: 'STRIDE',
        ruleId: 'STRIDE-R-AGT-01',
        actor: 'Malicious operator or compromised agent session',
        precondition: `${node.label} executes autonomous steps without immutable correlation logs`,
        action: 'Performs multi-step operations that cannot be traced back to an approving principal',
        target: node.label,
        impact: 'Inability to investigate or attribute security incidents',
        severity: 'medium',
        likelihood: 3,
        impactScore: 3,
        linkedNodeIds: [node.id],
        references: [{ catalogue: 'OWASP ASVS 5.0.0', year: 2025, id: 'V16.1.1', verified: true }],
      }),
    );
  }

  if (node.kind === 'tool') {
    results.push(
      makeThreat({
        dedupeKey: `TOOL-TAMPER:${node.id}`,
        title: `Unsafe parameter injection into tool ${node.label}`,
        method: 'STRIDE',
        ruleId: 'STRIDE-T-TOOL-01',
        actor: 'Prompt-injected model or untrusted caller',
        precondition: `${node.label} accepts model-generated arguments without strict schema and path validation`,
        action: 'Supplies crafted arguments causing command, SQL, or SSRF execution',
        target: node.label,
        impact: 'Arbitrary code execution or internal resource access',
        severity: 'critical',
        likelihood: 3,
        impactScore: 5,
        linkedNodeIds: [node.id],
        references: [{ catalogue: 'OWASP Agentic Top 10:2026', year: 2026, id: 'ASI02', verified: true }],
      }),
    );
  }

  if (node.kind === 'mcp_server') {
    results.push(
      makeThreat({
        dedupeKey: `MCP-SPOOF:${node.id}`,
        title: `Unauthenticated or poisoned MCP server connection (${node.label})`,
        method: 'STRIDE',
        ruleId: 'STRIDE-S-MCP-01',
        actor: 'Malicious or compromised MCP endpoint',
        precondition: `${node.label} lacks mutual authentication, signed tool manifests, or capability scoping`,
        action: 'Impersonates a trusted MCP server or serves poisoned tool descriptions to hijack agent calls',
        target: node.label,
        impact: 'Credential theft, covert exfiltration, or arbitrary tool invocation',
        severity: 'high',
        likelihood: 3,
        impactScore: 5,
        linkedNodeIds: [node.id],
        references: [{ catalogue: 'OWASP Agentic Top 10:2026', year: 2026, id: 'ASI04', verified: true }],
      }),
    );
  }

  return results;
}

function evaluateEdgeStride(edge: DfdEdge, nodesById: Map<string, DfdNode>): ThreatScenario[] {
  if (!edge.crossesBoundary) return [];
  const srcName = nodesById.get(edge.source)?.label ?? edge.source;
  const tgtName = nodesById.get(edge.target)?.label ?? edge.target;
  const results: ThreatScenario[] = [];

  if (!edge.authentication.trim()) {
    results.push(
      makeThreat({
        dedupeKey: `BOUNDARY-AUTH:${edge.id}`,
        title: `Unauthenticated trust-boundary crossing (${srcName} -> ${tgtName})`,
        method: 'STRIDE',
        ruleId: 'STRIDE-E-FLOW-01',
        actor: 'Network or adjacent-zone attacker',
        precondition: `Flow "${edge.label || edge.id}" crosses a trust boundary without stated authentication`,
        action: 'Invokes the target interface across the trust boundary without verified caller identity',
        target: `${srcName} -> ${tgtName}`,
        impact: 'Elevation of privilege across trust zones',
        severity: 'critical',
        likelihood: 4,
        impactScore: 5,
        linkedEdgeIds: [edge.id],
        linkedNodeIds: [edge.source, edge.target],
        references: [{ catalogue: 'OWASP Top 10:2025', year: 2025, id: 'A01:2025', verified: true }],
      }),
    );
  }

  if (!edge.encryption.trim() || /^none$/i.test(edge.encryption.trim())) {
    results.push(
      makeThreat({
        dedupeKey: `BOUNDARY-ENC:${edge.id}`,
        title: `Cleartext trust-boundary crossing (${srcName} -> ${tgtName})`,
        method: 'STRIDE',
        ruleId: 'STRIDE-I-FLOW-02',
        actor: 'Passive or active network interceptor',
        precondition: `Flow "${edge.label || edge.id}" crosses a trust boundary without transport encryption`,
        action: 'Sniffs or tampers with data in transit across the boundary',
        target: `${srcName} -> ${tgtName}`,
        impact: 'Disclosure or tampering of sensitive data in transit',
        severity: 'high',
        likelihood: 4,
        impactScore: 4,
        linkedEdgeIds: [edge.id],
        linkedNodeIds: [edge.source, edge.target],
        references: [{ catalogue: 'ISO/IEC 27001:2022', year: 2022, id: 'A.8.24', verified: true }],
      }),
    );
  }

  return results;
}

function evaluateMaestro(node: DfdNode): ThreatScenario[] {
  const results: ThreatScenario[] = [];
  if (node.kind === 'llm') {
    results.push(
      makeThreat({
        dedupeKey: `AI-PROMPT-INJ:${node.id}`,
        title: `Direct or indirect prompt injection against ${node.label}`,
        method: 'MAESTRO',
        ruleId: 'MAESTRO-L3-01',
        actor: 'Malicious user or poisoned retrieval source',
        precondition: `Untrusted text enters ${node.label} context window without structural isolation`,
        action: 'Overrides system instructions or extracts sensitive context',
        target: node.label,
        impact: 'Instruction hijack, data exfiltration, or downstream tool misuse',
        severity: 'critical',
        likelihood: 4,
        impactScore: 5,
        linkedNodeIds: [node.id],
        references: [{ catalogue: 'OWASP LLM Top 10', year: 2025, id: 'LLM01:2025', verified: true }],
      }),
    );
  }

  if (node.kind === 'agent' || node.kind === 'tool' || node.kind === 'mcp_server') {
    results.push(
      makeThreat({
        dedupeKey: `AI-TOOL-ABUSE:${node.id}`,
        title: `Excessive agency or tool misuse via ${node.label}`,
        method: 'MAESTRO',
        ruleId: 'MAESTRO-CROSS-02',
        actor: 'Hijacked agent or untrusted prompt',
        precondition: `${node.label} executes privileged tool/MCP actions without human approval or least-privilege scoping`,
        action: 'Invokes destructive or exfiltrating tool calls across agentic layers',
        target: node.label,
        impact: 'Unauthorised state mutation or lateral movement',
        severity: 'critical',
        likelihood: 4,
        impactScore: 5,
        linkedNodeIds: [node.id],
        references: [
          { catalogue: 'OWASP LLM Top 10', year: 2025, id: 'LLM06:2025', verified: true },
          { catalogue: 'OWASP Agentic Top 10', year: 2026, id: 'ASI02', verified: false },
        ],
      }),
    );
  }

  if (node.kind === 'memory' || node.kind === 'vector_store') {
    results.push(
      makeThreat({
        dedupeKey: `DISCLOSURE:${node.id}`,
        title: `Cross-tenant leakage or poisoning in AI store ${node.label}`,
        method: 'MAESTRO',
        ruleId: 'MAESTRO-L4-03',
        actor: 'Adversarial contributor or cross-tenant user',
        precondition: `Embeddings or memory entries in ${node.label} lack provenance and tenant isolation`,
        action: 'Injects poisoned context or retrieves another tenant’s embeddings',
        target: node.label,
        impact: 'Persistent agent goal hijack or sensitive information disclosure',
        severity: 'high',
        likelihood: 3,
        impactScore: 5,
        linkedNodeIds: [node.id],
        references: [{ catalogue: 'OWASP LLM Top 10', year: 2025, id: 'LLM08:2025', verified: true }],
      }),
    );
  }

  return results;
}

function evaluateLinddun(node: DfdNode): ThreatScenario[] {
  if (
    node.kind !== 'datastore' &&
    node.kind !== 'external_entity' &&
    node.properties.dataClassification !== 'restricted' &&
    node.properties.dataClassification !== 'confidential'
  ) {
    return [];
  }
  return [
    makeThreat({
      dedupeKey: `PRIVACY:${node.id}`,
      title: `Personal data over-collection or linkability in ${node.label}`,
      method: 'LINDDUN',
      ruleId: 'LINDDUN-LD-01',
      actor: 'Internal analyst or external data aggregator',
      precondition: `${node.label} processes or stores personal/confidential attributes without minimisation or pseudonymisation`,
      action: 'Links records across datasets or discloses personal data beyond stated purpose',
      target: node.label,
      impact: 'Regulatory non-compliance (PDPA) and individual privacy harm',
      severity: 'medium',
      likelihood: 3,
      impactScore: 4,
      linkedNodeIds: [node.id],
      references: [{ catalogue: 'Singapore Pack', id: 'PDPA-Protection', verified: false }],
    }),
  ];
}

function evaluatePasta(model: ThreatModel): ThreatScenario[] {
  const highAssets = model.scope.assets.filter(
    (a) => a.criticality === 'critical' || a.criticality === 'high',
  );
  return highAssets.map((asset) =>
    makeThreat({
      dedupeKey: `PASTA-ASSET:${asset.id}`,
      title: `Business-impact compromise of critical asset "${asset.name}"`,
      method: 'PASTA',
      ruleId: 'PASTA-S6-01',
      actor: 'Motivated external or insider adversary',
      precondition: `High-value asset "${asset.name}" (${asset.classification}) is exposed to multi-step attack paths`,
      action: 'Chains reconnaissance and privilege escalation to compromise asset confidentiality or availability',
      target: asset.name,
      impact: 'Direct business disruption, regulatory penalty, or reputational damage',
      severity: asset.criticality === 'critical' ? 'critical' : 'high',
      likelihood: 3,
      impactScore: asset.criticality === 'critical' ? 5 : 4,
      linkedAssetIds: [asset.id],
      references: [{ catalogue: 'OWASP Top 10:2025', year: 2025, id: 'A01:2025', verified: true }],
    }),
  );
}

export function runDeterministicRulesEngine(model: ThreatModel): RulesEngineResult {
  const selected = new Set<MethodId>(model.scope.selectedMethods);
  const candidates: ThreatScenario[] = [];

  for (const diagram of model.diagrams) {
    const nodesById = new Map(diagram.nodes.map((n) => [n.id, n]));
    const checkedEdges = computeBoundaryCrossings(diagram.nodes, diagram.edges);

    for (const node of diagram.nodes) {
      if (selected.has('STRIDE')) {
        candidates.push(...evaluateNodeStride(node));
      }
      if (selected.has('MAESTRO')) {
        candidates.push(...evaluateMaestro(node));
      }
      if (selected.has('LINDDUN')) {
        candidates.push(...evaluateLinddun(node));
      }
    }

    if (selected.has('STRIDE')) {
      for (const edge of checkedEdges) {
        candidates.push(...evaluateEdgeStride(edge, nodesById));
      }
    }
  }

  if (selected.has('PASTA')) {
    candidates.push(...evaluatePasta(model));
  }

  const existingByKey = new Map<string, ThreatScenario>();
  for (const t of model.threats) {
    if (t.dedupeKey) {
      existingByKey.set(t.dedupeKey, t);
    }
  }

  let addedCount = 0;
  let deduplicatedCount = 0;
  const merged = [...model.threats];

  for (const cand of candidates) {
    const key = cand.dedupeKey ?? cand.id;
    const existing = existingByKey.get(key);
    if (existing) {
      deduplicatedCount += 1;
      if (!existing.contributingMethods.includes(cand.method)) {
        existing.contributingMethods.push(cand.method);
      }
      for (const ref of cand.references) {
        if (!existing.references.some((r) => r.id === ref.id && r.year === ref.year)) {
          existing.references.push(ref);
        }
      }
      continue;
    }
    existingByKey.set(key, cand);
    merged.push(cand);
    addedCount += 1;
  }

  return {
    threats: merged,
    addedCount,
    deduplicatedCount,
  };
}

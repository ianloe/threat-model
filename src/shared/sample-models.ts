import { createEmptyThreatModel, type ThreatModel } from './model-schema';

function buildCompleteSample(input: {
  id: string;
  slug: string;
  title: string;
  authorName: string;
  reviewerName: string;
  packVersions: Record<string, string>;
  objectives: string[];
  assumptions: string[];
  outOfScope: string[];
  arch: ThreatModel['scope']['architectureTypes'];
  methods: ThreatModel['scope']['selectedMethods'];
  nodes: ThreatModel['diagrams'][0]['nodes'];
  edges: ThreatModel['diagrams'][0]['edges'];
  threats: ThreatModel['threats'];
  controls: ThreatModel['controls'];
}): ThreatModel {
  const base = createEmptyThreatModel({
    id: input.id,
    slug: input.slug,
    title: input.title,
    authorName: input.authorName,
    packVersions: input.packVersions,
  });
  base.metadata.reviewerName = input.reviewerName;
  base.metadata.status = 'approved';
  base.scope.businessObjectives = input.objectives;
  base.scope.assets = [
    {
      id: `${input.id}-asset-1`,
      name: `${input.title} Primary Data Store`,
      classification: 'restricted',
      criticality: 'critical',
      description: 'Core sensitive state',
    },
  ];
  base.scope.actors = ['Authenticated User', 'External Attacker'];
  base.scope.assumptions = input.assumptions;
  base.scope.outOfScope = input.outOfScope;
  base.scope.architectureTypes = input.arch;
  base.scope.selectedMethods = input.methods;
  base.diagrams[0] = {
    id: 'diagram-context',
    name: 'Level 0: Context Diagram',
    level: 'context',
    nodes: input.nodes,
    edges: input.edges,
  };
  base.threats = input.threats;
  base.controls = input.controls;
  return base;
}

export function getWorkedSampleModels(packVersions: Record<string, string>): ThreatModel[] {
  const selfModel = buildCompleteSample({
    id: 'sample-self-threat-model',
    slug: 'threat-modelling-studio-self',
    title: 'Threat Modelling Studio (Self Threat Model)',
    authorName: 'Ian Loe',
    reviewerName: 'Security Reviewer',
    packVersions,
    objectives: ['Provide a secure single-Worker threat modelling studio on Cloudflare Workers'],
    assumptions: [
      'Shared access passphrase has no cryptographic per-user non-repudiation; author/reviewer are self-declared.',
      'Cloudflare Workers Web Crypto caps PBKDF2 at 100,000 iterations; compensated by >= 16-char passphrase and lockout.',
    ],
    outOfScope: ['Individual user account SSO or multi-tenant RBAC'],
    arch: ['web', 'api', 'cloud', 'ml'],
    methods: ['STRIDE', 'MAESTRO', 'ABUSE_CASE'],
    nodes: [
      {
        id: 'tb-edge',
        kind: 'trust_boundary',
        label: 'Cloudflare Worker Edge',
        description: '',
        position: { x: 240, y: 40 },
        size: { width: 460, height: 240 },
        properties: { authentication: '', encryption: '', dataClassification: 'internal' },
      },
      {
        id: 'n-user',
        kind: 'external_entity',
        label: 'Team Member Browser',
        description: '',
        position: { x: 40, y: 120 },
        properties: { authentication: 'Passphrase + Turnstile', encryption: 'TLS 1.3', dataClassification: 'internal' },
      },
      {
        id: 'n-worker',
        kind: 'process',
        label: 'Hono API Worker',
        description: '',
        parentId: 'tb-edge',
        position: { x: 40, y: 90 },
        properties: { authentication: 'HMAC Session Cookie', encryption: 'TLS 1.3', dataClassification: 'confidential' },
      },
      {
        id: 'n-d1',
        kind: 'datastore',
        label: 'Cloudflare D1',
        description: '',
        parentId: 'tb-edge',
        position: { x: 250, y: 90 },
        properties: { authentication: 'Worker Binding', encryption: 'At rest', dataClassification: 'restricted' },
      },
    ],
    edges: [
      {
        id: 'e-browser-worker',
        source: 'n-user',
        target: 'n-worker',
        label: 'Authenticated API',
        protocol: 'HTTPS',
        dataClassification: 'confidential',
        authentication: 'HttpOnly SameSite=Strict Cookie',
        encryption: 'TLS 1.3',
        crossesBoundary: true,
      },
    ],
    threats: [
      {
        id: 'thr-self-1',
        title: 'Shared passphrase brute-force or AI prompt injection',
        method: 'STRIDE',
        contributingMethods: ['STRIDE', 'MAESTRO', 'ABUSE_CASE'],
        ruleId: 'STRIDE-S-01',
        references: [{ catalogue: 'OWASP Top 10:2025', year: 2025, id: 'A07:2025', verified: true }],
        scenario: {
          actor: 'Unauthenticated attacker',
          precondition: 'Shared passphrase is weak or exposed',
          action: 'Attempts brute-force login or reuses leaked passphrase',
          target: 'Hono API Worker',
          impact: 'Full access to stored threat models',
        },
        linkedNodeIds: ['n-user', 'n-worker', 'n-d1'],
        linkedEdgeIds: ['e-browser-worker'],
        linkedAssetIds: [],
        severity: 'high',
        inherentRisk: { likelihood: 3, impact: 5, level: 'high' },
        residualRisk: { likelihood: 2, impact: 4, level: 'medium' },
        targetRisk: { likelihood: 1, impact: 3, level: 'low' },
        treatment: { decision: 'mitigate' },
        status: 'verified',
      },
    ],
    controls: [
      {
        id: 'ctrl-self-1',
        threatIds: ['thr-self-1'],
        title: 'PBKDF2-SHA256 (100k) + Turnstile + D1 Lockout + Signed SameSite=Strict Cookie',
        description: 'Enforces >= 16-char passphrase, 5-attempt lockout, and fail-closed Turnstile.',
        owner: 'Ian Loe, Tactics Solutions',
        dueDate: '2026-12-31',
        status: 'verified',
        requirementRef: 'A07:2025',
        verificationTest: 'Vitest Workers pool proves 401 without session and 403 on bad Turnstile',
        evidenceRef: 'tests/auth-and-packs.test.ts',
      },
    ],
  });

  const webApiSample = buildCompleteSample({
    id: 'sample-web-api',
    slug: 'sample-web-payments-api',
    title: 'Sample: Web & Payments API',
    authorName: 'Ian Loe',
    reviewerName: 'Lead Architect',
    packVersions,
    objectives: ['Process checkout orders and webhooks securely'],
    assumptions: ['Payment card PANs are tokenised by external PSP'],
    outOfScope: ['Cardholder environment (PCI-DSS handled by PSP)'],
    arch: ['web', 'api', 'cloud'],
    methods: ['STRIDE', 'PASTA', 'ABUSE_CASE'],
    nodes: [
      {
        id: 'tb-api',
        kind: 'trust_boundary',
        label: 'Private API VPC',
        description: '',
        position: { x: 240, y: 40 },
        size: { width: 320, height: 200 },
        properties: { authentication: '', encryption: '', dataClassification: 'internal' },
      },
      {
        id: 'n-spa',
        kind: 'external_entity',
        label: 'Customer Web SPA',
        description: '',
        position: { x: 40, y: 100 },
        properties: { authentication: 'OAuth2 PKCE', encryption: 'TLS 1.3', dataClassification: 'public' },
      },
      {
        id: 'n-orders',
        kind: 'process',
        label: 'Orders API',
        description: '',
        parentId: 'tb-api',
        position: { x: 60, y: 70 },
        properties: { authentication: 'JWT', encryption: 'TLS 1.3', dataClassification: 'confidential' },
      },
    ],
    edges: [
      {
        id: 'e-order',
        source: 'n-spa',
        target: 'n-orders',
        label: 'Create Order',
        protocol: 'HTTPS',
        dataClassification: 'confidential',
        authentication: 'OAuth2 Bearer',
        encryption: 'TLS 1.3',
        crossesBoundary: true,
      },
    ],
    threats: [
      {
        id: 'thr-web-1',
        title: 'Price tampering or negative quantity abuse on order creation',
        method: 'ABUSE_CASE',
        contributingMethods: ['STRIDE', 'PASTA', 'ABUSE_CASE'],
        ruleId: 'ABUSE-PRICE-01',
        references: [{ catalogue: 'OWASP Top 10:2025', year: 2025, id: 'A01:2025', verified: true }],
        scenario: {
          actor: 'Malicious shopper',
          precondition: 'Client submits item price or negative quantity',
          action: 'Modifies request payload to pay $0.01 for high-value order',
          target: 'Orders API',
          impact: 'Direct financial loss',
        },
        linkedNodeIds: ['n-spa', 'n-orders'],
        linkedEdgeIds: ['e-order'],
        linkedAssetIds: [],
        severity: 'high',
        treatment: { decision: 'mitigate' },
        status: 'verified',
      },
    ],
    controls: [
      {
        id: 'ctrl-web-1',
        threatIds: ['thr-web-1'],
        title: 'Server-side authoritative catalogue price lookup & positive integer Zod check',
        description: '',
        owner: 'Payments Team',
        dueDate: '2026-12-31',
        status: 'verified',
        requirementRef: 'A01:2025',
        verificationTest: 'Integration test rejects negative quantities and client-supplied prices',
        evidenceRef: 'orders.test.ts',
      },
    ],
  });

  const ragSample = buildCompleteSample({
    id: 'sample-rag-chatbot',
    slug: 'sample-rag-chatbot',
    title: 'Sample: Enterprise RAG Chatbot',
    authorName: 'Ian Loe',
    reviewerName: 'AI Security Lead',
    packVersions,
    objectives: ['Answer employee policy queries using internal documents'],
    assumptions: ['Documents are ingested from SharePoint with tenant ACL metadata'],
    outOfScope: ['Public unauthenticated internet access'],
    arch: ['web', 'api', 'ml'],
    methods: ['STRIDE', 'MAESTRO', 'LINDDUN', 'ABUSE_CASE'],
    nodes: [
      {
        id: 'tb-rag',
        kind: 'trust_boundary',
        label: 'AI Inference Zone',
        description: '',
        position: { x: 240, y: 40 },
        size: { width: 420, height: 220 },
        properties: { authentication: '', encryption: '', dataClassification: 'confidential' },
      },
      {
        id: 'n-emp',
        kind: 'external_entity',
        label: 'Employee',
        description: '',
        position: { x: 40, y: 110 },
        properties: { authentication: 'OIDC', encryption: 'TLS 1.3', dataClassification: 'internal' },
      },
      {
        id: 'n-llm',
        kind: 'llm',
        label: 'RAG LLM',
        description: '',
        parentId: 'tb-rag',
        position: { x: 40, y: 80 },
        properties: { authentication: 'Service Token', encryption: 'TLS 1.3', dataClassification: 'confidential' },
      },
      {
        id: 'n-vec',
        kind: 'vector_store',
        label: 'Enterprise Vector Store',
        description: '',
        parentId: 'tb-rag',
        position: { x: 230, y: 80 },
        properties: { authentication: 'ACL Filter', encryption: 'AES-256', dataClassification: 'restricted' },
      },
    ],
    edges: [
      {
        id: 'e-rag-q',
        source: 'n-emp',
        target: 'n-llm',
        label: 'Query',
        protocol: 'HTTPS',
        dataClassification: 'confidential',
        authentication: 'OIDC JWT',
        encryption: 'TLS 1.3',
        crossesBoundary: true,
      },
    ],
    threats: [
      {
        id: 'thr-rag-1',
        title: 'Indirect prompt injection & cross-department ACL bypass in Vector Store',
        method: 'MAESTRO',
        contributingMethods: ['STRIDE', 'MAESTRO', 'LINDDUN', 'ABUSE_CASE'],
        ruleId: 'MAESTRO-L3-01',
        references: [{ catalogue: 'OWASP LLM Top 10', year: 2025, id: 'LLM01:2025', verified: true }],
        scenario: {
          actor: 'Malicious internal user',
          precondition: 'Vector search does not filter by caller department ACL',
          action: 'Queries restricted HR/M&A chunks or triggers injected document instructions',
          target: 'RAG LLM & Vector Store',
          impact: 'Confidential HR/M&A data disclosure',
        },
        linkedNodeIds: ['n-emp', 'n-llm', 'n-vec'],
        linkedEdgeIds: ['e-rag-q'],
        linkedAssetIds: [],
        severity: 'critical',
        treatment: { decision: 'mitigate' },
        status: 'verified',
      },
    ],
    controls: [
      {
        id: 'ctrl-rag-1',
        threatIds: ['thr-rag-1'],
        title: 'Pre-retrieval metadata ACL filtering + output PII redaction',
        description: '',
        owner: 'AI Platform Team',
        dueDate: '2026-12-31',
        status: 'verified',
        requirementRef: 'LLM01:2025',
        verificationTest: 'ACL isolation test confirms zero cross-department chunk retrieval',
        evidenceRef: 'rag-acl.test.ts',
      },
    ],
  });

  const agenticSample = buildCompleteSample({
    id: 'sample-multi-agent',
    slug: 'sample-multi-agent-mcp',
    title: 'Sample: Multi-Agent System with MCP Tools',
    authorName: 'Ian Loe',
    reviewerName: 'Principal AI Architect',
    packVersions,
    objectives: ['Automate incident triage with bounded MCP tool execution'],
    assumptions: ['Destructive tool actions require human-in-the-loop approval'],
    outOfScope: ['Autonomous production firewall changes without approval'],
    arch: ['api', 'cloud', 'agentic'],
    methods: ['STRIDE', 'MAESTRO', 'ABUSE_CASE'],
    nodes: [
      {
        id: 'tb-agent',
        kind: 'trust_boundary',
        label: 'Agent Sandbox',
        description: '',
        position: { x: 220, y: 40 },
        size: { width: 440, height: 220 },
        properties: { authentication: '', encryption: '', dataClassification: 'confidential' },
      },
      {
        id: 'n-ops',
        kind: 'external_entity',
        label: 'SOC Analyst',
        description: '',
        position: { x: 30, y: 110 },
        properties: { authentication: 'SSO MFA', encryption: 'TLS 1.3', dataClassification: 'internal' },
      },
      {
        id: 'n-orch',
        kind: 'agent',
        label: 'Triage Orchestrator Agent',
        description: '',
        parentId: 'tb-agent',
        position: { x: 30, y: 80 },
        properties: { authentication: 'Scoped Token', encryption: 'TLS 1.3', dataClassification: 'confidential' },
      },
      {
        id: 'n-mcp',
        kind: 'mcp_server',
        label: 'Ticketing MCP Server',
        description: '',
        parentId: 'tb-agent',
        position: { x: 240, y: 80 },
        properties: { authentication: 'mTLS + OAuth', encryption: 'TLS 1.3', dataClassification: 'confidential' },
      },
    ],
    edges: [
      {
        id: 'e-ops-orch',
        source: 'n-ops',
        target: 'n-orch',
        label: 'Triage Request',
        protocol: 'HTTPS',
        dataClassification: 'confidential',
        authentication: 'SSO JWT',
        encryption: 'TLS 1.3',
        crossesBoundary: true,
      },
    ],
    threats: [
      {
        id: 'thr-ag-1',
        title: 'Tool misuse / confused deputy via poisoned ticket content',
        method: 'MAESTRO',
        contributingMethods: ['STRIDE', 'MAESTRO', 'ABUSE_CASE'],
        ruleId: 'MAESTRO-CROSS-02',
        references: [{ catalogue: 'OWASP LLM Top 10', year: 2025, id: 'LLM06:2025', verified: true }],
        scenario: {
          actor: 'External attacker submitting support ticket',
          precondition: 'Orchestrator executes MCP write tools without approval gate',
          action: 'Embeds instructions in ticket body to close alerts or exfiltrate secrets',
          target: 'Triage Orchestrator Agent & Ticketing MCP Server',
          impact: 'Alert suppression or credential exposure',
        },
        linkedNodeIds: ['n-ops', 'n-orch', 'n-mcp'],
        linkedEdgeIds: ['e-ops-orch'],
        linkedAssetIds: [],
        severity: 'critical',
        treatment: { decision: 'mitigate' },
        status: 'verified',
      },
    ],
    controls: [
      {
        id: 'ctrl-ag-1',
        threatIds: ['thr-ag-1'],
        title: 'Read-only MCP tool default + mandatory human approval for write tools',
        description: '',
        owner: 'SecOps Engineering',
        dueDate: '2026-12-31',
        status: 'verified',
        requirementRef: 'LLM06:2025',
        verificationTest: 'E2E test verifies write tool invocation is blocked without human token',
        evidenceRef: 'mcp-gate.test.ts',
      },
    ],
  });

  return [selfModel, webApiSample, ragSample, agenticSample];
}

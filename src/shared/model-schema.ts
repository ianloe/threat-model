import { z } from 'zod';

export const ArchitectureTypeSchema = z.enum([
  'web',
  'api',
  'cloud',
  'mobile',
  'ot_iot',
  'ml',
  'agentic',
]);

export const MethodIdSchema = z.enum([
  'STRIDE',
  'PASTA',
  'LINDDUN',
  'ATTACK_TREE',
  'MAESTRO',
  'ABUSE_CASE',
  'DREAD',
]);

export const NodeKindSchema = z.enum([
  'process',
  'datastore',
  'external_entity',
  'trust_boundary',
  'zone',
  'cloud_service',
  'identity',
  'llm',
  'agent',
  'tool',
  'mcp_server',
  'memory',
  'vector_store',
]);

export const AssetSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1).max(200),
  classification: z.enum(['public', 'internal', 'confidential', 'restricted']),
  criticality: z.enum(['low', 'medium', 'high', 'critical']),
  description: z.string().max(1000).default(''),
});

export const ScopeSchema = z.object({
  businessObjectives: z.array(z.string().min(1).max(500)).default([]),
  assets: z.array(AssetSchema).default([]),
  actors: z.array(z.string().min(1).max(200)).default([]),
  assumptions: z.array(z.string().min(1).max(500)).default([]),
  outOfScope: z.array(z.string().min(1).max(500)).default([]),
  complianceObligations: z.array(z.string().min(1).max(200)).default([]),
  architectureTypes: z.array(ArchitectureTypeSchema).default(['web', 'api']),
  selectedMethods: z.array(MethodIdSchema).default(['STRIDE']),
  methodRationale: z.string().max(2000).default(''),
  dreadEnabled: z.boolean().default(false),
});

export const DfdNodeSchema = z.object({
  id: z.string().min(1),
  kind: NodeKindSchema,
  label: z.string().min(1).max(200),
  description: z.string().max(1000).default(''),
  parentId: z.string().optional(),
  position: z.object({ x: z.number(), y: z.number() }),
  size: z
    .object({
      width: z.number().min(40).max(4000),
      height: z.number().min(40).max(4000),
    })
    .optional(),
  properties: z
    .object({
      authentication: z.string().max(200).default(''),
      encryption: z.string().max(200).default(''),
      dataClassification: z.string().max(100).default('internal'),
      notApplicableReason: z.string().max(500).optional(),
    })
    .default({
      authentication: '',
      encryption: '',
      dataClassification: 'internal',
    }),
});

export const DfdEdgeSchema = z.object({
  id: z.string().min(1),
  source: z.string().min(1),
  target: z.string().min(1),
  label: z.string().max(200).default(''),
  description: z.string().max(1000).optional(),
  protocol: z.string().max(100).default('HTTPS'),
  dataClassification: z.string().max(100).default('internal'),
  authentication: z.string().max(200).default(''),
  encryption: z.string().max(200).default('TLS 1.3'),
  crossesBoundary: z.boolean().default(false),
  notApplicableReason: z.string().max(500).optional(),
});

export const DiagramSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1).max(200),
  level: z.enum(['context', 'container', 'component', 'attack_tree']).default('context'),
  parentDiagramId: z.string().optional(),
  parentNodeId: z.string().optional(),
  nodes: z.array(DfdNodeSchema).max(600).default([]),
  edges: z.array(DfdEdgeSchema).max(1200).default([]),
});

export const FairRangeSchema = z.object({
  currency: z.enum(['SGD', 'USD']),
  min: z.number().nonnegative(),
  likely: z.number().nonnegative(),
  max: z.number().nonnegative(),
});

export const RiskRatingSchema = z.object({
  likelihood: z.number().int().min(1).max(5).default(3),
  impact: z.number().int().min(1).max(5).default(3),
  level: z.enum(['low', 'medium', 'high', 'critical']).default('medium'),
  fairRange: FairRangeSchema.optional(),
});

export const KnownVulnerabilitySchema = z.object({
  cveId: z.string().regex(/^CVE-\d{4}-\d{4,}$/, 'Must be a valid CVE identifier'),
  cvss4: z.number().min(0).max(10).optional(),
  epss: z.number().min(0).max(1).optional(),
  cisaKev: z.boolean().default(false),
});

export const DreadScoreSchema = z.object({
  damage: z.number().int().min(0).max(10),
  reproducibility: z.number().int().min(0).max(10),
  exploitability: z.number().int().min(0).max(10),
  affectedUsers: z.number().int().min(0).max(10),
  discoverability: z.number().int().min(0).max(10),
  subjective: z.literal(true),
});

export const TreatmentDecisionSchema = z.enum(['mitigate', 'avoid', 'transfer', 'accept']);

export const ControlSchema = z.object({
  id: z.string().min(1),
  threatIds: z.array(z.string()).default([]),
  title: z.string().min(1).max(200),
  description: z.string().max(1000).default(''),
  owner: z.string().max(120).default(''),
  dueDate: z.string().max(40).default(''),
  status: z.enum(['planned', 'in_progress', 'implemented', 'verified']).default('planned'),
  requirementRef: z.string().max(200).default(''),
  verificationTest: z.string().max(500).default(''),
  evidenceRef: z.string().max(500).default(''),
});

export const ThreatScenarioSchema = z.object({
  id: z.string().min(1),
  title: z.string().min(1).max(300),
  method: MethodIdSchema,
  contributingMethods: z.array(MethodIdSchema).default([]),
  ruleId: z.string().max(100).default('MANUAL'),
  dedupeKey: z.string().max(200).optional(),
  references: z
    .array(
      z.object({
        catalogue: z.string(),
        year: z.number().int().optional(),
        id: z.string(),
        verified: z.boolean().default(true),
      }),
    )
    .default([]),
  scenario: z.object({
    actor: z.string().default(''),
    precondition: z.string().default(''),
    action: z.string().default(''),
    target: z.string().default(''),
    impact: z.string().default(''),
  }),
  linkedNodeIds: z.array(z.string()).default([]),
  linkedEdgeIds: z.array(z.string()).default([]),
  linkedAssetIds: z.array(z.string()).default([]),
  severity: z.enum(['low', 'medium', 'high', 'critical']).default('medium'),
  inherentRisk: RiskRatingSchema.optional(),
  residualRisk: RiskRatingSchema.optional(),
  targetRisk: RiskRatingSchema.optional(),
  knownVulnerability: KnownVulnerabilitySchema.optional(),
  dread: DreadScoreSchema.optional(),
  treatment: z
    .object({
      decision: TreatmentDecisionSchema.default('mitigate'),
      acceptance: z
        .object({
          approverName: z.string().min(1),
          rationale: z.string().min(1),
          expiresAt: z.string().min(1),
        })
        .optional(),
    })
    .default({ decision: 'mitigate' }),
  notApplicableReason: z.string().max(500).optional(),
  needsReview: z.boolean().optional(),
  reviewNote: z.string().max(300).optional(),
  status: z
    .enum(['open', 'in_progress', 'verified', 'accepted', 'not_applicable'])
    .default('open'),
});

export const ThreatModelSchema = z.object({
  schemaVersion: z.literal('1.0.0'),
  attribution: z.literal('Created by Ian Loe, Tactics Solutions'),
  metadata: z.object({
    id: z.string().min(1),
    slug: z.string().min(1),
    title: z.string().min(1).max(200),
    status: z.enum(['draft', 'in_review', 'approved', 'archived']).default('draft'),
    authorName: z.string().min(1).max(120),
    reviewerName: z.string().max(120).optional(),
    createdAt: z.string(),
    updatedAt: z.string(),
    packVersions: z.record(z.string(), z.string()).default({}),
  }),
  scope: ScopeSchema,
  diagrams: z.array(DiagramSchema).min(1),
  threats: z.array(ThreatScenarioSchema).default([]),
  controls: z.array(ControlSchema).default([]),
  aiAnalyses: z.array(z.record(z.string(), z.unknown())).default([]),
  auditHistory: z
    .array(
      z.object({
        timestamp: z.string(),
        actor: z.string(),
        event: z.string(),
        detail: z.string().default(''),
      }),
    )
    .default([]),
});

export type ArchitectureType = z.infer<typeof ArchitectureTypeSchema>;
export type MethodId = z.infer<typeof MethodIdSchema>;
export type NodeKind = z.infer<typeof NodeKindSchema>;
export type DfdNode = z.infer<typeof DfdNodeSchema>;
export type DfdEdge = z.infer<typeof DfdEdgeSchema>;
export type Diagram = z.infer<typeof DiagramSchema>;
export type ThreatScenario = z.infer<typeof ThreatScenarioSchema>;
export type ControlItem = z.infer<typeof ControlSchema>;
export type RiskRating = z.infer<typeof RiskRatingSchema>;
export type ThreatModel = z.infer<typeof ThreatModelSchema>;
export type Scope = z.infer<typeof ScopeSchema>;

export interface MethodRecommendation {
  recommended: MethodId[];
  reasons: Array<{ method: MethodId; reason: string }>;
}

export function recommendMethods(scope: Pick<Scope, 'architectureTypes' | 'complianceObligations' | 'assets'>): MethodRecommendation {
  const recommended = new Set<MethodId>(['STRIDE', 'ABUSE_CASE']);
  const reasons: Array<{ method: MethodId; reason: string }> = [
    {
      method: 'STRIDE',
      reason: 'Default technical baseline for assessing elements and boundary-crossing data flows.',
    },
    {
      method: 'ABUSE_CASE',
      reason: 'Ensures business-logic and domain-specific misuse scenarios are captured beyond generic catalogues.',
    },
  ];

  const arch = new Set(scope.architectureTypes);
  if (arch.has('agentic') || arch.has('ml')) {
    recommended.add('MAESTRO');
    reasons.push({
      method: 'MAESTRO',
      reason: 'Recommended because ML or agentic AI components require seven-layer and cross-layer AI threat analysis.',
    });
  }

  const hasPrivacyCompliance = scope.complianceObligations.some((c) =>
    /pdpa|gdpr|privacy/i.test(c),
  );
  const hasRestrictedData = scope.assets.some(
    (a) => a.classification === 'restricted' || a.classification === 'confidential',
  );
  if (hasPrivacyCompliance || hasRestrictedData) {
    recommended.add('LINDDUN');
    reasons.push({
      method: 'LINDDUN',
      reason: 'Recommended for personal, confidential, or regulated data (such as PDPA obligations).',
    });
  }

  if (arch.has('cloud') || arch.has('web') || arch.has('api') || arch.has('ot_iot')) {
    recommended.add('PASTA');
    reasons.push({
      method: 'PASTA',
      reason: 'Recommended to align business objectives and risk impact with technical attack simulation.',
    });
  }

  if (scope.assets.some((a) => a.criticality === 'critical' || a.criticality === 'high')) {
    recommended.add('ATTACK_TREE');
    reasons.push({
      method: 'ATTACK_TREE',
      reason: 'Recommended to model chained adversary paths against high or critical assets.',
    });
  }

  return {
    recommended: Array.from(recommended),
    reasons,
  };
}

export function createEmptyThreatModel(input: {
  id: string;
  slug: string;
  title: string;
  authorName: string;
  packVersions: Record<string, string>;
}): ThreatModel {
  const now = new Date().toISOString();
  return {
    schemaVersion: '1.0.0',
    attribution: 'Created by Ian Loe, Tactics Solutions',
    metadata: {
      id: input.id,
      slug: input.slug,
      title: input.title,
      status: 'draft',
      authorName: input.authorName,
      createdAt: now,
      updatedAt: now,
      packVersions: input.packVersions,
    },
    scope: {
      businessObjectives: [],
      assets: [],
      actors: [],
      assumptions: [],
      outOfScope: [],
      complianceObligations: [],
      architectureTypes: ['web', 'api'],
      selectedMethods: ['STRIDE', 'ABUSE_CASE', 'PASTA'],
      methodRationale: '',
      dreadEnabled: false,
    },
    diagrams: [
      {
        id: 'diagram-context',
        name: 'Level 0: Context Diagram',
        level: 'context',
        nodes: [],
        edges: [],
      },
    ],
    threats: [],
    controls: [],
    aiAnalyses: [],
    auditHistory: [
      {
        timestamp: now,
        actor: input.authorName,
        event: 'model.create',
        detail: 'Initialised threat model',
      },
    ],
  };
}

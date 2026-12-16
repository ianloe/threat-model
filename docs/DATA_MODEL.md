# Data Model and Storage Architecture

Author: Created by Ian Loe, Tactics Solutions

## 1. Storage Strategy
- **Primary Store**: Cloudflare D1 (SQLite) managed via Drizzle ORM.
- **Overflow Store**: Cloudflare R2, used only when an exported artefact, imported bundle, or large diagram snapshot approaches D1's 2 MB row/statement limit.
- **Data Packs**: Versioned JSON files bundled or seeded into `data_packs` so every threat model pins exact pack versions for reproducibility.

## 2. D1 Relational Schema (Drizzle ORM)

### `models`
| Column | Type | Notes |
| :--- | :--- | :--- |
| `id` | `TEXT PK` | UUID v4 |
| `slug` | `TEXT UNIQUE` | URL-safe identifier |
| `title` | `TEXT NOT NULL` | Model title |
| `status` | `TEXT NOT NULL` | `draft`, `in_review`, `approved`, `archived` |
| `schema_version` | `TEXT NOT NULL` | Canonical JSON schema version (for example `1.0.0`) |
| `current_version_id` | `TEXT` | FK to `model_versions.id` |
| `author_name` | `TEXT NOT NULL` | Self-declared author |
| `reviewer_name` | `TEXT` | Self-declared reviewer (must differ from author for `approved`) |
| `quality_score` | `INTEGER NOT NULL` | Cached 0 to 100 score |
| `is_stale` | `INTEGER NOT NULL` | Boolean flag (0/1) when architecture changed post-review |
| `is_sample` | `INTEGER NOT NULL` | Boolean flag (0/1) for built-in worked samples |
| `created_at` | `TEXT NOT NULL` | ISO-8601 UTC timestamp |
| `updated_at` | `TEXT NOT NULL` | ISO-8601 UTC timestamp |

### `model_versions`
| Column | Type | Notes |
| :--- | :--- | :--- |
| `id` | `TEXT PK` | UUID v4 |
| `model_id` | `TEXT NOT NULL` | FK to `models.id` (cascade delete) |
| `version_number` | `INTEGER NOT NULL` | Monotonic integer (1, 2, 3...) |
| `content_json` | `TEXT` | Canonical Threat Model JSON (NULL if offloaded to R2) |
| `r2_key` | `TEXT` | R2 object key when `content_json` > 1.5 MB |
| `content_hash` | `TEXT NOT NULL` | SHA-256 hex digest of canonical JSON |
| `change_summary` | `TEXT NOT NULL` | Diff summary or save note |
| `created_by` | `TEXT NOT NULL` | Self-declared actor name |
| `created_at` | `TEXT NOT NULL` | ISO-8601 UTC timestamp |

### `data_packs`
| Column | Type | Notes |
| :--- | :--- | :--- |
| `id` | `TEXT PK` | Pack identifier (for example `owasp-top10-2025`) |
| `name` | `TEXT NOT NULL` | Human-readable pack name |
| `category` | `TEXT NOT NULL` | `methodology`, `catalogue`, `controls`, `singapore` |
| `version` | `TEXT NOT NULL` | Verified source version |
| `source_url` | `TEXT NOT NULL` | Canonical URL |
| `licence` | `TEXT NOT NULL` | Verified licence |
| `content_json` | `TEXT NOT NULL` | Pack entries JSON |
| `updated_at` | `TEXT NOT NULL` | ISO-8601 UTC timestamp |

### `ai_analyses`
| Column | Type | Notes |
| :--- | :--- | :--- |
| `id` | `TEXT PK` | UUID v4 |
| `model_id` | `TEXT NOT NULL` | FK to `models.id` |
| `model_version_id` | `TEXT NOT NULL` | FK to `model_versions.id` |
| `input_hash` | `TEXT NOT NULL` | SHA-256 of redacted prompt payload |
| `provider` | `TEXT NOT NULL` | `workers-ai`, `gemini`, `claude` |
| `ai_model` | `TEXT NOT NULL` | Exact model identifier used |
| `result_json` | `TEXT NOT NULL` | Zod-validated structured analysis + unknown-ID flags |
| `accepted_ids_json` | `TEXT NOT NULL` | JSON array of suggestion IDs accepted by a human |
| `is_stale` | `INTEGER NOT NULL` | 1 if `model_versions` advanced since analysis |
| `created_at` | `TEXT NOT NULL` | ISO-8601 UTC timestamp |

### `audit_logs`
| Column | Type | Notes |
| :--- | :--- | :--- |
| `id` | `TEXT PK` | UUID v4 |
| `model_id` | `TEXT` | Nullable for auth/system events |
| `event_type` | `TEXT NOT NULL` | `auth.login.ok`, `auth.login.fail`, `model.save`, `model.approve`, `ai.run`, `export.pdf`, etc. |
| `actor` | `TEXT NOT NULL` | Self-declared name or `system` |
| `details_json` | `TEXT NOT NULL` | Sanitised metadata (no secrets or PII) |
| `created_at` | `TEXT NOT NULL` | ISO-8601 UTC timestamp |

### `rate_limit_events`
| Column | Type | Notes |
| :--- | :--- | :--- |
| `key` | `TEXT PK` | Hashed IP + action bucket |
| `attempts` | `INTEGER NOT NULL` | Failed attempt counter |
| `locked_until` | `TEXT` | ISO-8601 UTC lockout expiry |
| `updated_at` | `TEXT NOT NULL` | ISO-8601 UTC timestamp |

---

## 3. Canonical Threat Model JSON Schema (`schemaVersion: "1.0.0"`)

Every JSON download/upload contains the complete, lossless model:
- `schemaVersion`: `"1.0.0"`
- `attribution`: `"Created by Ian Loe, Tactics Solutions"`
- `metadata`: `id`, `slug`, `title`, `status`, `authorName`, `reviewerName`, `createdAt`, `updatedAt`, `packVersions` (map of `packId -> version`)
- `scope`: `businessObjectives`, `assets[]` (`id`, `name`, `classification`, `criticality`), `actors[]`, `assumptions[]`, `outOfScope[]`, `complianceObligations[]`, `architectureTypes[]`, `selectedMethods[]`, `methodRationale`, `dreadEnabled` (marked subjective)
- `diagrams[]`:
  - `id`, `name`, `parentDiagramId`, `parentNodeId` (for multi-level drill-down)
  - `nodes[]`: `id`, `kind` (`process`, `datastore`, `external_entity`, `trust_boundary`, `zone`, `cloud_service`, `identity`, `llm`, `agent`, `tool`, `mcp_server`, `memory`, `vector_store`), `label`, `parentId`, `position` (`x`, `y`), `size` (`width`, `height`), `properties` (auth, encryption, classification, notApplicableReason)
  - `edges[]`: `id`, `source`, `target`, `label`, `protocol`, `dataClassification`, `authentication`, `encryption`, `crossesBoundary`, `notApplicableReason`, `waypoints`
  - `lintFindings[]`: deterministic diagram lint results
- `threats[]`:
  - `id`, `title`, `method`, `ruleId`, `references[]` (`catalogue`, `year`, `id`, `verified`)
  - `scenario`: `actor`, `precondition`, `action`, `target`, `impact`
  - `linkedNodeIds[]`, `linkedEdgeIds[]`, `linkedAssetIds[]`
  - `inherentRisk`: `likelihood`, `impact`, `score`, `fairRange` (optional `{ currency: "SGD"|"USD", min, likely, max }`)
  - `residualRisk`, `targetRisk`
  - `knownVulnerability`: optional `{ cveId, cvss4, epss, cisaKev }` (only for known CVEs)
  - `dread`: optional `{ ... , subjective: true }`
  - `treatment`: `decision` (`mitigate`, `avoid`, `transfer`, `accept`), `acceptance` (optional `{ approverName, rationale, expiresAt }`)
  - `status`: `open`, `in_progress`, `verified`, `accepted`, `not_applicable`
- `controls[]`: `id`, `threatIds[]`, `title`, `description`, `owner`, `dueDate`, `status`, `requirementRef`, `verificationTest`, `evidenceRef`
- `qualityGate`: `score`, `passed`, `checks[]` (`id`, `label`, `mandatory`, `passed`, `detail`)
- `aiAnalyses[]`: `id`, `aiModel`, `createdAt`, `inputHash`, `isStale`, `summary`, `topRisks`, `coverageGaps`, `contradictions`, `actionPlan`, `acceptedSuggestionIds`
- `auditHistory[]`: immutable ordered list of lifecycle events

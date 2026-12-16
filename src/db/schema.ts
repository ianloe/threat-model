import { sqliteTable, text, integer } from 'drizzle-orm/sqlite-core';

export const models = sqliteTable('models', {
  id: text('id').primaryKey(),
  slug: text('slug').notNull().unique(),
  title: text('title').notNull(),
  status: text('status').notNull().default('draft'),
  schemaVersion: text('schema_version').notNull().default('1.0.0'),
  currentVersionId: text('current_version_id'),
  authorName: text('author_name').notNull(),
  reviewerName: text('reviewer_name'),
  qualityScore: integer('quality_score').notNull().default(0),
  isStale: integer('is_stale').notNull().default(0),
  isSample: integer('is_sample').notNull().default(0),
  createdAt: text('created_at').notNull(),
  updatedAt: text('updated_at').notNull(),
});

export const modelVersions = sqliteTable('model_versions', {
  id: text('id').primaryKey(),
  modelId: text('model_id')
    .notNull()
    .references(() => models.id, { onDelete: 'cascade' }),
  versionNumber: integer('version_number').notNull(),
  contentJson: text('content_json'),
  r2Key: text('r2_key'),
  contentHash: text('content_hash').notNull(),
  changeSummary: text('change_summary').notNull(),
  createdBy: text('created_by').notNull(),
  createdAt: text('created_at').notNull(),
});

export const dataPacks = sqliteTable('data_packs', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  category: text('category').notNull(),
  version: text('version').notNull(),
  sourceUrl: text('source_url').notNull(),
  licence: text('licence').notNull(),
  contentJson: text('content_json').notNull(),
  updatedAt: text('updated_at').notNull(),
});

export const aiAnalyses = sqliteTable('ai_analyses', {
  id: text('id').primaryKey(),
  modelId: text('model_id')
    .notNull()
    .references(() => models.id, { onDelete: 'cascade' }),
  modelVersionId: text('model_version_id')
    .notNull()
    .references(() => modelVersions.id, { onDelete: 'cascade' }),
  inputHash: text('input_hash').notNull(),
  provider: text('provider').notNull(),
  aiModel: text('ai_model').notNull(),
  resultJson: text('result_json').notNull(),
  acceptedIdsJson: text('accepted_ids_json').notNull().default('[]'),
  isStale: integer('is_stale').notNull().default(0),
  createdAt: text('created_at').notNull(),
});

export const auditLogs = sqliteTable('audit_logs', {
  id: text('id').primaryKey(),
  modelId: text('model_id'),
  eventType: text('event_type').notNull(),
  actor: text('actor').notNull(),
  detailsJson: text('details_json').notNull(),
  createdAt: text('created_at').notNull(),
});

export const rateLimitEvents = sqliteTable('rate_limit_events', {
  key: text('key').primaryKey(),
  attempts: integer('attempts').notNull().default(0),
  lockedUntil: text('locked_until'),
  updatedAt: text('updated_at').notNull(),
});

export const revokedSessions = sqliteTable('revoked_sessions', {
  jti: text('jti').primaryKey(),
  expiresAt: integer('expires_at').notNull(),
  revokedAt: text('revoked_at').notNull(),
});

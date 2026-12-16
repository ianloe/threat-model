import { ThreatModelSchema, type ThreatModel } from './model-schema';

const MAX_UPLOAD_BYTES = 5 * 1024 * 1024;
const MAX_JSON_DEPTH = 32;
const SUPPORTED_MIGRATION_VERSIONS = new Set(['0.9.0', '1.0.0']);

export interface JsonUploadPreview {
  model: ThreatModel;
  migratedFrom?: string;
  warnings: string[];
}

function measureJsonDepth(value: unknown, current = 0): number {
  if (current > MAX_JSON_DEPTH) return current;
  if (value === null || typeof value !== 'object') return current;
  if (Array.isArray(value)) {
    let max = current;
    for (const item of value) {
      max = Math.max(max, measureJsonDepth(item, current + 1));
      if (max > MAX_JSON_DEPTH) return max;
    }
    return max;
  }
  let max = current;
  for (const val of Object.values(value)) {
    max = Math.max(max, measureJsonDepth(val, current + 1));
    if (max > MAX_JSON_DEPTH) return max;
  }
  return max;
}

export function exportModelJson(model: ThreatModel): string {
  const canonical: ThreatModel = {
    ...model,
    schemaVersion: '1.0.0',
    attribution: 'Created by Ian Loe, Tactics Solutions',
  };
  return JSON.stringify(canonical, null, 2);
}

export function parseAndMigrateUploadedJson(rawText: string): JsonUploadPreview {
  if (new TextEncoder().encode(rawText).byteLength > MAX_UPLOAD_BYTES) {
    throw new Error('Uploaded JSON exceeds 5 MB limit.');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error('Invalid JSON syntax.');
  }

  if (measureJsonDepth(parsed) > MAX_JSON_DEPTH) {
    throw new Error('JSON nesting depth exceeds maximum allowed limit (32).');
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Uploaded JSON must be an object.');
  }

  const record = { ...(parsed as Record<string, unknown>) };
  const warnings: string[] = [];
  let migratedFrom: string | undefined;

  if (typeof record.schemaVersion === 'string') {
    if (!SUPPORTED_MIGRATION_VERSIONS.has(record.schemaVersion)) {
      throw new Error(
        `Unsupported schemaVersion "${record.schemaVersion}". Only 0.9.0 and 1.0.0 are supported.`,
      );
    }
    if (record.schemaVersion !== '1.0.0') {
      migratedFrom = record.schemaVersion;
      warnings.push(`Migrated schema from ${migratedFrom} to 1.0.0.`);
      record.schemaVersion = '1.0.0';
    }
  }
  if (!record.attribution) {
    record.attribution = 'Created by Ian Loe, Tactics Solutions';
  }

  const model = ThreatModelSchema.parse(record);
  return migratedFrom ? { model, migratedFrom, warnings } : { model, warnings };
}

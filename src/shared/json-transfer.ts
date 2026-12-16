import { ThreatModelSchema, type ThreatModel } from './model-schema';
import { sanitiseText } from './importers';

const MAX_UPLOAD_BYTES = 5 * 1024 * 1024;
const MAX_JSON_DEPTH = 32;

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

function sanitiseStringsDeep(value: unknown): unknown {
  if (typeof value === 'string') {
    return sanitiseText(value, 2000);
  }
  if (Array.isArray(value)) {
    return value.map(sanitiseStringsDeep);
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = sanitiseStringsDeep(v);
    }
    return out;
  }
  return value;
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

  const warnings: string[] = [];
  let migratedFrom: string | undefined;
  const sanitised = sanitiseStringsDeep(parsed) as Record<string, unknown>;

  if (typeof sanitised.schemaVersion === 'string' && sanitised.schemaVersion !== '1.0.0') {
    migratedFrom = sanitised.schemaVersion;
    warnings.push(`Migrated schema from ${migratedFrom} to 1.0.0.`);
    sanitised.schemaVersion = '1.0.0';
  }
  if (!sanitised.attribution) {
    sanitised.attribution = 'Created by Ian Loe, Tactics Solutions';
  }

  const model = ThreatModelSchema.parse(sanitised);
  return migratedFrom ? { model, migratedFrom, warnings } : { model, warnings };
}

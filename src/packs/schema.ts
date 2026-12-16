import { z } from 'zod';

export const PackCategorySchema = z.enum([
  'methodology',
  'catalogue',
  'controls',
  'singapore',
]);

export const PackEntrySchema = z.object({
  id: z.string().min(1),
  code: z.string().min(1),
  year: z.number().int().min(1990).max(2100).optional(),
  source: z.string().min(1).optional(),
  title: z.string().min(1),
  description: z.string().min(1),
  verified: z.boolean(),
  tags: z.array(z.string()).default([]),
});

export const DataPackSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  category: PackCategorySchema,
  version: z.string().min(1),
  releasedAt: z.string().min(1),
  sourceUrl: z.string().min(1),
  licence: z.string().min(1),
  paywalled: z.boolean().default(false),
  entries: z.array(PackEntrySchema).min(1),
});

export type DataPack = z.infer<typeof DataPackSchema>;
export type PackEntry = z.infer<typeof PackEntrySchema>;

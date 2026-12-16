import { DataPackSchema, type DataPack, type PackEntry } from './schema';
import methodologiesPack from '../../data/packs/methodologies.json';
import owaspTop10Pack from '../../data/packs/owasp-top10-2025.json';
import owaspLlmPack from '../../data/packs/owasp-llm-2025.json';
import owaspAgenticPack from '../../data/packs/owasp-agentic-2026.json';
import singaporePack from '../../data/packs/singapore-governance-pack.json';
import iso27001Pack from '../../data/packs/iso-27001-2022.json';

const RAW_PACKS: unknown[] = [
  methodologiesPack,
  owaspTop10Pack,
  owaspLlmPack,
  owaspAgenticPack,
  singaporePack,
  iso27001Pack,
];

export interface PackRegistry {
  packs: DataPack[];
  packVersions: Record<string, string>;
  findEntry: (idOrCode: string, year?: number) => { pack: DataPack; entry: PackEntry } | null;
}

export function loadBundledPacks(rawPacks: unknown[] = RAW_PACKS): PackRegistry {
  const packs = rawPacks.map((raw) => {
    const parsed = DataPackSchema.parse(raw);
    const defaultYear =
      Number(parsed.version.match(/\b(19|20)\d{2}\b/)?.[0]) ||
      Number(parsed.releasedAt.match(/\b(19|20)\d{2}\b/)?.[0]) ||
      2025;
    return {
      ...parsed,
      entries: parsed.entries.map((entry) => ({
        ...entry,
        year: entry.year ?? defaultYear,
        source: entry.source ?? parsed.name,
      })),
    };
  });
  const packVersions: Record<string, string> = {};
  for (const pack of packs) {
    packVersions[pack.id] = pack.version;
  }

  function findEntry(idOrCode: string, year?: number): { pack: DataPack; entry: PackEntry } | null {
    for (const pack of packs) {
      for (const entry of pack.entries) {
        const matchesKey = entry.id === idOrCode || entry.code === idOrCode;
        const matchesYear = year === undefined || entry.year === year;
        if (matchesKey && matchesYear) {
          return { pack, entry };
        }
      }
    }
    return null;
  }

  return { packs, packVersions, findEntry };
}

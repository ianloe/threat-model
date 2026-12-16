import { execSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';

const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));
const listOutput = execSync('pnpm list --json --depth=Infinity', {
  maxBuffer: 20 * 1024 * 1024,
  encoding: 'utf8',
});
const tree = JSON.parse(listOutput);
const root = Array.isArray(tree) ? tree[0] : tree;

const componentsMap = new Map();

function walkDeps(deps) {
  if (!deps || typeof deps !== 'object') return;
  for (const [name, info] of Object.entries(deps)) {
    if (!info || typeof info !== 'object') continue;
    const version = info.version ?? 'unknown';
    const key = `${name}@${version}`;
    if (!componentsMap.has(key)) {
      componentsMap.set(key, {
        type: 'library',
        'bom-ref': `pkg:npm/${name.replace('@', '%40')}@${version}`,
        name,
        version,
        purl: `pkg:npm/${name.replace('@', '%40')}@${version}`,
      });
    }
    walkDeps(info.dependencies);
  }
}

walkDeps(root?.dependencies);
walkDeps(root?.devDependencies);

const bom = {
  bomFormat: 'CycloneDX',
  specVersion: '1.6',
  serialNumber: `urn:uuid:${crypto.randomUUID()}`,
  version: 1,
  metadata: {
    timestamp: new Date().toISOString(),
    authors: [{ name: pkg.author || 'Created by Ian Loe, Tactics Solutions' }],
    component: {
      type: 'application',
      'bom-ref': `${pkg.name}@${pkg.version}`,
      name: pkg.name,
      version: pkg.version,
    },
  },
  components: Array.from(componentsMap.values()),
};

fs.writeFileSync('sbom.cdx.json', JSON.stringify(bom, null, 2));
console.log(`Generated sbom.cdx.json with ${bom.components.length} components.`);

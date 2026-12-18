import crypto from 'crypto';
import { CycloneDXComponent, CycloneDXSBOM, DependencyItem, RegistryMetadata } from './types.js';

export function generateCycloneDX16SBOM(
  dependencies: DependencyItem[],
  devDependencies: DependencyItem[],
  filename: string,
  registryMap?: Map<string, RegistryMetadata>
): CycloneDXSBOM {
  const serialNumber = `urn:uuid:${crypto.randomUUID()}`;
  const timestamp = new Date().toISOString();

  const components: CycloneDXComponent[] = [];
  const dependencyLinks: Array<{ ref: string; dependsOn: string[] }> = [];

  const allPackages = [...dependencies, ...devDependencies];
  const seenRefs = new Set<string>();

  for (const dep of allPackages) {
    const key = `${dep.ecosystem}:${dep.name.toLowerCase()}`;
    const reg = registryMap?.get(key);

    const purl = buildPackageUrl(dep.name, dep.version, dep.ecosystem);
    const bomRef = purl || `${dep.name}@${dep.version}`;

    if (seenRefs.has(bomRef)) continue;
    seenRefs.add(bomRef);

    const component: CycloneDXComponent = {
      type: 'library',
      name: dep.name,
      version: dep.version && dep.version !== 'Not Specified' ? dep.version : (reg?.latestVersion || '0.0.0'),
      purl,
      description: reg?.description || reg?.summary || `Dependency package for ${dep.ecosystem}`,
    };

    if (reg?.license && reg.license !== 'Not specified') {
      component.licenses = [{ license: { name: reg.license } }];
    }

    if (reg?.author && reg.author !== 'Unknown') {
      component.supplier = { name: reg.author };
    }

    const extRefs: Array<{ type: string; url: string }> = [];
    if (reg?.homepage) {
      extRefs.push({ type: 'website', url: reg.homepage });
    }
    if (reg?.repository) {
      extRefs.push({ type: 'vcs', url: reg.repository });
    }
    if (extRefs.length > 0) {
      component.externalReferences = extRefs;
    }

    components.push(component);
    dependencyLinks.push({
      ref: bomRef,
      dependsOn: [],
    });
  }

  const appRef = `app:${filename}`;
  const rootDep = {
    ref: appRef,
    dependsOn: Array.from(seenRefs),
  };

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber,
    version: 1,
    metadata: {
      timestamp,
      tools: [
        {
          vendor: 'SBOM-SECURE',
          name: 'sbom-secure-generator',
          version: '1.6.0',
        },
      ],
      component: {
        type: 'application',
        name: filename,
        version: '1.0.0',
      },
    },
    components,
    dependencies: [rootDep, ...dependencyLinks],
  };
}

export function buildPackageUrl(name: string, version: string, ecosystem: string): string {
  const cleanVer = version && version !== 'Not Specified' ? version : '';
  const verPart = cleanVer ? `@${encodeURIComponent(cleanVer)}` : '';

  if (ecosystem === 'npm') {
    if (name.startsWith('@') && name.includes('/')) {
      const [scope, pkg] = name.split('/');
      return `pkg:npm/${encodeURIComponent(scope)}/${encodeURIComponent(pkg)}${verPart}`;
    }
    return `pkg:npm/${encodeURIComponent(name)}${verPart}`;
  }

  if (ecosystem === 'pypi') {
    return `pkg:pypi/${encodeURIComponent(name.toLowerCase().replace(/_/g, '-'))}${verPart}`;
  }

  return `pkg:generic/${encodeURIComponent(name)}${verPart}`;
}

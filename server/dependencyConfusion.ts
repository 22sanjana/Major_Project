import { DependencyConfusionResult, DependencyItem, Ecosystem, RegistryMetadata } from './types.js';

export function detectDependencyConfusion(
  dependencies: DependencyItem[],
  registryMap: Map<string, RegistryMetadata>,
  privateRegistries: string[] = [],
  internalNamespaces: string[] = []
): DependencyConfusionResult[] {
  const results: DependencyConfusionResult[] = [];

  for (const dep of dependencies) {
    const key = `${dep.ecosystem}:${dep.name.toLowerCase()}`;
    const registryInfo = registryMap.get(key);
    const version = dep.version || '0.0.0';

    const riskFlags: string[] = [];
    const evidence: string[] = [];
    let isSuspicious = false;
    let isCritical = false;

    // 1. Version Pattern Analysis: Abnormally high major version (classic dependency confusion tactic)
    const semverMatch = version.match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
    if (semverMatch) {
      const major = parseInt(semverMatch[1], 10);
      if (major >= 999) {
        riskFlags.push('Extremely high major version number (>= 999) detected');
        evidence.push(`Declared version ${version} uses anomalous 900+ major release pattern typical of dependency confusion attacks.`);
        isCritical = true;
      } else if (major >= 100) {
        riskFlags.push(`Abnormally high major version (${major})`);
        evidence.push(`Version ${version} exceeds customary release numbering.`);
        isSuspicious = true;
      }
    }

    // 2. Suspicious version repetitive patterns like 888, 777, 666
    if (/^(888|777|666|999|99|88)\./.test(version)) {
      riskFlags.push('Suspicious version pattern (repeated high digits)');
      evidence.push(`Version string "${version}" matches known supply-chain takeover placeholder numbering.`);
      isSuspicious = true;
    }

    // 3. Internal namespace checks
    const lowerName = dep.name.toLowerCase();
    const isInternalNamespace = internalNamespaces.some((ns) =>
      lowerName.startsWith(ns.toLowerCase())
    );

    if (isInternalNamespace && registryInfo?.exists) {
      riskFlags.push('Internal corporate namespace matched on public registry');
      evidence.push(`Package "${dep.name}" belongs to designated internal namespace but exists in public registry.`);
      isCritical = true;
    }

    // 4. Registry presence vs Declared version discrepancy
    if (registryInfo && registryInfo.exists && registryInfo.latestVersion) {
      const pubMajorMatch = registryInfo.latestVersion.match(/^(\d+)/);
      const decMajorMatch = version.match(/^(\d+)/);
      if (pubMajorMatch && decMajorMatch) {
        const pubMajor = parseInt(pubMajorMatch[1], 10);
        const decMajor = parseInt(decMajorMatch[1], 10);
        if (decMajor >= pubMajor + 10 && decMajor > 50) {
          riskFlags.push(`Declared version significantly outpaces public release (${version} vs ${registryInfo.latestVersion})`);
          evidence.push(`Public registry latest version is ${registryInfo.latestVersion}, while local manifest requests ${version}.`);
          isSuspicious = true;
        }
      }
    }

    // 5. Internal private repository signals in public-claimed packages
    let repoMismatch = false;
    if (registryInfo?.exists && registryInfo.repository) {
      const repo = registryInfo.repository.toLowerCase();
      if (
        !repo.includes('github.com') &&
        !repo.includes('gitlab.com') &&
        !repo.includes('bitbucket.org') &&
        (repo.includes('internal') || repo.includes('corp') || repo.includes('private'))
      ) {
        repoMismatch = true;
        riskFlags.push('Repository URL points to internal or non-public domain');
        evidence.push(`Repository url "${registryInfo.repository}" resembles an internal host.`);
        isSuspicious = true;
      }
    }

    // Determine Classification
    let status: 'Clean' | 'Possible Dependency Confusion' | 'Unable to Verify' = 'Clean';
    let risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' = 'LOW';

    if (isCritical) {
      status = 'Possible Dependency Confusion';
      risk_level = 'CRITICAL';
    } else if (isSuspicious) {
      status = 'Possible Dependency Confusion';
      risk_level = 'HIGH';
    } else if (registryInfo && !registryInfo.exists) {
      // If unregistered and no internal flag, it's clean or unable to verify if name looks private
      if (lowerName.includes('internal') || lowerName.includes('private') || lowerName.includes('corp-') || lowerName.startsWith('@internal/')) {
        status = 'Possible Dependency Confusion';
        risk_level = 'MEDIUM';
        riskFlags.push('Unregistered private-sounding package name');
        evidence.push('Package is not registered in public index and uses internal terminology; vulnerable to public namespace squatting.');
      } else {
        status = 'Clean';
        risk_level = 'LOW';
      }
    }

    results.push({
      package_name: dep.name,
      version: dep.version,
      ecosystem: dep.ecosystem,
      status,
      risk_level,
      risk_flags: riskFlags,
      evidence,
      public_latest_version: registryInfo?.latestVersion,
      repository_mismatch: repoMismatch,
    });
  }

  return results;
}

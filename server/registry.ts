import { Ecosystem, RegistryMetadata } from './types.js';

class RegistryCache {
  private cache = new Map<string, { data: RegistryMetadata; timestamp: number }>();
  private TTL = 1000 * 60 * 15; // 15 minutes cache

  get(key: string): RegistryMetadata | null {
    const entry = this.cache.get(key);
    if (!entry) return null;
    if (Date.now() - entry.timestamp > this.TTL) {
      this.cache.delete(key);
      return null;
    }
    return entry.data;
  }

  set(key: string, data: RegistryMetadata): void {
    this.cache.set(key, { data, timestamp: Date.now() });
  }
}

const registryCache = new RegistryCache();

export async function fetchPackageMetadata(
  packageName: string,
  ecosystem: Ecosystem
): Promise<RegistryMetadata> {
  const norm = packageName.trim().toLowerCase();
  const cacheKey = `${ecosystem}:${norm}`;

  const cached = registryCache.get(cacheKey);
  if (cached) return cached;

  if (ecosystem === 'npm') {
    return fetchNpmMetadata(packageName, cacheKey);
  } else {
    return fetchPyPiMetadata(packageName, cacheKey);
  }
}

async function fetchPyPiMetadata(
  packageName: string,
  cacheKey: string
): Promise<RegistryMetadata> {
  const norm = packageName.trim().toLowerCase();
  const url = `https://pypi.org/pypi/${encodeURIComponent(norm)}/json`;

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 6000);

  try {
    const resp = await fetch(url, {
      signal: controller.signal,
      headers: {
        'User-Agent': 'SBOM-Secure-Scanner/1.0',
        Accept: 'application/json',
      },
    });
    clearTimeout(timeoutId);

    if (resp.status === 404) {
      const notFound: RegistryMetadata = {
        exists: false,
        name: packageName,
        description: 'Package not found in official PyPI registry',
        releaseCount: 0,
      };
      registryCache.set(cacheKey, notFound);
      return notFound;
    }

    if (!resp.ok) {
      throw new Error(`PyPI responded with status ${resp.status}`);
    }

    const json = (await resp.json()) as any;
    const info = json.info || {};
    const releases = json.releases || {};
    const releaseKeys = Object.keys(releases);

    // Calculate package age
    let publishedAt: string | undefined;
    let ageDays: number | undefined;

    // Find earliest release upload time
    let earliestDate: Date | null = null;
    for (const rel of releaseKeys) {
      const files = releases[rel];
      if (Array.isArray(files) && files.length > 0) {
        for (const file of files) {
          if (file.upload_time) {
            const d = new Date(file.upload_time);
            if (!isNaN(d.getTime())) {
              if (!earliestDate || d < earliestDate) {
                earliestDate = d;
              }
            }
          }
        }
      }
    }

    if (earliestDate) {
      publishedAt = earliestDate.toISOString();
      ageDays = Math.floor((Date.now() - earliestDate.getTime()) / (1000 * 60 * 60 * 24));
    }

    // Extract repo or project urls
    let repoUrl = info.project_urls?.Source ||
      info.project_urls?.Repository ||
      info.project_urls?.['Source Code'] ||
      info.project_urls?.Code ||
      info.home_page ||
      '';

    const result: RegistryMetadata = {
      exists: true,
      name: info.name || packageName,
      latestVersion: info.version || 'unknown',
      summary: info.summary || '',
      description: (info.summary || info.description || '').slice(0, 300),
      author: info.author || info.maintainer || 'Unknown',
      license: info.license || 'Not specified',
      homepage: info.home_page || info.project_urls?.Homepage || '',
      repository: repoUrl,
      releaseCount: releaseKeys.length,
      publishedAt,
      ageDays,
      releases: releaseKeys.slice(-10),
    };

    registryCache.set(cacheKey, result);
    return result;
  } catch (err: any) {
    clearTimeout(timeoutId);
    return {
      exists: false,
      name: packageName,
      description: `Registry verification error or timeout: ${err.message}`,
      releaseCount: 0,
    };
  }
}

async function fetchNpmMetadata(
  packageName: string,
  cacheKey: string
): Promise<RegistryMetadata> {
  const norm = packageName.trim();
  const url = `https://registry.npmjs.org/${encodeURIComponent(norm)}`;

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 6000);

  try {
    const resp = await fetch(url, {
      signal: controller.signal,
      headers: {
        'User-Agent': 'SBOM-Secure-Scanner/1.0',
        Accept: 'application/json',
      },
    });
    clearTimeout(timeoutId);

    if (resp.status === 404) {
      const notFound: RegistryMetadata = {
        exists: false,
        name: packageName,
        description: 'Package not found in official npm registry',
        releaseCount: 0,
      };
      registryCache.set(cacheKey, notFound);
      return notFound;
    }

    if (!resp.ok) {
      throw new Error(`npm responded with status ${resp.status}`);
    }

    const json = (await resp.json()) as any;
    const distTags = json['dist-tags'] || {};
    const latestVersion = distTags.latest || Object.keys(json.versions || {})[0] || 'unknown';
    const versions = json.versions || {};
    const versionKeys = Object.keys(versions);
    const latestMeta = versions[latestVersion] || {};
    const time = json.time || {};

    let publishedAt: string | undefined;
    let ageDays: number | undefined;

    if (time.created) {
      const d = new Date(time.created);
      if (!isNaN(d.getTime())) {
        publishedAt = d.toISOString();
        ageDays = Math.floor((Date.now() - d.getTime()) / (1000 * 60 * 60 * 24));
      }
    }

    let repoUrl = '';
    if (typeof latestMeta.repository === 'string') {
      repoUrl = latestMeta.repository;
    } else if (latestMeta.repository?.url) {
      repoUrl = latestMeta.repository.url.replace(/^git\+/, '').replace(/\.git$/, '');
    }

    let author = 'Unknown';
    if (typeof latestMeta.author === 'string') {
      author = latestMeta.author;
    } else if (latestMeta.author?.name) {
      author = latestMeta.author.name;
    } else if (json.maintainers && json.maintainers[0]?.name) {
      author = json.maintainers[0].name;
    }

    const result: RegistryMetadata = {
      exists: true,
      name: json.name || packageName,
      latestVersion,
      summary: json.description || latestMeta.description || '',
      description: (json.description || latestMeta.description || '').slice(0, 300),
      author,
      license: latestMeta.license || 'Not specified',
      homepage: json.homepage || latestMeta.homepage || '',
      repository: repoUrl,
      releaseCount: versionKeys.length,
      publishedAt,
      ageDays,
      releases: versionKeys.slice(-10),
    };

    registryCache.set(cacheKey, result);
    return result;
  } catch (err: any) {
    clearTimeout(timeoutId);
    return {
      exists: false,
      name: packageName,
      description: `Registry verification error or timeout: ${err.message}`,
      releaseCount: 0,
    };
  }
}

export async function prefetchMetadata(
  packages: Array<{ name: string; ecosystem: Ecosystem }>
): Promise<Map<string, RegistryMetadata>> {
  const results = new Map<string, RegistryMetadata>();
  const unique = new Map<string, { name: string; ecosystem: Ecosystem }>();

  for (const pkg of packages) {
    const key = `${pkg.ecosystem}:${pkg.name.toLowerCase()}`;
    if (!unique.has(key)) {
      unique.set(key, pkg);
    }
  }

  const items = Array.from(unique.values());
  const BATCH_SIZE = 10;
  for (let i = 0; i < items.length; i += BATCH_SIZE) {
    const batch = items.slice(i, i + BATCH_SIZE);
    await Promise.all(
      batch.map(async (pkg) => {
        try {
          const meta = await fetchPackageMetadata(pkg.name, pkg.ecosystem);
          results.set(`${pkg.ecosystem}:${pkg.name.toLowerCase()}`, meta);
        } catch {
          results.set(`${pkg.ecosystem}:${pkg.name.toLowerCase()}`, {
            exists: false,
            name: pkg.name,
            description: 'Registry check skipped or timed out',
            releaseCount: 0,
          });
        }
      })
    );
  }

  return results;
}

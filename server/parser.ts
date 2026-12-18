import fs from 'fs';
import path from 'path';
import AdmZip from 'adm-zip';
import { DependencyItem, Ecosystem } from './types.js';

const PACKAGE_LINE_PATTERN =
  /^([a-zA-Z0-9_.\-]+)(?:\[[^\]]+\])?(?:(==|>=|<=|>|<|~=|!=)(.+))?$/;

export function readTextFileSafely(filePath: string): string {
  try {
    const buffer = fs.readFileSync(filePath);
    return decodeBuffer(buffer);
  } catch (err) {
    console.error(`Error reading ${filePath}:`, err);
    return '';
  }
}

export function decodeBuffer(buffer: Buffer): string {
  if (buffer.length === 0) return '';

  // Check UTF-16 BOM
  if ((buffer[0] === 0xff && buffer[1] === 0xfe) || (buffer[0] === 0xfe && buffer[1] === 0xff)) {
    return buffer.toString('utf16le');
  }

  // Check UTF-8 BOM
  if (buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf) {
    return buffer.subarray(3).toString('utf-8');
  }

  // Sample check for null bytes suggesting utf-16
  const sample = buffer.subarray(0, Math.min(buffer.length, 200));
  if (sample.includes(0)) {
    try {
      return buffer.toString('utf16le');
    } catch {}
  }

  return buffer.toString('utf-8');
}

export function parseRequirementsTxt(content: string): DependencyItem[] {
  const packages: DependencyItem[] = [];
  const lines = content.split(/\r?\n/);

  for (let line of lines) {
    line = line.trim();
    if (!line || line.startsWith('#') || line.startsWith('-')) {
      continue;
    }

    if (line.startsWith('git+')) {
      const eggMatch = line.match(/egg=([a-zA-Z0-9_\-]+)/);
      if (eggMatch) {
        packages.push({
          name: eggMatch[1],
          version: 'git',
          ecosystem: 'pypi',
        });
      }
      continue;
    }

    // Strip environment markers (; python_version >= '3.8')
    const spec = line.split(';')[0].trim();
    const match = spec.match(PACKAGE_LINE_PATTERN);

    if (match) {
      const name = match[1];
      const version = match[3] ? match[3].trim() : 'Not Specified';
      packages.push({
        name,
        version,
        ecosystem: 'pypi',
      });
    } else {
      // Fallback: check if line starts with valid package name chars
      const fallbackMatch = spec.match(/^([a-zA-Z0-9_.\-]+)/);
      if (fallbackMatch) {
        packages.push({
          name: fallbackMatch[1],
          version: 'Not Specified',
          ecosystem: 'pypi',
        });
      }
    }
  }

  return dedupePackages(packages);
}

export function cleanNpmVersion(versionSpec?: string | null): string {
  if (!versionSpec) return 'Not Specified';
  if (typeof versionSpec !== 'string') return String(versionSpec);

  if (versionSpec.startsWith('git+') || versionSpec.startsWith('http')) {
    return 'git';
  }

  let cleaned = versionSpec.replace(/^[\^~><=]+/, '').trim();
  if (cleaned.includes(' || ')) {
    cleaned = cleaned.split(' || ')[0].trim();
  }

  return cleaned || 'Not Specified';
}

export function parsePackageJson(content: string): {
  dependencies: DependencyItem[];
  devDependencies: DependencyItem[];
} {
  const result: { dependencies: DependencyItem[]; devDependencies: DependencyItem[] } = {
    dependencies: [],
    devDependencies: [],
  };

  try {
    const data = JSON.parse(content);

    if (data.dependencies && typeof data.dependencies === 'object') {
      for (const [name, ver] of Object.entries(data.dependencies)) {
        result.dependencies.push({
          name,
          version: cleanNpmVersion(ver as string),
          ecosystem: 'npm',
          isDev: false,
        });
      }
    }

    if (data.devDependencies && typeof data.devDependencies === 'object') {
      for (const [name, ver] of Object.entries(data.devDependencies)) {
        result.devDependencies.push({
          name,
          version: cleanNpmVersion(ver as string),
          ecosystem: 'npm',
          isDev: true,
        });
      }
    }
  } catch (err) {
    console.error('Error parsing package.json:', err);
  }

  return {
    dependencies: dedupePackages(result.dependencies),
    devDependencies: dedupePackages(result.devDependencies),
  };
}

export function parsePackageLockJson(content: string): {
  dependencies: DependencyItem[];
  devDependencies: DependencyItem[];
} {
  const result: { dependencies: DependencyItem[]; devDependencies: DependencyItem[] } = {
    dependencies: [],
    devDependencies: [],
  };

  try {
    const data = JSON.parse(content);

    // Modern npm (lockfileVersion 2 or 3) has "packages"
    if (data.packages && typeof data.packages === 'object') {
      for (const [pkgPath, meta] of Object.entries<any>(data.packages)) {
        if (!pkgPath || pkgPath === '.' || !meta || typeof meta !== 'object') continue;

        const pkgName = extractPackageNameFromLockPath(pkgPath);
        if (!pkgName) continue;

        const version = meta.version || 'Not Specified';
        const isDev = Boolean(meta.dev || meta.devOptional);

        const item: DependencyItem = {
          name: pkgName,
          version: cleanNpmVersion(version),
          ecosystem: 'npm',
          isDev,
        };

        if (isDev) {
          result.devDependencies.push(item);
        } else {
          result.dependencies.push(item);
        }
      }
      return {
        dependencies: dedupePackages(result.dependencies),
        devDependencies: dedupePackages(result.devDependencies),
      };
    }

    // Older npm (lockfileVersion 1) has "dependencies"
    if (data.dependencies && typeof data.dependencies === 'object') {
      const flat = flattenLegacyLockDependencies(data.dependencies);
      return {
        dependencies: dedupePackages(flat),
        devDependencies: [],
      };
    }
  } catch (err) {
    console.error('Error parsing package-lock.json:', err);
  }

  return result;
}

function extractPackageNameFromLockPath(pkgPath: string): string | null {
  const parts = pkgPath.replace(/\\/g, '/').split('/').filter((p) => p && p !== 'node_modules');
  if (parts.length === 0) return null;

  if (parts.length >= 2 && parts[parts.length - 2].startsWith('@')) {
    return `${parts[parts.length - 2]}/${parts[parts.length - 1]}`;
  }

  return parts[parts.length - 1];
}

function flattenLegacyLockDependencies(
  deps: Record<string, any>,
  seen: Set<string> = new Set()
): DependencyItem[] {
  const items: DependencyItem[] = [];

  for (const [name, meta] of Object.entries(deps)) {
    if (!meta || typeof meta !== 'object') continue;
    const version = cleanNpmVersion(meta.version);
    const key = `${name.toLowerCase()}@${version}`;

    if (!seen.has(key)) {
      seen.add(key);
      items.push({
        name,
        version,
        ecosystem: 'npm',
        isDev: Boolean(meta.dev),
      });
    }

    if (meta.dependencies && typeof meta.dependencies === 'object') {
      items.push(...flattenLegacyLockDependencies(meta.dependencies, seen));
    }
  }

  return items;
}

/**
 * Safely extracts a ZIP archive in memory / temp directory, preventing path traversal.
 */
export function safelyExtractZip(
  zipBuffer: Buffer,
  targetDir: string
): { extractedFiles: string[]; pythonFiles: string[] } {
  const zip = new AdmZip(zipBuffer);
  const zipEntries = zip.getEntries();
  const extractedFiles: string[] = [];
  const pythonFiles: string[] = [];

  const MAX_ENTRIES = 2000;
  const MAX_TOTAL_SIZE = 150 * 1024 * 1024; // 150MB expanded limit
  let totalSize = 0;

  if (zipEntries.length > MAX_ENTRIES) {
    throw new Error(`Archive exceeds maximum entry count of ${MAX_ENTRIES}`);
  }

  // Validate all entries before writing any file
  for (const entry of zipEntries) {
    const entryName = entry.entryName;

    // Check for directory traversal
    if (
      entryName.includes('..') ||
      entryName.startsWith('/') ||
      entryName.startsWith('\\') ||
      path.isAbsolute(entryName)
    ) {
      throw new Error(`Security violation: Archive entry contains path traversal: ${entryName}`);
    }

    totalSize += entry.header.size;
    if (totalSize > MAX_TOTAL_SIZE) {
      throw new Error(`Archive exceeds maximum expanded size of ${MAX_TOTAL_SIZE / (1024 * 1024)}MB`);
    }
  }

  // Safe extraction
  for (const entry of zipEntries) {
    if (entry.isDirectory) continue;

    const safeDestPath = path.resolve(targetDir, entry.entryName);
    if (!safeDestPath.startsWith(path.resolve(targetDir))) {
      throw new Error(`Security violation: Extraction path escapes destination: ${entry.entryName}`);
    }

    fs.mkdirSync(path.dirname(safeDestPath), { recursive: true });
    fs.writeFileSync(safeDestPath, entry.getData());
    extractedFiles.push(safeDestPath);

    if (entry.entryName.endsWith('.py')) {
      pythonFiles.push(safeDestPath);
    }
  }

  return { extractedFiles, pythonFiles };
}

/**
 * Inspects a directory to find and parse dependency files.
 */
export function parseDirectoryWorkspace(dirPath: string): {
  dependencies: DependencyItem[];
  devDependencies: DependencyItem[];
  detectedManifest: string;
} {
  let dependencies: DependencyItem[] = [];
  let devDependencies: DependencyItem[] = [];
  let detectedManifest = 'Unknown';

  function search(currentDir: string) {
    if (!fs.existsSync(currentDir)) return;
    const entries = fs.readdirSync(currentDir);

    for (const file of entries) {
      if (file === 'node_modules' || file === '__pycache__' || file.startsWith('.')) continue;

      const fullPath = path.join(currentDir, file);
      const stat = fs.statSync(fullPath);

      if (stat.isDirectory()) {
        search(fullPath);
      } else {
        const lower = file.toLowerCase();
        if (lower === 'requirements.txt') {
          const content = readTextFileSafely(fullPath);
          dependencies.push(...parseRequirementsTxt(content));
          detectedManifest = 'requirements.txt';
        } else if (lower === 'package-lock.json') {
          const content = readTextFileSafely(fullPath);
          const parsed = parsePackageLockJson(content);
          dependencies.push(...parsed.dependencies);
          devDependencies.push(...parsed.devDependencies);
          detectedManifest = 'package-lock.json';
        } else if (lower === 'package.json') {
          const content = readTextFileSafely(fullPath);
          const parsed = parsePackageJson(content);
          dependencies.push(...parsed.dependencies);
          devDependencies.push(...parsed.devDependencies);
          if (detectedManifest === 'Unknown') detectedManifest = 'package.json';
        }
      }
    }
  }

  search(dirPath);

  return {
    dependencies: dedupePackages(dependencies),
    devDependencies: dedupePackages(devDependencies),
    detectedManifest,
  };
}

export function dedupePackages(packages: DependencyItem[]): DependencyItem[] {
  const seen = new Set<string>();
  const unique: DependencyItem[] = [];

  for (const pkg of packages) {
    const key = `${pkg.name.toLowerCase()}@${pkg.version}@${pkg.ecosystem}`;
    if (!seen.has(key)) {
      seen.add(key);
      unique.push(pkg);
    }
  }

  return unique;
}

export function getDependencyFileType(filename: string): string {
  const norm = (filename || '').trim().toLowerCase();
  if (norm.endsWith('requirements.txt')) return 'Python (requirements.txt)';
  if (norm.endsWith('package-lock.json')) return 'Node.js (package-lock.json)';
  if (norm.endsWith('package.json')) return 'Node.js (package.json)';
  if (norm.endsWith('.zip')) return 'ZIP Workspace';
  return 'Unknown';
}

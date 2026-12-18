import { Ecosystem, SecurityClassification, TyposquattingCandidate } from './types.js';

/**
 * Calculates the true Damerau-Levenshtein distance between two strings,
 * including insertions, deletions, substitutions, and adjacent transpositions.
 */
export function damerauLevenshteinDistance(source: string, target: string): number {
  const s = source.toLowerCase();
  const t = target.toLowerCase();

  const sLen = s.length;
  const tLen = t.length;

  if (sLen === 0) return tLen;
  if (tLen === 0) return sLen;
  if (s === t) return 0;

  // Matrix initialization
  const d: number[][] = Array.from({ length: sLen + 1 }, () =>
    new Array<number>(tLen + 1).fill(0)
  );

  for (let i = 0; i <= sLen; i++) d[i][0] = i;
  for (let j = 0; j <= tLen; j++) d[0][j] = j;

  for (let i = 1; i <= sLen; i++) {
    for (let j = 1; j <= tLen; j++) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;

      d[i][j] = Math.min(
        d[i - 1][j] + 1,      // deletion
        d[i][j - 1] + 1,      // insertion
        d[i - 1][j - 1] + cost // substitution
      );

      // Transposition check
      if (
        i > 1 &&
        j > 1 &&
        s[i - 1] === t[j - 2] &&
        s[i - 2] === t[j - 1]
      ) {
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
      }
    }
  }

  return d[sLen][tLen];
}

export function calculateSimilarity(s1: string, s2: string, distance: number): number {
  const maxLen = Math.max(s1.length, s2.length);
  if (maxLen === 0) return 1;
  const sim = 1 - distance / maxLen;
  return Math.max(0, Math.min(1, Math.round(sim * 100) / 100));
}

export function lengthBasedThreshold(name: string): number {
  const len = name.length;
  if (len <= 4) return 1;
  if (len <= 10) return 2;
  return 3;
}

// Curated trusted official package indexes for PyPI and npm
export const POPULAR_PYPI_PACKAGES: string[] = [
  'requests',
  'flask',
  'django',
  'numpy',
  'pandas',
  'scipy',
  'urllib3',
  'pytest',
  'setuptools',
  'pip',
  'wheel',
  'platformdirs',
  'distlib',
  'iniconfig',
  'click',
  'jinja2',
  'pydantic',
  'cryptography',
  'certifi',
  'idna',
  'charset-normalizer',
  'attrs',
  'six',
  'packaging',
  'importlib-metadata',
  'virtualenv',
  'colorama',
  'pyyaml',
  'boto3',
  'botocore',
  's3transfer',
  'aiohttp',
  'async-timeout',
  'multidict',
  'yarl',
  'frozenlist',
  'anyio',
  'starlette',
  'fastapi',
  'uvicorn',
  'tqdm',
  'beautifulsoup4',
  'selenium',
  'scikit-learn',
  'matplotlib',
  'torch',
  'torchvision',
  'tensorflow',
  'keras',
  'nltk',
  'spacy',
  'sqlalchemy',
  'psycopg2',
  'pymongo',
  'redis',
  'celery',
  'gunicorn',
  'werkzeug',
  'pluggy',
  'typing-extensions',
  'pytz',
  'python-dateutil',
  'rich',
  'httpx',
  'sniffio',
  'h11',
  'httpcore',
];

export const POPULAR_NPM_PACKAGES: string[] = [
  'express',
  'react',
  'react-dom',
  'lodash',
  'axios',
  'chalk',
  'commander',
  'debug',
  'moment',
  'vue',
  'angular',
  'next',
  'typescript',
  'tslib',
  'vite',
  'webpack',
  'eslint',
  'prettier',
  'jest',
  'mocha',
  'chai',
  'dotenv',
  'body-parser',
  'cors',
  'cookie-parser',
  'jsonwebtoken',
  'bcrypt',
  'mongoose',
  'pg',
  'mysql2',
  'sqlite3',
  'redis',
  'socket.io',
  'ws',
  'rxjs',
  'redux',
  'zustand',
  'tailwindcss',
  'postcss',
  'autoprefixer',
  'rollup',
  'esbuild',
  'uuid',
  'semver',
  'glob',
  'rimraf',
  'mkdirp',
  'minimist',
  'yargs',
  'nodemon',
  'concurrently',
  'cross-env',
  'chokidar',
  'fast-glob',
];

export function getTrustedPackages(ecosystem: Ecosystem): string[] {
  if (ecosystem === 'npm') {
    return POPULAR_NPM_PACKAGES;
  }
  return POPULAR_PYPI_PACKAGES;
}

export interface FindClosestResult {
  candidate: TyposquattingCandidate | null;
  exactMatch: boolean;
}

export function findClosestLegitimatePackage(
  packageName: string,
  ecosystem: Ecosystem,
  maxDistanceThreshold?: number
): FindClosestResult {
  const norm = packageName.trim().toLowerCase();
  const trusted = getTrustedPackages(ecosystem);
  const threshold = maxDistanceThreshold ?? lengthBasedThreshold(norm);

  // Check exact match first
  for (const official of trusted) {
    if (official.toLowerCase() === norm) {
      return {
        candidate: {
          name: official,
          distance: 0,
          similarity: 1,
        },
        exactMatch: true,
      };
    }
  }

  let bestCandidate: TyposquattingCandidate | null = null;
  let minDistance = Infinity;

  for (const official of trusted) {
    const dist = damerauLevenshteinDistance(norm, official);
    if (dist <= threshold && dist < minDistance) {
      minDistance = dist;
      bestCandidate = {
        name: official,
        distance: dist,
        similarity: calculateSimilarity(norm, official, dist),
      };
    }
  }

  return {
    candidate: bestCandidate,
    exactMatch: false,
  };
}

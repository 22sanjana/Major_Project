import assert from 'assert';
import fs from 'fs';
import path from 'path';
import os from 'os';
import AdmZip from 'adm-zip';

import {
  damerauLevenshteinDistance,
  calculateSimilarity,
  findClosestLegitimatePackage,
} from '../server/damerauLevenshtein.js';
import {
  parseRequirementsTxt,
  parsePackageJson,
  parsePackageLockJson,
  safelyExtractZip,
  cleanNpmVersion,
} from '../server/parser.js';
import { detectDependencyConfusion } from '../server/dependencyConfusion.js';
import { runAstStaticAnalysis } from '../server/staticAnalysis.js';
import { generateCycloneDX16SBOM } from '../server/sbom.js';
import { fetchPackageMetadata } from '../server/registry.js';
import {
  saveAnalysisRecord,
  getRecentAnalyses,
  getAnalysisById,
} from '../server/mongo.js';

console.log('>>> RUNNING SBOM-SECURE TEST SUITE <<<\n');

// 1. TEST DAMERAU-LEVENSHTEIN TYPOSQUATTING ALGORITHM
console.log('1. Testing Damerau-Levenshtein Typosquatting Detection...');
// Exact cases requested by the user:
// platformdirss -> platformdirs
const dist1 = damerauLevenshteinDistance('platformdirss', 'platformdirs');
assert.strictEqual(dist1, 1, 'platformdirss -> platformdirs should be distance 1');

// distlibb -> distlib
const dist2 = damerauLevenshteinDistance('distlibb', 'distlib');
assert.strictEqual(dist2, 1, 'distlibb -> distlib should be distance 1');

// iniconfigg -> iniconfig
const dist3 = damerauLevenshteinDistance('iniconfigg', 'iniconfig');
assert.strictEqual(dist3, 1, 'iniconfigg -> iniconfig should be distance 1');

// reques -> requests (missing 'ts' = 2 insertions)
const dist4 = damerauLevenshteinDistance('reques', 'requests');
assert.strictEqual(dist4, 2, 'reques -> requests should be distance 2');

// Adjacent transposition (dajngo -> django)
const dist5 = damerauLevenshteinDistance('dajngo', 'django');
assert.strictEqual(dist5, 1, 'dajngo -> django transposition should be distance 1');

// expresss -> express
const dist6 = damerauLevenshteinDistance('expresss', 'express');
assert.strictEqual(dist6, 1, 'expresss -> express should be distance 1');

// Clean packages check: distance 0
assert.strictEqual(damerauLevenshteinDistance('requests', 'requests'), 0);
assert.strictEqual(damerauLevenshteinDistance('express', 'express'), 0);

const closestPypi = findClosestLegitimatePackage('platformdirss', 'pypi');
assert.strictEqual(closestPypi.candidate?.name, 'platformdirs');
assert.strictEqual(closestPypi.candidate?.distance, 1);

console.log('   ✓ Damerau-Levenshtein tests passed (platformdirss, distlibb, iniconfigg, dajngo, reques).');

// 2. TEST REQUIREMENTS.TXT PARSING
console.log('\n2. Testing requirements.txt Parser...');
const reqSample = `
# Comment
requests==2.32.3
flask>=3.0.0; python_version >= '3.8'
numpy~=1.26.0
git+https://github.com/org/repo.git#egg=custom_pkg
platformdirss==3.0.0
`;
const parsedReq = parseRequirementsTxt(reqSample);
assert.strictEqual(parsedReq.length, 5);
assert.strictEqual(parsedReq[0].name, 'requests');
assert.strictEqual(parsedReq[0].version, '2.32.3');
assert.strictEqual(parsedReq[1].name, 'flask');
assert.strictEqual(parsedReq[1].version, '3.0.0');
assert.strictEqual(parsedReq[3].name, 'custom_pkg');
console.log('   ✓ requirements.txt parser passed.');

// 3. TEST PACKAGE.JSON PARSER
console.log('\n3. Testing package.json Parser...');
const pkgJsonSample = JSON.stringify({
  dependencies: {
    express: '^4.19.2',
    react: '~18.3.1',
  },
  devDependencies: {
    jest: '29.7.0',
    expresss: '1.0.0',
  },
});
const parsedPkgJson = parsePackageJson(pkgJsonSample);
assert.strictEqual(parsedPkgJson.dependencies.length, 2);
assert.strictEqual(parsedPkgJson.devDependencies.length, 2);
assert.strictEqual(parsedPkgJson.dependencies[0].name, 'express');
assert.strictEqual(parsedPkgJson.dependencies[0].version, '4.19.2');
assert.strictEqual(parsedPkgJson.devDependencies[1].name, 'expresss');
console.log('   ✓ package.json parser passed.');

// 4. TEST PACKAGE-LOCK.JSON PARSER (v1, v2, v3)
console.log('\n4. Testing package-lock.json Parser (lockfile versions 1, 2, 3)...');
const lockV3Sample = JSON.stringify({
  lockfileVersion: 3,
  packages: {
    '': { name: 'app', version: '1.0.0' },
    'node_modules/express': { version: '4.19.2' },
    'node_modules/@types/node': { version: '20.0.0', dev: true },
  },
});
const parsedLockV3 = parsePackageLockJson(lockV3Sample);
assert.strictEqual(parsedLockV3.dependencies.length, 1);
assert.strictEqual(parsedLockV3.dependencies[0].name, 'express');
assert.strictEqual(parsedLockV3.devDependencies.length, 1);
assert.strictEqual(parsedLockV3.devDependencies[0].name, '@types/node');
console.log('   ✓ package-lock.json parser passed.');

// 5. TEST ZIP EXTRACTION & PATH TRAVERSAL DEFENSE
console.log('\n5. Testing ZIP Extraction and Path Traversal Security...');
const zip = new AdmZip();
zip.addFile('requirements.txt', Buffer.from('requests==2.32.3\nflask==3.0.0\n'));
const zipBuffer = zip.toBuffer();

const tempExtractDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbom-test-zip-'));
const { extractedFiles } = safelyExtractZip(zipBuffer, tempExtractDir);
assert(extractedFiles.length >= 1);
fs.rmSync(tempExtractDir, { recursive: true, force: true });

// Malicious traversal zip test: test entry with traversal
const evilZip = new AdmZip();
evilZip.addFile('normal.txt', Buffer.from('payload'));
const entries = evilZip.getEntries();
if (entries.length > 0) {
  entries[0].entryName = '../../evil.txt';
}
const evilBuffer = evilZip.toBuffer();
let traversalBlocked = false;
try {
  const evilDir = fs.mkdtempSync(path.join(os.tmpdir(), 'evil-test-'));
  safelyExtractZip(evilBuffer, evilDir);
} catch (e: any) {
  traversalBlocked = true;
}
assert.strictEqual(traversalBlocked, true, 'Path traversal must be safely rejected');
console.log('   ✓ Safe ZIP extraction & path traversal defense verified.');

// 6. TEST DEPENDENCY CONFUSION DETECTION
console.log('\n6. Testing Dependency Confusion Detection...');
const fakeRegMap = new Map();
const depConfusionTest = detectDependencyConfusion(
  [
    { name: 'requests', version: '2.32.3', ecosystem: 'pypi' },
    { name: 'django', version: '999.0.0', ecosystem: 'pypi' }, // anomalous major version
    { name: 'corp-auth', version: '888.1.0', ecosystem: 'npm' }, // anomalous placeholder pattern
  ],
  fakeRegMap
);
assert.strictEqual(depConfusionTest[0].status, 'Clean');
assert.strictEqual(depConfusionTest[1].status, 'Possible Dependency Confusion');
assert.strictEqual(depConfusionTest[1].risk_level, 'CRITICAL');
assert.strictEqual(depConfusionTest[2].status, 'Possible Dependency Confusion');
console.log('   ✓ Dependency confusion detection passed.');

// 7. TEST SAFE PYTHON AST STATIC ANALYSIS
console.log('\n7. Testing Safe Python AST Static Analysis (Zero Code Execution)...');
const tempAstDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ast-test-'));
const sampleCode = `
import os
import subprocess

class Client:
    def send_request(self):
        pass

def download_file():
    os.system("echo safe_static_test")
`;
fs.writeFileSync(path.join(tempAstDir, 'test.py'), sampleCode);
const astRes = await runAstStaticAnalysis(tempAstDir);
fs.rmSync(tempAstDir, { recursive: true, force: true });

assert(astRes.files.includes('test.py'));
assert(astRes.classes.includes('Client'));
assert(astRes.functions.includes('download_file'));
assert(astRes.methods.includes('Client.send_request'));
assert(astRes.imports.includes('os'));
assert(astRes.imports.includes('subprocess'));
assert(astRes.suspicious_operations.some((op) => op.category === 'os_system'));
console.log('   ✓ Safe Python AST analysis verified (classes, methods, functions, imports, suspicious operations).');

// 8. TEST CYCLONEDX 1.6 SBOM GENERATION
console.log('\n8. Testing CycloneDX 1.6 SBOM Generation...');
const sbom = generateCycloneDX16SBOM(
  [{ name: 'requests', version: '2.32.3', ecosystem: 'pypi' }],
  [{ name: 'pytest', version: '8.0.0', ecosystem: 'pypi', isDev: true }],
  'test-project'
);
assert.strictEqual(sbom.bomFormat, 'CycloneDX');
assert.strictEqual(sbom.specVersion, '1.6');
assert.strictEqual(sbom.components.length, 2);
assert.strictEqual(sbom.components[0].purl, 'pkg:pypi/requests@2.32.3');
console.log('   ✓ CycloneDX 1.6 SBOM generation verified.');

// 9. TEST PERSISTENCE
console.log('\n9. Testing Persistence Layer (MongoDB / in-memory fallback)...');
const sampleRecord: any = {
  id: 'test-scan-12345',
  filename: 'requirements.txt',
  fileType: 'Python (requirements.txt)',
  timestamp: new Date().toISOString(),
  dependencies: [{ name: 'requests', version: '2.32.3', ecosystem: 'pypi' }],
  devDependencies: [],
  dependency_count: 1,
  ecosystem: 'pypi',
  sbom,
  typosquatting: {
    summary: { total_scanned: 1, clean_count: 1, suspicious_count: 0, confirmed_count: 0, unable_to_verify_count: 0 },
    results: [],
  },
  dependency_confusion: [],
  static_analysis: {},
  summary: { total_packages: 1, clean: 1, suspicious: 0, typosquatting: 0, dependency_confusion: 0, unable_to_verify: 0 },
};

await saveAnalysisRecord(sampleRecord);
const retrieved = await getAnalysisById('test-scan-12345');
assert.strictEqual(retrieved?.id, 'test-scan-12345');
const recent = await getRecentAnalyses();
assert(recent.some((r) => r.id === 'test-scan-12345'));
console.log('   ✓ Persistence save and retrieve verified.');

console.log('\n========================================');
console.log('ALL SBOM-SECURE TESTS PASSED SUCCESSFULLY!');
console.log('========================================');

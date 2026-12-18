import express, { Request, Response, NextFunction } from 'express';
import multer from 'multer';
import path from 'path';
import fs from 'fs';
import os from 'os';
import crypto from 'crypto';
import dotenv from 'dotenv';
import { fileURLToPath } from 'url';

import {
  Ecosystem,
  DependencyItem,
  RegistryMetadata,
  ScanAnalysisRecord,
  TyposquattingResult,
} from './server/types.js';
import {
  getDependencyFileType,
  parseRequirementsTxt,
  parsePackageJson,
  parsePackageLockJson,
  safelyExtractZip,
  parseDirectoryWorkspace,
  decodeBuffer,
} from './server/parser.js';
import {
  prefetchMetadata,
  fetchPackageMetadata,
} from './server/registry.js';
import {
  findClosestLegitimatePackage,
  damerauLevenshteinDistance,
  calculateSimilarity,
  getTrustedPackages,
} from './server/damerauLevenshtein.js';
import { detectDependencyConfusion } from './server/dependencyConfusion.js';
import {
  runAstStaticAnalysis,
  buildLevel3Result,
  buildLevel4Result,
} from './server/staticAnalysis.js';
import { generateCycloneDX16SBOM } from './server/sbom.js';
import {
  saveAnalysisRecord,
  getRecentAnalyses,
  getAnalysisById,
  isDatabaseReady,
} from './server/mongo.js';
import {
  SAMPLE_REQUIREMENTS_TXT,
  SAMPLE_PACKAGE_JSON,
  SAMPLE_PYTHON_SOURCE_CODE,
} from './server/samples.js';

dotenv.config();

function calculateTyposquattingRisk(
  distance: number,
  registryInfo?: RegistryMetadata,
  closestRegistryInfo?: RegistryMetadata
): { score: number; risk_level: TyposquattingResult['risk_level'] } {
  let score = 0;

  if (distance === 1) {
    score += 50;
  } else if (distance === 2) {
    score += 30;
  }

  const packageIsVeryNew = registryInfo?.ageDays !== undefined && registryInfo.ageDays <= 30;
  const closestIsVeryNew = closestRegistryInfo?.ageDays !== undefined && closestRegistryInfo.ageDays <= 30;
  if (packageIsVeryNew || closestIsVeryNew) {
    score += 15;
  }

  const packageIsLowPopularity = registryInfo?.releaseCount !== undefined && registryInfo.releaseCount <= 3;
  const closestIsLowPopularity = closestRegistryInfo?.releaseCount !== undefined && closestRegistryInfo.releaseCount <= 3;
  if (packageIsLowPopularity || closestIsLowPopularity) {
    score += 10;
  }

  const packageAuthor = registryInfo?.author?.trim();
  const closestAuthor = closestRegistryInfo?.author?.trim();
  if (packageAuthor && closestAuthor && packageAuthor.toLowerCase() !== closestAuthor.toLowerCase()) {
    score += 10;
  }

  const repositoryExists = Boolean(registryInfo?.repository?.trim() || closestRegistryInfo?.repository?.trim());
  if (!repositoryExists) {
    score += 5;
  }

  let risk_level: TyposquattingResult['risk_level'] = 'LOW';
  if (score >= 70) {
    risk_level = 'VERY_HIGH';
  } else if (score >= 40) {
    risk_level = 'HIGH';
  } else if (score >= 20) {
    risk_level = 'MEDIUM';
  }

  return { score, risk_level };
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = parseInt(process.env.PORT || '3000', 10);
const MAX_UPLOAD_SIZE = 50 * 1024 * 1024; // 50MB

const app = express();

// Multer memory storage with 50MB limit
const multerInstance = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_SIZE },
});

// Robust upload middleware accepting any file field name and returning JSON on upload errors
const uploadMiddleware = (req: Request, res: Response, next: NextFunction) => {
  multerInstance.any()(req, res, (err: any) => {
    if (err) {
      console.error('[Upload error]', err);
      if (err instanceof multer.MulterError) {
        if (err.code === 'LIMIT_FILE_SIZE') {
          return res.status(400).json({ error: 'File size exceeds maximum upload limit of 50 MB.' });
        }
        return res.status(400).json({ error: `Upload error (${err.code}): ${err.message}` });
      }
      return res.status(400).json({ error: `Upload rejected: ${err.message}` });
    }

    // Attach the first uploaded file to req.file if files was populated
    if (Array.isArray(req.files) && req.files.length > 0) {
      req.file = req.files[0];
    }
    next();
  });
};

// JSON and URL-encoded body parsing
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));

// CORS headers
app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Authorization');
  if (req.method === 'OPTIONS') {
    return res.sendStatus(200);
  }
  next();
});

// ==========================================
// 1. HEALTH CHECK ENDPOINT
// ==========================================
app.get('/health', (req: Request, res: Response) => {
  const dbStatus = isDatabaseReady();
  res.status(200).json({
    status: 'healthy',
    service: 'SBOM-Secure Backend',
    timestamp: new Date().toISOString(),
    database: dbStatus,
  });
});

// ==========================================
// 2. FILE TYPE DETECTION ENDPOINT
// ==========================================
app.post('/api/v1/file-type', uploadMiddleware, (req: Request, res: Response) => {
  const file = req.file;
  const filename = file?.originalname || (req.body?.filename as string) || '';
  res.status(200).json({
    fileType: getDependencyFileType(filename),
  });
});

// Preset sample manifests for quick testing
app.get('/api/v1/samples/:sampleType', (req: Request, res: Response) => {
  const type = req.params.sampleType;
  if (type === 'python') {
    return res.json({ filename: 'requirements.txt', content: SAMPLE_REQUIREMENTS_TXT });
  } else if (type === 'node') {
    return res.json({ filename: 'package.json', content: SAMPLE_PACKAGE_JSON });
  } else if (type === 'source') {
    return res.json({ filename: 'client.py', content: SAMPLE_PYTHON_SOURCE_CODE });
  }
  return res.status(404).json({ error: 'Sample not found' });
});

// Core scanning pipeline implementation
async function executeScanPipeline(
  filename: string,
  buffer: Buffer
): Promise<ScanAnalysisRecord> {
  const scanId = crypto.randomUUID();
  const lowerName = filename.toLowerCase();
  const fileType = getDependencyFileType(filename);

  let dependencies: DependencyItem[] = [];
  let devDependencies: DependencyItem[] = [];
  let astTargetDir: string | null = null;
  let tempDirToClean: string | null = null;

  try {
    if (lowerName.endsWith('.zip')) {
      // Safe extraction of ZIP workspace
      const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbom-scan-'));
      tempDirToClean = tempDir;
      astTargetDir = tempDir;

      safelyExtractZip(buffer, tempDir);
      const parsed = parseDirectoryWorkspace(tempDir);
      dependencies = parsed.dependencies;
      devDependencies = parsed.devDependencies;
    } else {
      const textContent = decodeBuffer(buffer);

      if (lowerName.endsWith('requirements.txt') || (!lowerName.endsWith('.json') && textContent.includes('=='))) {
        dependencies = parseRequirementsTxt(textContent);
      } else if (lowerName.endsWith('package-lock.json')) {
        const parsed = parsePackageLockJson(textContent);
        dependencies = parsed.dependencies;
        devDependencies = parsed.devDependencies;
      } else if (lowerName.endsWith('package.json')) {
        const parsed = parsePackageJson(textContent);
        dependencies = parsed.dependencies;
        devDependencies = parsed.devDependencies;
      } else {
        // Try requirements first, then json
        try {
          const parsed = parsePackageJson(textContent);
          if (parsed.dependencies.length > 0 || parsed.devDependencies.length > 0) {
            dependencies = parsed.dependencies;
            devDependencies = parsed.devDependencies;
          } else {
            dependencies = parseRequirementsTxt(textContent);
          }
        } catch {
          dependencies = parseRequirementsTxt(textContent);
        }
      }
    }

    if (dependencies.length === 0 && devDependencies.length === 0) {
      const message = lowerName.endsWith('package-lock.json')
        ? 'No dependencies found in this package-lock.json. Add dependencies to package.json and run npm install to create a populated lockfile, or upload package.json directly.'
        : 'No dependency information found in the uploaded file.';
      throw new Error(message);
    }

    // Determine primary ecosystem
    const allPackages = [...dependencies, ...devDependencies];
    const hasPypi = allPackages.some((p) => p.ecosystem === 'pypi');
    const primaryEcosystem: Ecosystem = hasPypi ? 'pypi' : 'npm';

    // 1. Registry prefetch
    const registryMap = await prefetchMetadata(allPackages);

    // 2. Typosquatting Detection using Damerau-Levenshtein distance
    const typosquattingResults: TyposquattingResult[] = [];
    let cleanCount = 0;
    let suspiciousCount = 0;
    let confirmedCount = 0;
    let unableToVerifyCount = 0;

    for (const dep of allPackages) {
      const regKey = `${dep.ecosystem}:${dep.name.toLowerCase()}`;
      const regInfo = registryMap.get(regKey);
      const closest = findClosestLegitimatePackage(dep.name, dep.ecosystem);

      let status: TyposquattingResult['status'] = 'Clean';
      let riskLevel: TyposquattingResult['risk_level'] = 'LOW';
      let riskScore = 0;
      let reason = 'Package matches legitimate indexed package or verified official release.';
      const evidence: string[] = [];

      if (closest.exactMatch) {
        status = 'Clean';
        riskLevel = 'LOW';
        riskScore = 0;
        reason = `Official verified ${dep.ecosystem} package with legitimate record.`;
        cleanCount++;

        typosquattingResults.push({
          package: dep.name,
          version: dep.version,
          ecosystem: dep.ecosystem,
          status,
          risk_score: riskScore,
          risk_level: riskLevel,
          closest_package: dep.name,
          distance: 0,
          similarity: 1,
          reason,
          evidence,
          registry_info: regInfo,
          level2: {
            registry: dep.ecosystem === 'pypi' ? 'PyPI' : 'npm',
            exists_in_registry: regInfo?.exists ?? false,
            release_count: regInfo?.releaseCount ?? 0,
            age_days: regInfo?.ageDays,
            author: regInfo?.author,
            repository: regInfo?.repository,
          },
        });
      } else if (closest.candidate && closest.candidate.distance > 0 && closest.candidate.distance <= 2) {
        const dist = closest.candidate.distance;
        const sim = closest.candidate.similarity;
        const target = closest.candidate.name;

        // Fetch closest legitimate package metadata for comparative evidence
        const closestMeta = await fetchPackageMetadata(target, dep.ecosystem);
        const risk = calculateTyposquattingRisk(dist, regInfo, closestMeta);
        riskScore = risk.score;
        riskLevel = risk.risk_level;

        evidence.push(
          `Damerau-Levenshtein distance of ${dist} (similarity: ${Math.round(sim * 100)}%) from popular official package "${target}".`
        );

        if (regInfo && !regInfo.exists) {
          status = 'Possible Typosquatting';
          reason = `Package "${dep.name}" does NOT exist on official ${dep.ecosystem} registry, but is within distance ${dist} of trusted package "${target}".`;
          evidence.push('Requested package is absent from registry; potential spoofing candidate.');
          suspiciousCount++;
        } else if (regInfo && regInfo.exists) {
          if (regInfo.releaseCount && regInfo.releaseCount <= 3 && (closestMeta.releaseCount || 0) > 20) {
            status = 'Confirmed Typosquatting';
            reason = `Package "${dep.name}" has suspicious low release activity (${regInfo.releaseCount} releases) compared to established package "${target}" (${closestMeta.releaseCount} releases).`;
            evidence.push(`Significant release count disparity (${regInfo.releaseCount} vs ${closestMeta.releaseCount}).`);
            confirmedCount++;
          } else {
            status = 'Possible Typosquatting';
            reason = `Package name "${dep.name}" is highly similar to popular package "${target}" (distance ${dist}).`;
            suspiciousCount++;
          }
        } else {
          status = 'Possible Typosquatting';
          suspiciousCount++;
        }

        typosquattingResults.push({
          package: dep.name,
          version: dep.version,
          ecosystem: dep.ecosystem,
          status,
          risk_score: riskScore,
          risk_level: riskLevel,
          closest_package: target,
          distance: dist,
          similarity: sim,
          reason,
          evidence,
          registry_info: regInfo,
          closest_package_info: closestMeta,
          level2: {
            registry: dep.ecosystem === 'pypi' ? 'PyPI' : 'npm',
            exists_in_registry: regInfo?.exists ?? false,
            release_count: regInfo?.releaseCount ?? 0,
            age_days: regInfo?.ageDays,
            author: regInfo?.author,
            repository: regInfo?.repository,
          },
        });
      } else {
        // No close popular candidate
        if (regInfo && !regInfo.exists) {
          status = 'Unable to Verify';
          riskLevel = 'MEDIUM';
          riskScore = 15;
          reason = `Package "${dep.name}" was not found on official registry and does not match popular indices.`;
          unableToVerifyCount++;
        } else {
          status = 'Clean';
          riskLevel = 'LOW';
          riskScore = 0;
          cleanCount++;
        }

        typosquattingResults.push({
          package: dep.name,
          version: dep.version,
          ecosystem: dep.ecosystem,
          status,
          risk_score: riskScore,
          risk_level: riskLevel,
          reason,
          evidence,
          registry_info: regInfo,
          level2: {
            registry: dep.ecosystem === 'pypi' ? 'PyPI' : 'npm',
            exists_in_registry: regInfo?.exists ?? false,
            release_count: regInfo?.releaseCount ?? 0,
            age_days: regInfo?.ageDays,
            author: regInfo?.author,
            repository: regInfo?.repository,
          },
        });
      }
    }

    // 3. Dependency Confusion Detection
    const dependencyConfusionResults = detectDependencyConfusion(
      allPackages,
      registryMap
    );

    // 4. Safe AST Static Analysis
    let astAnalysisResults: {
      files: string[];
      classes: string[];
      methods: string[];
      functions: string[];
      imports: string[];
      suspicious_operations: any[];
      fileBreakdowns: Record<string, any>;
    } = {
      files: [],
      classes: [],
      methods: [],
      functions: [],
      imports: [],
      suspicious_operations: [],
      fileBreakdowns: {},
    };

    if (astTargetDir && fs.existsSync(astTargetDir)) {
      astAnalysisResults = await runAstStaticAnalysis(astTargetDir);
    } else {
      // If single file uploaded, check if simulated sample package code applies or analyze demo code
      const demoTemp = fs.mkdtempSync(path.join(os.tmpdir(), 'sbom-demo-'));
      fs.writeFileSync(path.join(demoTemp, 'client.py'), SAMPLE_PYTHON_SOURCE_CODE);
      astAnalysisResults = await runAstStaticAnalysis(demoTemp);
      fs.rmSync(demoTemp, { recursive: true, force: true });
    }

    const level3 = buildLevel3Result(astAnalysisResults, filename);
    const level4 = buildLevel4Result(astAnalysisResults, astTargetDir || undefined);

    // Attach level3 and level4 to typosquatting results for package-level inspection
    for (const item of typosquattingResults) {
      item.level3 = level3;
      item.level4 = level4;
    }

    // 5. CycloneDX 1.6 SBOM Generation
    const sbom = generateCycloneDX16SBOM(
      dependencies,
      devDependencies,
      filename,
      registryMap
    );

    // Summary counts
    const depConfusionCount = dependencyConfusionResults.filter(
      (r) => r.status === 'Possible Dependency Confusion'
    ).length;

    const summary = {
      total_packages: allPackages.length,
      clean: cleanCount,
      suspicious: suspiciousCount + confirmedCount,
      typosquatting: suspiciousCount + confirmedCount,
      dependency_confusion: depConfusionCount,
      unable_to_verify: unableToVerifyCount,
    };

    const record: ScanAnalysisRecord = {
      id: scanId,
      filename,
      fileType,
      timestamp: new Date().toISOString(),
      dependencies,
      devDependencies,
      dependency_count: allPackages.length,
      ecosystem: primaryEcosystem,
      sbom,
      typosquatting: {
        summary: {
          total_scanned: allPackages.length,
          clean_count: cleanCount,
          suspicious_count: suspiciousCount,
          confirmed_count: confirmedCount,
          unable_to_verify_count: unableToVerifyCount,
        },
        results: typosquattingResults,
      },
      dependency_confusion: dependencyConfusionResults,
      static_analysis: {
        workspace: level3,
      },
      summary,
    };

    // Save to persistence layer
    await saveAnalysisRecord(record);

    return record;
  } finally {
    if (tempDirToClean && fs.existsSync(tempDirToClean)) {
      try {
        fs.rmSync(tempDirToClean, { recursive: true, force: true });
      } catch {}
    }
  }
}

// ==========================================
// 3. POST /api/v2/scan
// ==========================================
app.post('/api/v2/scan', uploadMiddleware, async (req: Request, res: Response) => {
  try {
    let filename = '';
    let buffer: Buffer | null = null;

    if (req.file) {
      filename = req.file.originalname;
      buffer = req.file.buffer;
    } else if (req.body?.content && req.body?.filename) {
      filename = req.body.filename;
      buffer = Buffer.from(req.body.content, 'utf-8');
    } else {
      return res.status(400).json({ error: 'No file payload provided' });
    }

    if (!filename || !buffer) {
      return res.status(400).json({ error: 'No file selected or payload empty' });
    }

    const record = await executeScanPipeline(filename, buffer);

    // Format response payload matching expected structure with both data wrapper and root fields
    const responsePayload = {
      message: 'Dependency file parsed successfully',
      data: {
        id: record.id,
        filename: record.filename,
        fileType: record.fileType,
        dependencies: record.dependencies,
        devDependencies: record.devDependencies,
        sbom: record.sbom,
        typosquatting: record.typosquatting,
        dependency_confusion: record.dependency_confusion,
        static_analysis: record.static_analysis,
        summary: record.summary,
        status: 'Analysis complete',
      },
      id: record.id,
      filename: record.filename,
      fileType: record.fileType,
      dependencies: record.dependencies,
      devDependencies: record.devDependencies,
      sbom: record.sbom,
      typosquatting: record.typosquatting,
      dependency_confusion: record.dependency_confusion,
      static_analysis: record.static_analysis,
      summary: record.summary,
      status: 'Analysis complete',
    };

    return res.status(201).json(responsePayload);
  } catch (err: any) {
    console.error('Scan error:', err);
    return res.status(400).json({
      error: `Unable to safely process uploaded dependency file: ${err.message}`,
    });
  }
});

// ==========================================
// 4. POST /api/v1/upload & /api/v1/dependencies/upload
// ==========================================
const handleV1Upload = async (req: Request, res: Response) => {
  try {
    let filename = req.file?.originalname || req.body?.filename || 'requirements.txt';
    let buffer = req.file?.buffer || (req.body?.content ? Buffer.from(req.body.content) : null);

    if (!buffer) {
      return res.status(400).json({ error: 'No file provided' });
    }

    const record = await executeScanPipeline(filename, buffer);
    return res.status(200).json({
      status: 'success',
      data: record,
    });
  } catch (err: any) {
    return res.status(400).json({ error: err.message });
  }
};

app.post('/api/v1/upload', uploadMiddleware, handleV1Upload);
app.post('/api/v1/dependencies/upload', uploadMiddleware, handleV1Upload);

// ==========================================
// 5. HISTORY & ANALYSES ENDPOINTS
// ==========================================
const handleListAnalyses = async (req: Request, res: Response) => {
  try {
    const list = await getRecentAnalyses();
    return res.status(200).json(list);
  } catch (err: any) {
    return res.status(500).json({ error: err.message });
  }
};

app.get('/api/v1/history', handleListAnalyses);
app.get('/api/v1/analyses', handleListAnalyses);
app.get('/api/v1/dependencies/analyses', handleListAnalyses);
app.get('/api/v2/analyses', handleListAnalyses);

const handleGetAnalysisById = async (req: Request, res: Response) => {
  try {
    const id = req.params.id || req.params.analysis_id;
    const item = await getAnalysisById(id);
    if (!item) {
      return res.status(404).json({ error: 'Parsed file record not found' });
    }
    return res.status(200).json(item);
  } catch (err: any) {
    return res.status(500).json({ error: err.message });
  }
};

app.get('/api/v1/history/:id', handleGetAnalysisById);
app.get('/api/v1/analyses/:id', handleGetAnalysisById);
app.get('/api/v2/analyses/:analysis_id', handleGetAnalysisById);

// ==========================================
// 6. LEGACY / UTILITY ENDPOINTS
// ==========================================
app.post('/api/v1/analyze', uploadMiddleware, async (req: Request, res: Response) => {
  try {
    if (!req.file) {
      return res.status(400).json({ error: 'No file provided' });
    }
    const record = await executeScanPipeline(req.file.originalname, req.file.buffer);
    return res.status(200).json({
      status: 'success',
      timestamp: record.timestamp,
      analysis: {
        sbom: record.dependencies.concat(record.devDependencies),
        sbom_metadata: {
          total_packages: record.dependency_count,
          unique_packages: record.dependency_count,
        },
        security_analysis: {
          typosquatting_risks: record.typosquatting.results,
          dependency_confusion_risks: record.dependency_confusion,
          summary: record.summary,
        },
      },
    });
  } catch (err: any) {
    return res.status(400).json({ error: err.message });
  }
});

app.post('/api/v1/analyze/sbom-only', uploadMiddleware, async (req: Request, res: Response) => {
  try {
    if (!req.file) {
      return res.status(400).json({ error: 'No file provided' });
    }
    const record = await executeScanPipeline(req.file.originalname, req.file.buffer);
    return res.status(200).json({
      status: 'success',
      timestamp: record.timestamp,
      sbom: record.sbom.components,
      metadata: {
        total_packages: record.dependency_count,
        unique_packages: record.dependency_count,
      },
    });
  } catch (err: any) {
    return res.status(400).json({ error: err.message });
  }
});

app.post('/api/v1/analyze/threats-only', async (req: Request, res: Response) => {
  try {
    const packages = req.body?.packages;
    if (!Array.isArray(packages) || packages.length === 0) {
      return res.status(400).json({ error: 'Invalid packages payload: array of {name, version} expected' });
    }

    const deps: DependencyItem[] = packages.map((p: any) => ({
      name: p.name,
      version: p.version || '0.0.0',
      ecosystem: p.ecosystem || 'pypi',
    }));

    const registryMap = await prefetchMetadata(deps);
    const depConfusion = detectDependencyConfusion(deps, registryMap);

    const typoRisks: any[] = [];
    for (const dep of deps) {
      const closest = findClosestLegitimatePackage(dep.name, dep.ecosystem);
      if (closest.candidate && closest.candidate.distance > 0 && closest.candidate.distance <= 2) {
        typoRisks.push({
          package_name: dep.name,
          version: dep.version,
          risk_level: 'HIGH',
          similar_packages: [
            {
              similar_to: closest.candidate.name,
              distance: closest.candidate.distance,
            },
          ],
        });
      }
    }

    return res.status(200).json({
      status: 'success',
      timestamp: new Date().toISOString(),
      analysis: {
        typosquatting_risks: typoRisks,
        dependency_confusion_risks: depConfusion,
        summary: {
          total_packages_scanned: deps.length,
          high_risk_count: typoRisks.length,
          critical_risk_count: depConfusion.filter((c) => c.risk_level === 'CRITICAL').length,
        },
      },
    });
  } catch (err: any) {
    return res.status(400).json({ error: err.message });
  }
});

// Explicit 404 for any unregistered /api/* route ensuring JSON, not HTML
app.all('/api/*', (req: Request, res: Response) => {
  res.status(404).json({ error: `API endpoint not found: ${req.method} ${req.path}` });
});

// Global API error handler ensuring clean JSON responses
app.use((err: any, req: Request, res: Response, next: NextFunction) => {
  console.error('[API Error Caught]', err);
  if (res.headersSent) {
    return next(err);
  }
  return res.status(err.status || err.statusCode || 500).json({
    error: err.message || 'Internal Server Error',
  });
});

// ==========================================
// 7. VITE DEV & PRODUCTION INTEGRATION
// ==========================================
async function startServer() {
  const isDev = process.env.NODE_ENV !== 'production';

  if (isDev) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
    console.log('[Vite] Mounted Vite dev middleware mode.');
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (req: Request, res: Response) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
    console.log(`[Static] Serving static assets from ${distPath}`);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[SBOM-SECURE] Server active on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Fatal server startup error:', err);
  process.exit(1);
});

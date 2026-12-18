import { spawn } from 'child_process';
import path from 'path';
import { fileURLToPath } from 'url';
import fs from 'fs';
import { StaticAnalysisResult, SourceStructureResult, SuspiciousOperation } from './types.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export async function runAstStaticAnalysis(
  targetDirOrFile: string
): Promise<{
  files: string[];
  classes: string[];
  methods: string[];
  functions: string[];
  imports: string[];
  suspicious_operations: SuspiciousOperation[];
  fileBreakdowns: Record<string, any>;
}> {
  const scriptPath = path.resolve(__dirname, 'pythonAstAnalyzer.py');

  return new Promise((resolve) => {
    try {
      const child = spawn('python3', [scriptPath, targetDirOrFile]);
      let stdout = '';
      let stderr = '';

      child.stdout.on('data', (data) => {
        stdout += data.toString();
      });

      child.stderr.on('data', (data) => {
        stderr += data.toString();
      });

      child.on('close', (code) => {
        if (code !== 0 || !stdout.trim()) {
          resolve(fallbackStaticScan(targetDirOrFile));
          return;
        }

        try {
          const parsed = JSON.parse(stdout);
          const allFiles: string[] = [];
          const allClasses = new Set<string>();
          const allMethods = new Set<string>();
          const allFunctions = new Set<string>();
          const allImports = new Set<string>();
          const allSuspicious: SuspiciousOperation[] = [];
          const breakdowns: Record<string, any> = {};

          if (Array.isArray(parsed)) {
            for (const item of parsed) {
              if (item.file) allFiles.push(item.file);
              (item.classes || []).forEach((c: string) => allClasses.add(c));
              (item.methods || []).forEach((m: string) => allMethods.add(m));
              (item.functions || []).forEach((f: string) => allFunctions.add(f));
              (item.imports || []).forEach((i: string) => allImports.add(i));
              if (Array.isArray(item.suspicious_operations)) {
                allSuspicious.push(...item.suspicious_operations);
              }
              breakdowns[item.file] = item;
            }
          }

          resolve({
            files: allFiles,
            classes: Array.from(allClasses).sort(),
            methods: Array.from(allMethods).sort(),
            functions: Array.from(allFunctions).sort(),
            imports: Array.from(allImports).sort(),
            suspicious_operations: allSuspicious,
            fileBreakdowns: breakdowns,
          });
        } catch {
          resolve(fallbackStaticScan(targetDirOrFile));
        }
      });

      child.on('error', () => {
        resolve(fallbackStaticScan(targetDirOrFile));
      });
    } catch {
      resolve(fallbackStaticScan(targetDirOrFile));
    }
  });
}

/**
 * Fallback static scanner in TypeScript if Python is not invoked,
 * inspecting files statically via Regex patterns without code execution.
 */
function fallbackStaticScan(targetPath: string): {
  files: string[];
  classes: string[];
  methods: string[];
  functions: string[];
  imports: string[];
  suspicious_operations: SuspiciousOperation[];
  fileBreakdowns: Record<string, any>;
} {
  const allFiles: string[] = [];
  const allClasses = new Set<string>();
  const allMethods = new Set<string>();
  const allFunctions = new Set<string>();
  const allImports = new Set<string>();
  const allSuspicious: SuspiciousOperation[] = [];
  const breakdowns: Record<string, any> = {};

  function scan(dir: string) {
    if (!fs.existsSync(dir)) return;
    const stats = fs.statSync(dir);
    if (stats.isFile()) {
      processFile(dir, path.basename(dir));
      return;
    }

    const entries = fs.readdirSync(dir);
    for (const entry of entries) {
      if (entry.startsWith('.') || entry === 'node_modules' || entry === '__pycache__') continue;
      const full = path.join(dir, entry);
      const entStat = fs.statSync(full);
      if (entStat.isDirectory()) {
        scan(full);
      } else if (entry.endsWith('.py') || entry.endsWith('.js') || entry.endsWith('.ts')) {
        const rel = path.relative(targetPath, full).replace(/\\/g, '/');
        processFile(full, rel);
      }
    }
  }

  function processFile(filePath: string, displayName: string) {
    allFiles.push(displayName);
    const content = fs.readFileSync(filePath, 'utf-8');
    const lines = content.split('\n');

    const fileClasses: string[] = [];
    const fileMethods: string[] = [];
    const fileFunctions: string[] = [];
    const fileImports: string[] = [];
    const fileSuspicious: SuspiciousOperation[] = [];

    let currentClass: string | null = null;

    lines.forEach((line, idx) => {
      const trimmed = line.trim();
      const lineNum = idx + 1;

      // Class declaration
      const classMatch = trimmed.match(/^class\s+([A-Za-z0-9_]+)/);
      if (classMatch) {
        currentClass = classMatch[1];
        allClasses.add(currentClass);
        fileClasses.push(currentClass);
      }

      // Def declaration
      const defMatch = trimmed.match(/^def\s+([A-Za-z0-9_]+)\s*\(/);
      if (defMatch) {
        const funcName = defMatch[1];
        if (currentClass && line.startsWith('    ')) {
          const methodName = `${currentClass}.${funcName}`;
          allMethods.add(methodName);
          fileMethods.push(methodName);
        } else {
          allFunctions.add(funcName);
          fileFunctions.push(funcName);
        }
      }

      // Imports
      const importMatch = trimmed.match(/^import\s+([A-Za-z0-9_,\s]+)/);
      if (importMatch) {
        const mod = importMatch[1].split(',')[0].trim();
        allImports.add(mod);
        fileImports.push(mod);
      }

      const fromMatch = trimmed.match(/^from\s+([A-Za-z0-9_.]+)\s+import/);
      if (fromMatch) {
        allImports.add(fromMatch[1]);
        fileImports.push(fromMatch[1]);
      }

      // Suspicious check
      if (trimmed.includes('subprocess.') || trimmed.includes('Popen(')) {
        const op: SuspiciousOperation = {
          category: 'subprocess',
          operation: 'subprocess',
          file: displayName,
          line: lineNum,
          snippet: trimmed,
        };
        allSuspicious.push(op);
        fileSuspicious.push(op);
      } else if (trimmed.includes('os.system') || trimmed.includes('os.popen')) {
        const op: SuspiciousOperation = {
          category: 'os_system',
          operation: 'os.system',
          file: displayName,
          line: lineNum,
          snippet: trimmed,
        };
        allSuspicious.push(op);
        fileSuspicious.push(op);
      } else if (trimmed.includes('eval(') || trimmed.includes('exec(')) {
        const op: SuspiciousOperation = {
          category: 'dynamic_execution',
          operation: 'eval/exec',
          file: displayName,
          line: lineNum,
          snippet: trimmed,
        };
        allSuspicious.push(op);
        fileSuspicious.push(op);
      }
    });

    breakdowns[displayName] = {
      file: displayName,
      classes: fileClasses,
      methods: fileMethods,
      functions: fileFunctions,
      imports: fileImports,
      suspicious_operations: fileSuspicious,
    };
  }

  scan(targetPath);

  return {
    files: allFiles,
    classes: Array.from(allClasses).sort(),
    methods: Array.from(allMethods).sort(),
    functions: Array.from(allFunctions).sort(),
    imports: Array.from(allImports).sort(),
    suspicious_operations: allSuspicious,
    fileBreakdowns: breakdowns,
  };
}

export function buildLevel3Result(
  astResult: {
    files: string[];
    classes: string[];
    methods: string[];
    functions: string[];
    imports: string[];
    suspicious_operations: SuspiciousOperation[];
  },
  packageName?: string
): StaticAnalysisResult {
  if (astResult.files.length === 0) {
    return {
      status: 'unavailable',
      files: [],
      classes: [],
      methods: [],
      functions: [],
      imports: [],
      suspicious_operations: [],
      unavailable_reason: 'No source files found in package root for static AST parsing.',
    };
  }

  return {
    status: 'completed',
    artifact_name: packageName || 'workspace',
    files: astResult.files,
    classes: astResult.classes,
    methods: astResult.methods,
    functions: astResult.functions,
    imports: astResult.imports,
    suspicious_operations: astResult.suspicious_operations,
    modules_count: astResult.files.length,
    classes_count: astResult.classes.length,
    functions_count: astResult.functions.length,
    methods_count: astResult.methods.length,
    imports_count: astResult.imports.length,
  };
}

export function buildLevel4Result(
  astResult: {
    files: string[];
    imports: string[];
    suspicious_operations: SuspiciousOperation[];
  },
  dirPath?: string
): SourceStructureResult {
  const catCounts: Record<string, number> = {
    subprocess: 0,
    os_system: 0,
    command_execution: 0,
    network_operations: 0,
    file_operations: 0,
    dynamic_execution: 0,
  };

  for (const op of astResult.suspicious_operations) {
    catCounts[op.category] = (catCounts[op.category] || 0) + 1;
  }

  const installHooks: string[] = [];
  if (dirPath && fs.existsSync(dirPath)) {
    try {
      const files = fs.readdirSync(dirPath);
      for (const f of files) {
        if (f === 'setup.py' || f === 'setup.cfg' || f === 'pyproject.toml') {
          installHooks.push(f);
        }
        if (f === 'package.json') {
          try {
            const pj = JSON.parse(fs.readFileSync(path.join(dirPath, f), 'utf-8'));
            if (pj.scripts?.preinstall) installHooks.push('npm:preinstall');
            if (pj.scripts?.postinstall) installHooks.push('npm:postinstall');
            if (pj.scripts?.install) installHooks.push('npm:install');
          } catch {}
        }
      }
    } catch {}
  }

  return {
    status: 'completed',
    files_count: astResult.files.length,
    directories_count: 1,
    config_files_count: installHooks.length,
    install_scripts_count: installHooks.length,
    imports_count: astResult.imports.length,
    indicators_count: astResult.suspicious_operations.length,
    indicators_by_category: catCounts,
    install_hooks: installHooks,
  };
}

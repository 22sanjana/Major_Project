import React, { useState, useEffect, useRef } from 'react';
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  FileText,
  UploadCloud,
  History,
  Download,
  Search,
  CheckCircle2,
  XCircle,
  ExternalLink,
  Code,
  Terminal,
  Package,
  Layers,
  RefreshCw,
  FileCode,
  Folder,
  ArrowRight,
  Eye,
  Info,
  ChevronRight,
  Sparkles,
  HelpCircle,
  Server,
  Database,
  FileCheck,
} from 'lucide-react';

interface DependencyItem {
  name: string;
  version: string;
  ecosystem: 'pypi' | 'npm' | 'generic';
  isDev?: boolean;
}

interface RegistryMetadata {
  exists: boolean;
  name: string;
  latestVersion?: string;
  summary?: string;
  description?: string;
  author?: string;
  license?: string;
  homepage?: string;
  repository?: string;
  releaseCount?: number;
  publishedAt?: string;
  ageDays?: number;
  releases?: string[];
}

interface SuspiciousOperation {
  category: string;
  operation: string;
  file: string;
  line?: number;
  snippet?: string;
}

interface StaticAnalysisResult {
  status: 'completed' | 'unavailable' | 'none';
  files: string[];
  classes: string[];
  methods: string[];
  functions: string[];
  imports: string[];
  suspicious_operations: SuspiciousOperation[];
  modules_count?: number;
  classes_count?: number;
  functions_count?: number;
  methods_count?: number;
  imports_count?: number;
  unavailable_reason?: string;
}

interface SourceStructureResult {
  status: 'completed' | 'unavailable' | 'none';
  files_count: number;
  directories_count: number;
  config_files_count: number;
  install_scripts_count: number;
  imports_count: number;
  indicators_count: number;
  indicators_by_category: Record<string, number>;
  install_hooks: string[];
}

interface TyposquattingResult {
  package: string;
  version: string;
  ecosystem: 'pypi' | 'npm' | 'generic';
  status: 'Clean' | 'Possible Typosquatting' | 'Confirmed Typosquatting' | 'Unable to Verify';
  risk_score?: number;
  risk_score_level?: 'Low' | 'Medium' | 'High' | 'Critical';
  risk_score_reasons?: Array<{ signal: string; points: number; detail: string }>;
  risk_score_disclaimer?: string;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'VERY_HIGH' | 'CRITICAL';
  closest_package?: string;
  distance?: number;
  similarity?: number;
  reason?: string;
  evidence?: string[];
  registry_info?: RegistryMetadata;
  closest_package_info?: RegistryMetadata;
  level2?: {
    registry: string;
    exists_in_registry: boolean;
    release_count: number;
    age_days?: number;
    author?: string;
    repository?: string;
  };
  level3?: StaticAnalysisResult;
  level4?: SourceStructureResult;
}

interface DependencyConfusionResult {
  package_name: string;
  version: string;
  ecosystem: 'pypi' | 'npm' | 'generic';
  status: 'Clean' | 'Possible Dependency Confusion' | 'Unable to Verify';
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  risk_flags: string[];
  evidence: string[];
  public_latest_version?: string;
  repository_mismatch?: boolean;
}

interface ScanData {
  id: string;
  filename: string;
  fileType: string;
  dependencies: DependencyItem[];
  devDependencies: DependencyItem[];
  sbom: any;
  typosquatting: {
    summary: {
      total_scanned: number;
      clean_count: number;
      suspicious_count: number;
      confirmed_count: number;
      unable_to_verify_count: number;
    };
    results: TyposquattingResult[];
  };
  dependency_confusion: DependencyConfusionResult[];
  static_analysis?: Record<string, StaticAnalysisResult>;
  summary: {
    total_packages: number;
    clean: number;
    suspicious: number;
    typosquatting: number;
    dependency_confusion: number;
    unable_to_verify: number;
  };
}

export default function App() {
  const [activeTab, setActiveTab] = useState<'scanner' | 'history' | 'methodology'>('scanner');
  const [file, setFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [loading, setLoading] = useState(false);
  const [scanStep, setScanStep] = useState<string>('');
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<ScanData | null>(null);
  const [selectedPackage, setSelectedPackage] = useState<TyposquattingResult | null>(null);
  const [filterQuery, setFilterQuery] = useState('');
  const [riskFilter, setRiskFilter] = useState<'ALL' | 'SUSPICIOUS' | 'CLEAN' | 'CONFUSION'>('ALL');
  const [historyList, setHistoryList] = useState<any[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [healthStatus, setHealthStatus] = useState<any>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);

  const clearScanResults = () => {
    setScanResult(null);
    setSelectedPackage(null);
  };

  // Fetch health check on mount
  useEffect(() => {
    fetch('/health')
      .then((res) => res.json())
      .then((data) => setHealthStatus(data))
      .catch(() => setHealthStatus({ status: 'offline' }));
  }, []);

  // Fetch scan history
  const fetchHistory = async () => {
    setHistoryLoading(true);
    try {
      const res = await fetch('/api/v2/analyses');
      if (res.ok) {
        const data = await res.json();
        setHistoryList(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      console.error('Failed to load history:', err);
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    if (activeTab === 'history') {
      fetchHistory();
    }
  }, [activeTab]);

  const handleDrag = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === 'dragenter' || e.type === 'dragover') {
      setDragActive(true);
    } else if (e.type === 'dragleave') {
      setDragActive(false);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      setFile(e.dataTransfer.files[0]);
      setError(null);
      clearScanResults();
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      setFile(e.target.files[0]);
      setError(null);
      clearScanResults();
    }
  };

  const loadSample = async (sampleType: 'python' | 'node') => {
    setError(null);
    clearScanResults();
    try {
      const res = await fetch(`/api/v1/samples/${sampleType}`);
      if (!res.ok) {
        throw new Error(`Failed to load sample (Status ${res.status})`);
      }
      const contentType = res.headers.get('content-type') || '';
      if (!contentType.includes('application/json')) {
        throw new Error('Invalid sample response format from server');
      }
      const data = await res.json();
      const blob = new Blob([data.content], { type: 'text/plain' });
      const sampleFile = new File([blob], data.filename, { type: 'text/plain' });
      setFile(sampleFile);
    } catch (e: any) {
      setError(e.message || 'Failed to load preset sample.');
    }
  };

  const executeScan = async () => {
    if (!file) {
      setError('Please select or drop a dependency manifest or ZIP workspace.');
      return;
    }

    setLoading(true);
    setError(null);
    clearScanResults();
    setScanStep('Uploading manifest payload...');
    setProgress(15);

    try {
      const formData = new FormData();
      formData.append('file', file);

      setTimeout(() => {
        setScanStep('Extracting manifests & verifying PyPI / npm registries...');
        setProgress(40);
      }, 500);

      setTimeout(() => {
        setScanStep('Executing Damerau-Levenshtein distance & dependency confusion audit...');
        setProgress(65);
      }, 1200);

      setTimeout(() => {
        setScanStep('Running safe AST static analysis & CycloneDX 1.6 SBOM generation...');
        setProgress(85);
      }, 1900);

      const resp = await fetch('/api/v2/scan', {
        method: 'POST',
        body: formData,
      });

      const contentType = resp.headers.get('content-type') || '';
      let json: any = null;
      let rawText = '';

      if (contentType.includes('application/json')) {
        try {
          json = await resp.json();
        } catch {
          rawText = await resp.text();
        }
      } else {
        rawText = await resp.text();
        try {
          json = JSON.parse(rawText);
        } catch {
          // not valid json
        }
      }

      if (!resp.ok) {
        const cleanedText = rawText ? rawText.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 150) : '';
        const errMsg = json?.error || json?.message || (cleanedText ? `Server Error (${resp.status}): ${cleanedText}` : `Scan request failed with HTTP ${resp.status}`);
        throw new Error(errMsg);
      }

      if (json?.error) {
        throw new Error(json.error);
      }

      const rawPayload = json?.data || json?.analysis || (json?.typosquatting || json?.dependencies || json?.sbom || json?.id ? json : null);

      if (!rawPayload) {
        throw new Error(
          json?.message || 'No analysis data returned from scan server. Please verify the uploaded file contains dependencies.'
        );
      }

      const normalizedResult: ScanData = {
        id: rawPayload.id || rawPayload._id || crypto.randomUUID(),
        filename: rawPayload.filename || rawPayload.file_name || file.name,
        fileType: rawPayload.fileType || rawPayload.file_type || 'Unknown',
        dependencies: Array.isArray(rawPayload.dependencies) ? rawPayload.dependencies : [],
        devDependencies: Array.isArray(rawPayload.devDependencies) ? rawPayload.devDependencies : [],
        sbom: rawPayload.sbom || null,
        typosquatting: Array.isArray(rawPayload.typosquatting?.results)
          ? rawPayload.typosquatting
          : Array.isArray(rawPayload.typosquatting)
          ? {
              summary: {
                total_scanned: rawPayload.typosquatting.length,
                clean_count: rawPayload.typosquatting.filter((r: any) => r.status === 'Clean').length,
                suspicious_count: rawPayload.typosquatting.filter((r: any) => r.status === 'Possible Typosquatting').length,
                confirmed_count: rawPayload.typosquatting.filter((r: any) => r.status === 'Confirmed Typosquatting').length,
                unable_to_verify_count: rawPayload.typosquatting.filter((r: any) => r.status === 'Unable to Verify').length,
              },
              results: rawPayload.typosquatting,
            }
          : {
              summary: {
                total_scanned: 0,
                clean_count: 0,
                suspicious_count: 0,
                confirmed_count: 0,
                unable_to_verify_count: 0,
              },
              results: [],
            },
        dependency_confusion: Array.isArray(rawPayload.dependency_confusion)
          ? rawPayload.dependency_confusion
          : Array.isArray(rawPayload.dependency_confusion_risks)
          ? rawPayload.dependency_confusion_risks
          : [],
        static_analysis: rawPayload.static_analysis,
        summary: rawPayload.summary || {
          total_packages: (rawPayload.dependencies?.length || 0) + (rawPayload.devDependencies?.length || 0),
          clean: rawPayload.typosquatting?.summary?.clean_count ?? 0,
          suspicious: rawPayload.typosquatting?.summary?.suspicious_count ?? 0,
          typosquatting: rawPayload.typosquatting?.summary?.suspicious_count ?? 0,
          dependency_confusion: 0,
          unable_to_verify: rawPayload.typosquatting?.summary?.unable_to_verify_count ?? 0,
        },
      };

      setProgress(100);
      setScanStep('Scan complete!');
      setScanResult(normalizedResult);
      if (normalizedResult.typosquatting.results.length > 0) {
        setSelectedPackage(normalizedResult.typosquatting.results[0]);
      }
    } catch (err: any) {
      setError(err.message || 'An error occurred during scan.');
    } finally {
      setLoading(false);
    }
  };

  const downloadSBOM = () => {
    if (!scanResult?.sbom) return;
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(scanResult.sbom, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `cyclonedx-sbom-${scanResult.filename || 'project'}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  const loadPastScan = (record: any) => {
    setScanResult({
      id: record.id || record._id,
      filename: record.filename || record.file_name,
      fileType: record.fileType,
      dependencies: record.dependencies || [],
      devDependencies: record.devDependencies || [],
      sbom: record.sbom,
      typosquatting: record.typosquatting,
      dependency_confusion: record.dependency_confusion || [],
      static_analysis: record.static_analysis,
      summary: record.summary || {
        total_packages: (record.dependencies?.length || 0) + (record.devDependencies?.length || 0),
        clean: record.typosquatting?.summary?.clean_count || 0,
        suspicious: record.typosquatting?.summary?.suspicious_count || 0,
        typosquatting: record.typosquatting?.summary?.suspicious_count || 0,
        dependency_confusion: 0,
        unable_to_verify: record.typosquatting?.summary?.unable_to_verify_count || 0,
      },
    });
    if (record.typosquatting?.results?.length > 0) {
      setSelectedPackage(record.typosquatting.results[0]);
    }
    setActiveTab('scanner');
  };

  // Helper matching dependency confusion item with selected package
  const selectedDepConfusion = scanResult?.dependency_confusion?.find(
    (c) => c.package_name.toLowerCase() === selectedPackage?.package.toLowerCase()
  );

  const formatRiskLevel = (riskLevel?: string) => {
    switch (riskLevel) {
      case 'CRITICAL':
        return 'Critical';
      case 'VERY_HIGH':
        return 'Very High';
      case 'HIGH':
        return 'High';
      case 'MEDIUM':
        return 'Medium';
      default:
        return 'Low';
    }
  };

  // Filtered package list
  const filteredPackages = (scanResult?.typosquatting?.results || []).filter((item) => {
    const matchesQuery = item.package.toLowerCase().includes(filterQuery.toLowerCase()) ||
      (item.closest_package || '').toLowerCase().includes(filterQuery.toLowerCase());

    if (!matchesQuery) return false;

    if (riskFilter === 'SUSPICIOUS') {
      return item.status === 'Possible Typosquatting' || item.status === 'Confirmed Typosquatting';
    }
    if (riskFilter === 'CLEAN') {
      return item.status === 'Clean';
    }
    if (riskFilter === 'CONFUSION') {
      const conf = scanResult?.dependency_confusion?.find(
        (c) => c.package_name.toLowerCase() === item.package.toLowerCase()
      );
      return conf?.status === 'Possible Dependency Confusion';
    }
    return true;
  });

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans selection:bg-cyan-500/30 selection:text-cyan-200">
      {/* HEADER */}
      <header className="border-b border-slate-800 bg-slate-900/80 backdrop-blur sticky top-0 z-30">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
          <div className="flex items-center space-x-3">
            <div className="h-10 w-10 rounded-xl bg-gradient-to-tr from-cyan-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/20 ring-1 ring-white/20">
              <Shield className="w-5 h-5 text-white" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <span className="font-bold text-lg tracking-tight text-white">SBOM-SECURE</span>
                <span className="text-xs px-2 py-0.5 rounded-full bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 font-medium">
                  CycloneDX 1.6
                </span>
                <span className="text-xs px-2 py-0.5 rounded-full bg-indigo-500/10 text-indigo-400 border border-indigo-500/30 font-medium">
                  PyPI & npm
                </span>
              </div>
              <p className="text-xs text-slate-400 hidden sm:block">
                Multi-Ecosystem Typosquatting & Dependency Confusion Security Framework
              </p>
            </div>
          </div>

          <div className="flex items-center space-x-2 sm:space-x-4">
            <nav className="flex space-x-1 bg-slate-800/80 p-1 rounded-xl border border-slate-700/60">
              <button
                onClick={() => setActiveTab('scanner')}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium transition flex items-center space-x-1.5 ${
                  activeTab === 'scanner'
                    ? 'bg-cyan-500 text-white shadow-sm'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                <Terminal className="w-3.5 h-3.5" />
                <span>Scanner</span>
              </button>
              <button
                onClick={() => setActiveTab('history')}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium transition flex items-center space-x-1.5 ${
                  activeTab === 'history'
                    ? 'bg-cyan-500 text-white shadow-sm'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                <History className="w-3.5 h-3.5" />
                <span>History</span>
              </button>
              <button
                onClick={() => setActiveTab('methodology')}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium transition flex items-center space-x-1.5 ${
                  activeTab === 'methodology'
                    ? 'bg-cyan-500 text-white shadow-sm'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                <HelpCircle className="w-3.5 h-3.5" />
                <span>Architecture</span>
              </button>
            </nav>

            <div className="hidden lg:flex items-center space-x-2 text-xs px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-800 text-slate-400">
              <Database className="w-3.5 h-3.5 text-cyan-400" />
              <span>
                Storage:{' '}
                <strong className="text-slate-300">
                  {healthStatus?.database?.storageType === 'mongodb' ? 'MongoDB (Connected)' : 'Persistent Storage'}
                </strong>
              </span>
            </div>
          </div>
        </div>
      </header>

      {/* MAIN CONTENT AREA */}
      <main className="flex-1 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 w-full">
        {activeTab === 'scanner' && (
          <div className="space-y-8">
            {/* UPLOAD HERO SECTION */}
            <section className="bg-slate-900/60 border border-slate-800 rounded-2xl p-6 sm:p-8 backdrop-blur shadow-xl relative overflow-hidden">
              <div className="absolute -right-20 -top-20 w-80 h-80 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />
              <div className="absolute -left-20 -bottom-20 w-80 h-80 bg-indigo-500/10 rounded-full blur-3xl pointer-events-none" />

              <div className="relative z-10 max-w-3xl">
                <h1 className="text-2xl sm:text-3xl font-extrabold text-white tracking-tight">
                  Supply-Chain Vulnerability & SBOM Audit
                </h1>
                <p className="mt-2 text-sm text-slate-400 leading-relaxed">
                  Upload <code className="text-cyan-400 bg-slate-800 px-1.5 py-0.5 rounded">requirements.txt</code>,{' '}
                  <code className="text-cyan-400 bg-slate-800 px-1.5 py-0.5 rounded">package.json</code>,{' '}
                  <code className="text-cyan-400 bg-slate-800 px-1.5 py-0.5 rounded">package-lock.json</code>, or a{' '}
                  <code className="text-cyan-400 bg-slate-800 px-1.5 py-0.5 rounded">.ZIP</code> workspace (up to 50 MB) for
                  real-time PyPI/npm verification, Damerau-Levenshtein typosquatting analysis, dependency confusion audit,
                  and safe static Python AST inspection.
                </p>
              </div>

              {/* DRAG AND DROP ZONE */}
              <div className="mt-6">
                <div
                  onDragEnter={handleDrag}
                  onDragLeave={handleDrag}
                  onDragOver={handleDrag}
                  onDrop={handleDrop}
                  onClick={() => fileInputRef.current?.click()}
                  className={`border-2 border-dashed rounded-xl p-8 text-center cursor-pointer transition flex flex-col items-center justify-center ${
                    dragActive
                      ? 'border-cyan-400 bg-cyan-500/10 scale-[1.01]'
                      : file
                      ? 'border-emerald-500/50 bg-emerald-500/5 hover:border-emerald-500'
                      : 'border-slate-700 bg-slate-900/90 hover:border-slate-600 hover:bg-slate-850'
                  }`}
                >
                  <input
                    ref={fileInputRef}
                    type="file"
                    className="hidden"
                    accept=".txt,.json,.zip"
                    onChange={handleFileChange}
                  />

                  {file ? (
                    <div className="flex flex-col items-center">
                      <div className="h-14 w-14 rounded-2xl bg-emerald-500/20 text-emerald-400 flex items-center justify-center mb-3 ring-1 ring-emerald-500/40">
                        <FileCheck className="w-7 h-7" />
                      </div>
                      <span className="font-semibold text-white text-base">{file.name}</span>
                      <span className="text-xs text-slate-400 mt-1">
                        {(file.size / 1024).toFixed(1)} KB • Click to choose another file
                      </span>
                    </div>
                  ) : (
                    <div className="flex flex-col items-center">
                      <div className="h-14 w-14 rounded-2xl bg-slate-800 text-cyan-400 flex items-center justify-center mb-3 ring-1 ring-slate-700">
                        <UploadCloud className="w-7 h-7" />
                      </div>
                      <span className="font-semibold text-white text-base">
                        Drop your dependency manifest or ZIP workspace here
                      </span>
                      <span className="text-xs text-slate-400 mt-1">
                        Supports requirements.txt, package.json, package-lock.json (v1-3), or ZIP projects (Max 50MB)
                      </span>
                    </div>
                  )}
                </div>

                {/* ACTION BAR */}
                <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center space-x-2 text-xs text-slate-400">
                    <span>Quick Test Scenarios:</span>
                    <button
                      type="button"
                      onClick={() => loadSample('python')}
                      className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 transition"
                    >
                      Python Typosquats (.txt)
                    </button>
                    <button
                      type="button"
                      onClick={() => loadSample('node')}
                      className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-indigo-300 border border-slate-700 transition"
                    >
                      Node.js Collision (.json)
                    </button>
                  </div>

                  <button
                    type="button"
                    disabled={!file || loading}
                    onClick={executeScan}
                    className={`px-6 py-2.5 rounded-xl font-semibold text-sm transition flex items-center space-x-2 shadow-lg ${
                      loading || !file
                        ? 'bg-slate-800 text-slate-500 cursor-not-allowed'
                        : 'bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-white shadow-cyan-500/25 cursor-pointer active:scale-95'
                    }`}
                  >
                    {loading ? (
                      <>
                        <RefreshCw className="w-4 h-4 animate-spin" />
                        <span>Analyzing Ecosystem...</span>
                      </>
                    ) : (
                      <>
                        <Shield className="w-4 h-4" />
                        <span>Run Full Security Scan</span>
                      </>
                    )}
                  </button>
                </div>

                {/* PROGRESS BAR */}
                {loading && (
                  <div className="mt-6 space-y-2">
                    <div className="flex justify-between text-xs text-slate-400">
                      <span className="flex items-center space-x-1.5 text-cyan-300">
                        <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                        <span>{scanStep}</span>
                      </span>
                      <span>{progress}%</span>
                    </div>
                    <div className="h-2 w-full bg-slate-800 rounded-full overflow-hidden">
                      <div
                        className="h-full bg-gradient-to-r from-cyan-500 to-blue-500 transition-all duration-300"
                        style={{ width: `${progress}%` }}
                      />
                    </div>
                  </div>
                )}

                {/* ERROR ALERT */}
                {error && (
                  <div className="mt-4 p-4 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-300 text-sm flex items-start space-x-3">
                    <AlertTriangle className="w-5 h-5 text-rose-400 flex-shrink-0 mt-0.5" />
                    <div>
                      <strong className="font-semibold">Security Scan Failed:</strong> {error}
                    </div>
                  </div>
                )}
              </div>
            </section>

            {/* RESULTS VIEW */}
            {scanResult && (
              <section className="space-y-6">
                {/* SUMMARY METRIC CARDS */}
                <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col">
                    <span className="text-xs text-slate-400 font-medium">Total Packages</span>
                    <span className="text-2xl font-bold text-white mt-1">
                      {scanResult.summary.total_packages}
                    </span>
                    <span className="text-[10px] text-slate-500 mt-0.5">Scanned components</span>
                  </div>

                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col">
                    <span className="text-xs text-emerald-400 font-medium flex items-center space-x-1">
                      <CheckCircle2 className="w-3 h-3" />
                      <span>Clean Packages</span>
                    </span>
                    <span className="text-2xl font-bold text-emerald-400 mt-1">
                      {scanResult.summary.clean}
                    </span>
                    <span className="text-[10px] text-slate-500 mt-0.5">Verified authentic</span>
                  </div>

                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col">
                    <span className="text-xs text-amber-400 font-medium flex items-center space-x-1">
                      <AlertTriangle className="w-3 h-3" />
                      <span>Suspicious</span>
                    </span>
                    <span className="text-2xl font-bold text-amber-400 mt-1">
                      {scanResult.summary.suspicious}
                    </span>
                    <span className="text-[10px] text-slate-500 mt-0.5">Under risk advisory</span>
                  </div>

                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col">
                    <span className="text-xs text-rose-400 font-medium flex items-center space-x-1">
                      <ShieldAlert className="w-3 h-3" />
                      <span>Typosquatting</span>
                    </span>
                    <span className="text-2xl font-bold text-rose-400 mt-1">
                      {scanResult.summary.typosquatting}
                    </span>
                    <span className="text-[10px] text-slate-500 mt-0.5">Damerau-Levenshtein ≤2</span>
                  </div>

                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col">
                    <span className="text-xs text-purple-400 font-medium flex items-center space-x-1">
                      <Layers className="w-3 h-3" />
                      <span>Confusion Risks</span>
                    </span>
                    <span className="text-2xl font-bold text-purple-400 mt-1">
                      {scanResult.summary.dependency_confusion}
                    </span>
                    <span className="text-[10px] text-slate-500 mt-0.5">Version/Namespace anomalies</span>
                  </div>

                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col">
                    <span className="text-xs text-slate-400 font-medium">Unverified</span>
                    <span className="text-2xl font-bold text-slate-300 mt-1">
                      {scanResult.summary.unable_to_verify}
                    </span>
                    <span className="text-[10px] text-slate-500 mt-0.5">Absent from index</span>
                  </div>
                </div>

                {/* ACTION BAR: DOWNLOAD SBOM & SEARCH */}
                <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 bg-slate-900/70 p-4 rounded-xl border border-slate-800">
                  <div className="flex items-center space-x-3">
                    <div className="flex items-center space-x-2 bg-slate-950 px-3 py-1.5 rounded-lg border border-slate-800">
                      <Search className="w-4 h-4 text-slate-400" />
                      <input
                        type="text"
                        placeholder="Filter by package or closest match..."
                        value={filterQuery}
                        onChange={(e) => setFilterQuery(e.target.value)}
                        className="bg-transparent text-xs text-white placeholder-slate-500 focus:outline-none w-48 sm:w-64"
                      />
                    </div>

                    <div className="flex space-x-1">
                      {(['ALL', 'SUSPICIOUS', 'CLEAN', 'CONFUSION'] as const).map((r) => (
                        <button
                          key={r}
                          onClick={() => setRiskFilter(r)}
                          className={`text-xs px-2.5 py-1.5 rounded-lg font-medium transition ${
                            riskFilter === r
                              ? 'bg-slate-800 text-white border border-slate-700'
                              : 'text-slate-400 hover:text-white'
                          }`}
                        >
                          {r}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="flex items-center space-x-2">
                    <span className="text-xs text-slate-400">
                      File: <strong className="text-slate-200">{scanResult.filename}</strong>
                    </span>
                    <button
                      onClick={downloadSBOM}
                      className="px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold flex items-center space-x-1.5 transition shadow"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>Download CycloneDX 1.6 SBOM (JSON)</span>
                    </button>
                  </div>
                </div>

                {/* 2-COLUMN VIEW: PACKAGE TABLE + INSPECTION DRAWER */}
                <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
                  {/* PACKAGE TABLE (7 Cols) */}
                  <div className="lg:col-span-7 bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow">
                    <div className="p-4 border-b border-slate-800 flex items-center justify-between">
                      <h2 className="font-semibold text-sm text-white flex items-center space-x-2">
                        <Package className="w-4 h-4 text-cyan-400" />
                        <span>Package Inventory & Risk Classifications</span>
                      </h2>
                      <span className="text-xs text-slate-400">
                        Showing {filteredPackages.length} of {scanResult.summary.total_packages}
                      </span>
                    </div>

                    <div className="overflow-x-auto max-h-[620px] overflow-y-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-slate-950/70 text-slate-400 sticky top-0 uppercase tracking-wider text-[10px] border-b border-slate-800">
                          <tr>
                            <th className="py-3 px-4">Package</th>
                            <th className="py-3 px-3">Version</th>
                            <th className="py-3 px-3">Ecosystem</th>
                            <th className="py-3 px-3">Closest</th>
                            <th className="py-3 px-3">Distance</th>
                            <th className="py-3 px-3">Risk Score</th>
                            <th className="py-3 px-3">Risk Level</th>
                            <th className="py-3 px-3">Status</th>
                            <th className="py-3 px-3">Reason</th>
                            <th className="py-3 px-3 text-right">Details</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/60 text-slate-300">
                          {filteredPackages.map((pkg) => {
                            const isSelected = selectedPackage?.package === pkg.package;
                            const scoreRiskLevel = pkg.risk_score_level || formatRiskLevel(pkg.risk_level);
                            const isTyposquat =
                              pkg.status === 'Possible Typosquatting' || pkg.status === 'Confirmed Typosquatting';
                            const conf = scanResult.dependency_confusion.find(
                              (c) => c.package_name.toLowerCase() === pkg.package.toLowerCase()
                            );
                            const hasConfusion = conf?.status === 'Possible Dependency Confusion';

                            return (
                              <tr
                                key={`${pkg.ecosystem}-${pkg.package}`}
                                onClick={() => setSelectedPackage(pkg)}
                                className={`cursor-pointer transition hover:bg-slate-800/50 ${
                                  isSelected ? 'bg-cyan-500/10 border-l-2 border-cyan-400' : ''
                                }`}
                              >
                                <td className="py-3 px-4 font-mono font-medium text-white">
                                  <div className="flex items-center space-x-1.5">
                                    <span>{pkg.package}</span>
                                    {isTyposquat && (
                                      <span className="text-[10px] text-rose-400 bg-rose-500/10 px-1 py-0.2 rounded border border-rose-500/20">
                                        DL: {pkg.distance}
                                      </span>
                                    )}
                                  </div>
                                </td>
                                <td className="py-3 px-3 font-mono text-slate-400">{pkg.version}</td>
                                <td className="py-3 px-3">
                                  <span
                                    className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${
                                      pkg.ecosystem === 'pypi'
                                        ? 'bg-blue-500/10 text-blue-400 border border-blue-500/30'
                                        : 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30'
                                    }`}
                                  >
                                    {pkg.ecosystem}
                                  </span>
                                </td>
                                <td className="py-3 px-3 font-mono text-cyan-300">
                                  {pkg.closest_package || '—'}
                                </td>
                                <td className="py-3 px-3 font-mono text-slate-300">{pkg.distance ?? 0}</td>
                                <td className="py-3 px-3 font-mono text-amber-300">{pkg.risk_score ?? 0}</td>
                                <td className="py-3 px-3">
                                  <span
                                    className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                                      scoreRiskLevel === 'Critical'
                                        ? 'bg-rose-500/20 text-rose-400 border border-rose-500/40'
                                        : scoreRiskLevel === 'High'
                                        ? 'bg-orange-500/20 text-orange-300 border border-orange-500/40'
                                        : scoreRiskLevel === 'Medium'
                                        ? 'bg-yellow-500/10 text-yellow-300 border border-yellow-500/30'
                                        : 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30'
                                    }`}
                                  >
                                    {scoreRiskLevel}
                                  </span>
                                </td>
                                <td className="py-3 px-3">
                                  <span
                                    className={`text-[11px] font-medium ${
                                      isTyposquat
                                        ? 'text-rose-400'
                                        : hasConfusion
                                        ? 'text-purple-400'
                                        : 'text-slate-400'
                                    }`}
                                  >
                                    {pkg.status}
                                  </span>
                                </td>
                                <td className="py-3 px-3 max-w-[220px] text-slate-300">
                                  <span className="block truncate" title={pkg.reason || 'No reason provided'}>
                                    {pkg.reason || 'No reason provided'}
                                  </span>
                                </td>
                                <td className="py-3 px-3 text-right">
                                  <ChevronRight
                                    className={`w-4 h-4 inline-block transition ${
                                      isSelected ? 'text-cyan-400 rotate-90' : 'text-slate-600'
                                    }`}
                                  />
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>

                  {/* PACKAGE DETAILS DRAWER (5 Cols) */}
                  <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 shadow space-y-5 sticky top-24">
                    {selectedPackage ? (
                      <>
                        <div className="flex items-start justify-between border-b border-slate-800 pb-4">
                          <div>
                            <div className="flex items-center space-x-2">
                              <h3 className="text-lg font-bold text-white font-mono">
                                {selectedPackage.package}
                              </h3>
                              <span className="text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono">
                                {selectedPackage.version}
                              </span>
                            </div>
                            <p className="text-xs text-slate-400 mt-1">
                              Ecosystem: <strong className="text-slate-200 uppercase">{selectedPackage.ecosystem}</strong> • Status:{' '}
                              <strong className={selectedPackage.status === 'Clean' ? 'text-emerald-400' : 'text-rose-400'}>
                                {selectedPackage.status}
                              </strong>
                            </p>
                          </div>
                        </div>

                        <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-2">
                          <div className="flex items-center justify-between text-xs">
                            <span className="text-slate-400">Combined Risk Score</span>
                            <span className="font-mono font-bold text-amber-300">
                              {selectedPackage.risk_score ?? 0}/100
                            </span>
                          </div>
                          <div className="flex items-center justify-between text-xs">
                            <span className="text-slate-400">Score Risk Level</span>
                            <span className="font-semibold text-violet-300">
                              {selectedPackage.risk_score_level || formatRiskLevel(selectedPackage.risk_level)}
                            </span>
                          </div>
                          <div className="border-t border-slate-800 pt-2">
                            <span className="text-[11px] text-slate-400 font-medium">Contributing indicators</span>
                            {selectedPackage.risk_score_reasons?.length ? (
                              <ul className="list-disc list-inside text-[11px] text-slate-300 pt-1 space-y-1">
                                {selectedPackage.risk_score_reasons.map((reason, index) => (
                                  <li key={`${reason.signal}-${index}`}>
                                    <strong>{reason.signal}</strong> (+{reason.points}): {reason.detail}
                                  </li>
                                ))}
                              </ul>
                            ) : (
                              <p className="text-[11px] text-slate-400 pt-1">
                                No score breakdown is available for this historical scan.
                              </p>
                            )}
                          </div>
                          <p className="text-[10px] text-slate-500">
                            {selectedPackage.risk_score_disclaimer ||
                              'This score prioritizes review and does not establish that a package is malicious.'}
                          </p>
                        </div>

                        {/* 1. TYPOSQUATTING EVIDENCE SECTION */}
                        <div className="space-y-3">
                          <h4 className="text-xs font-semibold text-cyan-400 uppercase tracking-wider flex items-center space-x-1.5">
                            <ShieldAlert className="w-3.5 h-3.5" />
                            <span>Damerau-Levenshtein Typosquatting Analysis</span>
                          </h4>

                          {selectedPackage.closest_package ? (
                            <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-2">
                              <div className="flex items-center justify-between text-xs">
                                <span className="text-slate-400">Closest Legitimate Package:</span>
                                <span className="font-mono font-bold text-cyan-400">
                                  {selectedPackage.closest_package}
                                </span>
                              </div>
                              <div className="flex items-center justify-between text-xs">
                                <span className="text-slate-400">Damerau-Levenshtein Distance:</span>
                                <span className="font-mono font-bold text-rose-400">
                                  {selectedPackage.distance} operations
                                </span>
                              </div>
                              <div className="flex items-center justify-between text-xs">
                                <span className="text-slate-400">Similarity Score:</span>
                                <span className="font-mono font-bold text-amber-400">
                                  {Math.round((selectedPackage.similarity || 0) * 100)}%
                                </span>
                              </div>

                              <div className="pt-2 border-t border-slate-800 text-xs text-slate-300 leading-relaxed">
                                <strong>Rationale: </strong>
                                {selectedPackage.reason}
                              </div>

                              {selectedPackage.evidence && selectedPackage.evidence.length > 0 && (
                                <ul className="list-disc list-inside text-[11px] text-slate-400 pt-1 space-y-0.5">
                                  {selectedPackage.evidence.map((ev, i) => (
                                    <li key={i}>{ev}</li>
                                  ))}
                                </ul>
                              )}
                            </div>
                          ) : (
                            <div className="bg-slate-950/60 p-3 rounded-lg border border-slate-800 text-xs text-slate-400">
                              No suspicious typosquatting candidates detected within threshold.
                            </div>
                          )}
                        </div>

                        {/* 2. OFFICIAL REGISTRY AUDIT SECTION */}
                        <div className="space-y-3">
                          <h4 className="text-xs font-semibold text-cyan-400 uppercase tracking-wider flex items-center space-x-1.5">
                            <Server className="w-3.5 h-3.5" />
                            <span>Official Registry Verification</span>
                          </h4>

                          <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-2 text-xs">
                            <div className="flex justify-between">
                              <span className="text-slate-400">Registry Existence:</span>
                              <span
                                className={`font-semibold ${
                                  selectedPackage.registry_info?.exists ? 'text-emerald-400' : 'text-rose-400'
                                }`}
                              >
                                {selectedPackage.registry_info?.exists ? 'Exists in Official Index' : 'Not Found in Registry'}
                              </span>
                            </div>

                            {selectedPackage.registry_info?.exists && (
                              <>
                                <div className="flex justify-between">
                                  <span className="text-slate-400">Latest Public Version:</span>
                                  <span className="font-mono text-slate-200">
                                    {selectedPackage.registry_info.latestVersion || 'N/A'}
                                  </span>
                                </div>
                                <div className="flex justify-between">
                                  <span className="text-slate-400">Total Releases:</span>
                                  <span className="text-slate-200">
                                    {selectedPackage.registry_info.releaseCount || 0}
                                  </span>
                                </div>
                                <div className="flex justify-between">
                                  <span className="text-slate-400">Package Age:</span>
                                  <span className="text-slate-200">
                                    {selectedPackage.registry_info.ageDays !== undefined
                                      ? `${selectedPackage.registry_info.ageDays} days`
                                      : 'Unknown'}
                                  </span>
                                </div>
                                <div className="flex justify-between">
                                  <span className="text-slate-400">Author / Maintainer:</span>
                                  <span className="text-slate-200 truncate max-w-[200px]">
                                    {selectedPackage.registry_info.author || 'Unknown'}
                                  </span>
                                </div>
                                <div className="flex justify-between">
                                  <span className="text-slate-400">License:</span>
                                  <span className="text-slate-200">{selectedPackage.registry_info.license || 'N/A'}</span>
                                </div>
                                {selectedPackage.registry_info.repository && (
                                  <div className="flex justify-between items-center pt-1 border-t border-slate-800">
                                    <span className="text-slate-400">Repository:</span>
                                    <a
                                      href={selectedPackage.registry_info.repository}
                                      target="_blank"
                                      rel="noreferrer"
                                      className="text-cyan-400 hover:underline flex items-center space-x-1 truncate max-w-[200px]"
                                    >
                                      <span>{selectedPackage.registry_info.repository}</span>
                                      <ExternalLink className="w-3 h-3 flex-shrink-0" />
                                    </a>
                                  </div>
                                )}
                              </>
                            )}
                          </div>
                        </div>

                        {/* 3. DEPENDENCY CONFUSION SECTION */}
                        {selectedDepConfusion && (
                          <div className="space-y-3">
                            <h4 className="text-xs font-semibold text-cyan-400 uppercase tracking-wider flex items-center space-x-1.5">
                              <Layers className="w-3.5 h-3.5" />
                              <span>Dependency Confusion Analysis</span>
                            </h4>

                            <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-2 text-xs">
                              <div className="flex justify-between">
                                <span className="text-slate-400">Status:</span>
                                <span
                                  className={`font-semibold ${
                                    selectedDepConfusion.status === 'Clean'
                                      ? 'text-emerald-400'
                                      : 'text-purple-400'
                                  }`}
                                >
                                  {selectedDepConfusion.status}
                                </span>
                              </div>

                              {selectedDepConfusion.risk_flags.length > 0 ? (
                                <div className="space-y-1 pt-1">
                                  <span className="text-slate-400 text-[11px] font-medium">Risk Flags:</span>
                                  {selectedDepConfusion.risk_flags.map((flag, i) => (
                                    <div key={i} className="text-purple-300 bg-purple-500/10 p-1.5 rounded border border-purple-500/20 text-[11px]">
                                      ⚠ {flag}
                                    </div>
                                  ))}
                                </div>
                              ) : (
                                <p className="text-[11px] text-slate-400">
                                  No abnormal major versions or private/public namespace collision detected.
                                </p>
                              )}
                            </div>
                          </div>
                        )}

                        {/* 4. SAFE STATIC AST ANALYSIS (Level 3 & 4) */}
                        <div className="space-y-3">
                          <h4 className="text-xs font-semibold text-cyan-400 uppercase tracking-wider flex items-center space-x-1.5">
                            <Code className="w-3.5 h-3.5" />
                            <span>Safe Static AST Analysis (Zero Code Execution)</span>
                          </h4>

                          {selectedPackage.level3 && selectedPackage.level3.status === 'completed' ? (
                            <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-3 text-xs">
                              <div>
                                <span className="text-slate-400 font-medium block mb-1">
                                  Inspected Files ({selectedPackage.level3.files.length}):
                                </span>
                                <div className="flex flex-wrap gap-1">
                                  {selectedPackage.level3.files.map((f, i) => (
                                    <span key={i} className="bg-slate-850 px-2 py-0.5 rounded text-[11px] font-mono text-cyan-300">
                                      {f}
                                    </span>
                                  ))}
                                </div>
                              </div>

                              <div className="grid grid-cols-2 gap-2 text-[11px]">
                                <div>
                                  <span className="text-slate-400 font-medium block mb-1">Classes:</span>
                                  <ul className="list-disc list-inside text-slate-300 space-y-0.5">
                                    {selectedPackage.level3.classes.slice(0, 5).map((c, i) => (
                                      <li key={i} className="font-mono">{c}</li>
                                    ))}
                                    {selectedPackage.level3.classes.length === 0 && <span className="text-slate-500">None</span>}
                                  </ul>
                                </div>

                                <div>
                                  <span className="text-slate-400 font-medium block mb-1">Methods:</span>
                                  <ul className="list-disc list-inside text-slate-300 space-y-0.5">
                                    {selectedPackage.level3.methods.slice(0, 5).map((m, i) => (
                                      <li key={i} className="font-mono">{m}</li>
                                    ))}
                                    {selectedPackage.level3.methods.length === 0 && <span className="text-slate-500">None</span>}
                                  </ul>
                                </div>
                              </div>

                              <div className="grid grid-cols-2 gap-2 text-[11px]">
                                <div>
                                  <span className="text-slate-400 font-medium block mb-1">Functions:</span>
                                  <ul className="list-disc list-inside text-slate-300 space-y-0.5">
                                    {selectedPackage.level3.functions.slice(0, 5).map((func, i) => (
                                      <li key={i} className="font-mono">{func}</li>
                                    ))}
                                    {selectedPackage.level3.functions.length === 0 && <span className="text-slate-500">None</span>}
                                  </ul>
                                </div>

                                <div>
                                  <span className="text-slate-400 font-medium block mb-1">Imports:</span>
                                  <div className="flex flex-wrap gap-1">
                                    {selectedPackage.level3.imports.slice(0, 8).map((imp, i) => (
                                      <span key={i} className="bg-slate-900 px-1.5 py-0.2 rounded font-mono text-slate-300 border border-slate-800">
                                        {imp}
                                      </span>
                                    ))}
                                  </div>
                                </div>
                              </div>

                              {/* SUSPICIOUS OPERATIONS DETECTED STATICALLY */}
                              {selectedPackage.level3.suspicious_operations.length > 0 && (
                                <div className="pt-2 border-t border-slate-800 space-y-1.5">
                                  <span className="text-rose-400 font-semibold flex items-center space-x-1 text-[11px]">
                                    <AlertTriangle className="w-3 h-3" />
                                    <span>Statically Flagged Operations (Zero-Execution):</span>
                                  </span>
                                  <div className="space-y-1 max-h-36 overflow-y-auto">
                                    {selectedPackage.level3.suspicious_operations.map((op, i) => (
                                      <div
                                        key={i}
                                        className="bg-rose-500/10 border border-rose-500/20 p-2 rounded text-[11px] text-rose-200"
                                      >
                                        <div className="font-mono font-semibold text-rose-300">
                                          [{op.category}] {op.operation}
                                        </div>
                                        <div className="text-slate-400 text-[10px] mt-0.5 font-mono">
                                          {op.file}:{op.line}
                                        </div>
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              )}
                            </div>
                          ) : (
                            <div className="bg-slate-950/60 p-3 rounded-lg border border-slate-800 text-xs text-slate-400">
                              Static source files parsed safely with standard library AST.
                            </div>
                          )}
                        </div>
                      </>
                    ) : (
                      <div className="py-12 text-center text-slate-500 text-xs">
                        Select a package from the table on the left to inspect detailed registry, typosquatting, and static AST evidence.
                      </div>
                    )}
                  </div>
                </div>
              </section>
            )}
          </div>
        )}

        {/* SCAN HISTORY TAB */}
        {activeTab === 'history' && (
          <div className="space-y-6">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-xl font-bold text-white tracking-tight">Scan Audit History</h2>
                <p className="text-xs text-slate-400 mt-1">
                  Persisted analysis records stored in MongoDB collection{' '}
                  <code className="text-cyan-400">sbom_secure.analyses</code> with memory fallback.
                </p>
              </div>
              <button
                onClick={fetchHistory}
                disabled={historyLoading}
                className="px-3 py-1.5 rounded-lg bg-slate-850 hover:bg-slate-800 text-xs text-slate-300 border border-slate-700 flex items-center space-x-1.5 transition"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${historyLoading ? 'animate-spin' : ''}`} />
                <span>Refresh</span>
              </button>
            </div>

            {historyLoading ? (
              <div className="py-16 text-center text-slate-500 text-sm flex items-center justify-center space-x-2">
                <RefreshCw className="w-5 h-5 animate-spin text-cyan-400" />
                <span>Loading analysis logs...</span>
              </div>
            ) : historyList.length === 0 ? (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-12 text-center space-y-3">
                <div className="h-12 w-12 rounded-2xl bg-slate-800 text-slate-500 mx-auto flex items-center justify-center">
                  <History className="w-6 h-6" />
                </div>
                <h3 className="text-sm font-semibold text-white">No Previous Scans Found</h3>
                <p className="text-xs text-slate-400 max-w-sm mx-auto">
                  Run a scan using the Scanner tab to generate and store analysis records with CycloneDX SBOMs.
                </p>
                <button
                  onClick={() => setActiveTab('scanner')}
                  className="px-4 py-2 rounded-lg bg-cyan-600 text-white text-xs font-semibold hover:bg-cyan-500 transition"
                >
                  Start a Scan Now
                </button>
              </div>
            ) : (
              <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow">
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-950 text-slate-400 uppercase text-[10px] tracking-wider border-b border-slate-800">
                      <tr>
                        <th className="py-3 px-4">Scan ID</th>
                        <th className="py-3 px-4">Timestamp</th>
                        <th className="py-3 px-4">Filename</th>
                        <th className="py-3 px-4">Packages</th>
                        <th className="py-3 px-4">Clean</th>
                        <th className="py-3 px-4">Typosquats</th>
                        <th className="py-3 px-4">Dependency Confusion</th>
                        <th className="py-3 px-4 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800 text-slate-300">
                      {historyList.map((item) => {
                        const id = item.id || item._id;
                        const filename = item.filename || item.file_name || 'unknown';
                        const totalPkgs =
                          item.summary?.total_packages ??
                          (item.dependencies?.length || 0) + (item.devDependencies?.length || 0);
                        const clean =
                          item.summary?.clean ?? item.typosquatting?.summary?.clean_count ?? 0;
                        const typos =
                          item.summary?.typosquatting ?? item.typosquatting?.summary?.suspicious_count ?? 0;
                        const conf =
                          item.summary?.dependency_confusion ??
                          (item.dependency_confusion || []).filter(
                            (c: any) => c.status === 'Possible Dependency Confusion'
                          ).length;

                        return (
                          <tr key={id} className="hover:bg-slate-800/50 transition">
                            <td className="py-3 px-4 font-mono text-[11px] text-cyan-400">
                              {String(id).slice(0, 8)}...
                            </td>
                            <td className="py-3 px-4 text-slate-400">
                              {new Date(item.timestamp || item.scanned_at || Date.now()).toLocaleString()}
                            </td>
                            <td className="py-3 px-4 font-medium text-white">{filename}</td>
                            <td className="py-3 px-4 font-bold">{totalPkgs}</td>
                            <td className="py-3 px-4 text-emerald-400">{clean}</td>
                            <td className="py-3 px-4 text-rose-400 font-semibold">{typos}</td>
                            <td className="py-3 px-4 text-purple-400 font-semibold">{conf}</td>
                            <td className="py-3 px-4 text-right">
                              <button
                                onClick={() => loadPastScan(item)}
                                className="px-3 py-1 rounded bg-slate-800 hover:bg-cyan-600 hover:text-white text-cyan-300 transition text-[11px] font-medium"
                              >
                                View Results
                              </button>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        )}

        {/* METHODOLOGY & ARCHITECTURE TAB */}
        {activeTab === 'methodology' && (
          <div className="space-y-6 max-w-4xl mx-auto">
            <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 sm:p-8 space-y-6">
              <div className="border-b border-slate-800 pb-4">
                <h2 className="text-xl font-bold text-white">Framework Architecture & Methodology</h2>
                <p className="text-xs text-slate-400 mt-1">
                  Technical implementation details for SBOM-SECURE multi-ecosystem analysis pipeline.
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                  <div className="flex items-center space-x-2 text-cyan-400 font-semibold text-sm">
                    <Shield className="w-4 h-4" />
                    <span>Damerau-Levenshtein Typosquatting</span>
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Unlike simple Levenshtein, Damerau-Levenshtein accounts for adjacent transpositions (e.g.,{' '}
                    <code className="text-cyan-300">dajngo</code> vs <code className="text-cyan-300">django</code>) in addition to
                    insertions, deletions, and substitutions. Packages within threshold distance 1 or 2 are cross-referenced with official
                    PyPI and npm registries to verify authenticity.
                  </p>
                </div>

                <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                  <div className="flex items-center space-x-2 text-purple-400 font-semibold text-sm">
                    <Layers className="w-4 h-4" />
                    <span>Dependency Confusion Detection</span>
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Detects public registry takeover vectors by flagging anomalous major release versions (such as{' '}
                    <code className="text-purple-300">999.0.0</code> or <code className="text-purple-300">888.x.x</code>), internal namespace
                    conflicts, and mismatched corporate repository domains.
                  </p>
                </div>

                <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                  <div className="flex items-center space-x-2 text-emerald-400 font-semibold text-sm">
                    <Code className="w-4 h-4" />
                    <span>Zero-Execution AST Static Analysis</span>
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Uploaded source code is strictly inspected as data using Python's standard library Abstract Syntax Tree (AST). Code is{' '}
                    <strong>never executed or installed</strong>. Statically extracts modules, classes, functions, and flags dangerous
                    primitives such as <code className="text-emerald-300">subprocess.run</code>, <code className="text-emerald-300">os.system</code>, and <code className="text-emerald-300">eval()</code>.
                  </p>
                </div>

                <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                  <div className="flex items-center space-x-2 text-blue-400 font-semibold text-sm">
                    <FileText className="w-4 h-4" />
                    <span>CycloneDX 1.6 Compliant SBOM</span>
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Generates standardized machine-readable CycloneDX 1.6 JSON Software Bill of Materials with complete component
                    identifiers, Package URLs (<code className="text-blue-300">pkg:pypi/...</code> and <code className="text-blue-300">pkg:npm/...</code>),
                    licenses, supplier metadata, and dependency tree graphs.
                  </p>
                </div>
              </div>

              <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                <h4 className="text-xs font-semibold text-white">Supported Input Formats & Validation</h4>
                <ul className="text-xs text-slate-400 space-y-1 list-disc list-inside">
                  <li><strong>Python requirements.txt:</strong> Version constraints, extras, environment markers, VCS links, multi-encoding.</li>
                  <li><strong>Node.js package.json:</strong> Dependencies and devDependencies with version sanitization.</li>
                  <li><strong>Node.js package-lock.json:</strong> Lockfile versions 1, 2, and 3 with nested dependency resolution.</li>
                  <li><strong>ZIP Archives:</strong> Up to 50 MB with path traversal and symlink prevention.</li>
                </ul>
              </div>
            </div>
          </div>
        )}
      </main>

      {/* FOOTER */}
      <footer className="border-t border-slate-850 py-4 bg-slate-950 text-slate-500 text-xs text-center">
        <div className="max-w-7xl mx-auto px-4 flex flex-col sm:flex-row items-center justify-between gap-2">
          <span>SBOM-SECURE • Supply Chain Cybersecurity Framework</span>
          <span className="flex items-center space-x-2">
            <span className="h-2 w-2 rounded-full bg-emerald-500 inline-block"></span>
            <span>REST API Active • PyPI & npm Live Integration</span>
          </span>
        </div>
      </footer>
    </div>
  );
}

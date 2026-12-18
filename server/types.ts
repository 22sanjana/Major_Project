export type Ecosystem = 'pypi' | 'npm' | 'generic';

export interface DependencyItem {
  name: string;
  version: string;
  ecosystem: Ecosystem;
  isDev?: boolean;
}

export interface RegistryMetadata {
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
  raw?: any;
}

export interface TyposquattingCandidate {
  name: string;
  distance: number;
  similarity: number;
  latestVersion?: string;
  author?: string;
  repository?: string;
  ageDays?: number;
}

export type SecurityClassification =
  | 'Clean'
  | 'Possible Typosquatting'
  | 'Confirmed Typosquatting'
  | 'Unable to Verify';

export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'VERY_HIGH';

export interface TyposquattingResult {
  package: string;
  version: string;
  ecosystem: Ecosystem;
  status: SecurityClassification;
  risk_score?: number;
  risk_level: RiskLevel;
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

export type DependencyConfusionClassification =
  | 'Clean'
  | 'Possible Dependency Confusion'
  | 'Unable to Verify';

export interface DependencyConfusionResult {
  package_name: string;
  version: string;
  ecosystem: Ecosystem;
  status: DependencyConfusionClassification;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  risk_flags: string[];
  evidence: string[];
  public_latest_version?: string;
  repository_mismatch?: boolean;
}

export interface SuspiciousOperation {
  category: 'subprocess' | 'os_system' | 'command_execution' | 'network_operations' | 'file_operations' | 'dynamic_execution';
  operation: string;
  file: string;
  line?: number;
  snippet?: string;
}

export interface StaticAnalysisResult {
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
  exports_count?: number;
  artifact_name?: string;
  unavailable_reason?: string;
}

export interface SourceStructureResult {
  status: 'completed' | 'unavailable' | 'none';
  files_count: number;
  directories_count: number;
  config_files_count: number;
  install_scripts_count: number;
  imports_count: number;
  indicators_count: number;
  indicators_by_category: Record<string, number>;
  install_hooks: string[];
  artifact_name?: string;
  unavailable_reason?: string;
}

export interface CycloneDXComponent {
  type: string;
  name: string;
  version: string;
  purl?: string;
  description?: string;
  licenses?: Array<{ license: { id?: string; name?: string } }>;
  supplier?: { name: string };
  externalReferences?: Array<{ type: string; url: string }>;
}

export interface CycloneDXSBOM {
  bomFormat: 'CycloneDX';
  specVersion: '1.6';
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: Array<{ vendor: string; name: string; version: string }>;
    component: {
      type: string;
      name: string;
      version: string;
    };
  };
  components: CycloneDXComponent[];
  dependencies: Array<{ ref: string; dependsOn: string[] }>;
}

export interface ScanAnalysisRecord {
  id: string;
  filename: string;
  fileType: string;
  timestamp: string;
  dependencies: DependencyItem[];
  devDependencies: DependencyItem[];
  dependency_count: number;
  ecosystem: string;
  sbom: CycloneDXSBOM;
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
  static_analysis: Record<string, StaticAnalysisResult>;
  summary: {
    total_packages: number;
    clean: number;
    suspicious: number;
    typosquatting: number;
    dependency_confusion: number;
    unable_to_verify: number;
  };
}

export type ShipCheckSeverity = 'error' | 'warn' | 'info';

export interface ShipCheckFinding {
  severity: ShipCheckSeverity;
  id: string;
  message: string;
  file: string | null;
  line: number | null;
}

export interface ShipCheckSummary {
  errors: number;
  warnings: number;
  infos: number;
  filesScanned: number;
}

export interface ShipCheckReport {
  tool: string;
  version: string;
  scannedAt: string;
  root: string;
  summary: ShipCheckSummary;
  findings: ShipCheckFinding[];
  digest: string;
  apk: {
    path: string;
    entries: number;
    manifest?: {
      packageName: string | null;
      permissions: string[];
      schemes: string[];
      debuggable: boolean | null;
      cleartext: boolean | null;
    };
  } | null;
}

export interface VirtualFileEntry {
  text?: string | null;
  bytes?: Uint8Array | null;
}

export interface ScanVirtualOptions {
  apkBytes?: Uint8Array | null;
  apkName?: string;
  apkManifestText?: string | null;
  rootName?: string;
  scannedAt?: string;
}

export declare const TOOL_NAME: string;
export declare const TOOL_VERSION: string;

export declare function isTextPath(rel: string): boolean;
export declare function sha256Hex(text: string): string;
export declare function listZipEntries(input: Uint8Array): string[];
export declare function hasApkSigningBlock(input: Uint8Array): boolean;
export declare function parseAaptXmltree(text: string): {
  packageName: string | null;
  permissions: string[];
  schemes: string[];
  debuggable: boolean | null;
  cleartext: boolean | null;
};
export declare function scanVirtualFiles(
  files: Map<string, VirtualFileEntry>,
  options?: ScanVirtualOptions,
): ShipCheckReport;
export declare function formatMarkdown(report: ShipCheckReport): string;

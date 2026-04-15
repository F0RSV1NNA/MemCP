/**
 * SafetyLimits — loads safety configuration from environment variables
 * with sensible defaults per ARCHITECTURE.md §5.2.
 */

import type { SafetyConfig } from '../types.js';

/** Default values matching ARCHITECTURE.md §5.2. */
const DEFAULTS: SafetyConfig = {
  maxReadSize:    65536,       // 64 KB
  maxWriteSize:   4096,        // 4 KB
  maxScanResults: 1000,
  maxScanRegion:  67108864,    // 64 MB
  auditLog:       true,
  writeEnabled:   false,       // Writes disabled by default — must be explicitly enabled
};

/** Blocked system processes — cannot be targeted for attach/read/write. */
export const BLOCKED_PROCESSES = new Set([
  'csrss.exe',
  'lsass.exe',
  'smss.exe',
  'services.exe',
  'svchost.exe',
  'wininit.exe',
  'winlogon.exe',
  'dwm.exe',
  'system',
  'registry',
  'idle',
]);

/** Minimum safe PID — block any PID below this (kernel/system processes). */
export const MIN_SAFE_PID = 100;

/** Maximum scan duration in milliseconds. */
export const MAX_SCAN_DURATION_MS = parseInt(process.env.MEMCP_SCAN_TIMEOUT_MS ?? '30000', 10);

/**
 * Parse an environment variable as a positive integer.
 * Returns the default if the variable is unset or invalid.
 */
function envInt(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined) return fallback;
  const parsed = parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

/**
 * Parse an environment variable as a boolean.
 * Recognises "true"/"1"/"yes" (case-insensitive) as true; everything else
 * (including unset) falls through to the default.
 */
function envBool(name: string, fallback: boolean): boolean {
  const raw = process.env[name];
  if (raw === undefined) return fallback;
  const lower = raw.toLowerCase().trim();
  if (['true', '1', 'yes'].includes(lower)) return true;
  if (['false', '0', 'no'].includes(lower)) return false;
  return fallback;
}

/**
 * Load safety limits from environment variables with defaults.
 */
export function loadLimits(): SafetyConfig {
  return {
    maxReadSize:    envInt('MEMCP_MAX_READ_SIZE',    DEFAULTS.maxReadSize),
    maxWriteSize:   envInt('MEMCP_MAX_WRITE_SIZE',   DEFAULTS.maxWriteSize),
    maxScanResults: envInt('MEMCP_MAX_SCAN_RESULTS', DEFAULTS.maxScanResults),
    maxScanRegion:  envInt('MEMCP_MAX_SCAN_REGION',  DEFAULTS.maxScanRegion),
    auditLog:       envBool('MEMCP_AUDIT_LOG',       DEFAULTS.auditLog),
    writeEnabled:   envBool('MEMCP_WRITE_ENABLED',   DEFAULTS.writeEnabled),
  };
}

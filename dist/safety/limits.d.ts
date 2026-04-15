/**
 * SafetyLimits — loads safety configuration from environment variables
 * with sensible defaults per ARCHITECTURE.md §5.2.
 */
import type { SafetyConfig } from '../types.js';
/** Blocked system processes — cannot be targeted for attach/read/write. */
export declare const BLOCKED_PROCESSES: Set<string>;
/** Minimum safe PID — block any PID below this (kernel/system processes). */
export declare const MIN_SAFE_PID = 100;
/** Maximum scan duration in milliseconds. */
export declare const MAX_SCAN_DURATION_MS: number;
/**
 * Load safety limits from environment variables with defaults.
 */
export declare function loadLimits(): SafetyConfig;
//# sourceMappingURL=limits.d.ts.map
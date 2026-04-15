/**
 * Memory-layer internal types.
 * These types are used within the memory access layer and should not
 * leak into tool handlers or the MCP protocol layer.
 */

/** Opaque handle returned by OpenProcess (koffi pointer). */
export type HANDLE = unknown;

/** Raw MEMORY_BASIC_INFORMATION fields before translation to RegionInfo. */
export interface RawMemoryBasicInfo {
  BaseAddress: bigint;
  AllocationBase: bigint;
  AllocationProtect: number;
  RegionSize: bigint;
  State: number;
  Protect: number;
  Type: number;
}

/** Options for opening a process handle. */
export interface OpenProcessOptions {
  pid: number;
  access: number;
}

/** Internal snapshot entry from Process32First/Next. */
export interface RawProcessEntry {
  pid: number;
  parentPid: number;
  exeName: string;
}

/** Internal module entry (PEB-walk). */
export interface RawModuleEntry {
  name: string;
  baseAddress: bigint;
  size: number;
  path: string;
}

/**
 * Windows error codes we translate to friendly messages.
 */
export const WIN32_ERRORS: Record<number, string> = {
  0: 'Success',
  5: 'Access denied — try running as administrator',
  6: 'Invalid handle',
  87: 'Invalid parameter',
  299: 'Partial read/write — only some bytes transferred',
  998: 'Invalid access to memory location',
  1114: 'DLL initialization routine failed',
};

/**
 * Translate a Win32 error code to a human-readable message.
 */
export function translateWin32Error(code: number): string {
  return WIN32_ERRORS[code] ?? `Windows error ${code}`;
}

// ── NTSTATUS Error Handling ────────────────────────────────────────

/** Common NTSTATUS codes keyed by unsigned 32-bit representation. */
export const NTSTATUS_ERRORS: Record<number, string> = {
  0x00000000: 'Success',
  0x8000000D: 'Partial copy — only some bytes transferred',
  0xC0000004: 'Buffer too small (STATUS_INFO_LENGTH_MISMATCH)',
  0xC0000005: 'Access violation',
  0xC0000008: 'Invalid handle',
  0xC000000D: 'Invalid parameter',
  0xC0000017: 'No memory',
  0xC0000022: 'Access denied — try running as administrator',
  0xC0000023: 'Buffer too small',
  0xC000010A: 'Process is terminating',
};

/**
 * Translate an NTSTATUS code (signed int32 from koffi) to a human-readable message.
 */
export function translateNtStatus(status: number): string {
  const unsigned = status >>> 0;
  return NTSTATUS_ERRORS[unsigned] ?? `NTSTATUS 0x${unsigned.toString(16).padStart(8, '0')}`;
}

/** Check if an NTSTATUS value indicates an error (severity bits = 11). */
export function isNtError(status: number): boolean {
  return (status >>> 0) >= 0xC0000000;
}

/** Check if an NTSTATUS value indicates a warning (e.g. partial copy). */
export function isNtWarning(status: number): boolean {
  const u = status >>> 0;
  return u >= 0x80000000 && u < 0xC0000000;
}

/** STATUS_PARTIAL_COPY — partial read/write completed. */
export const STATUS_PARTIAL_COPY = 0x8000000D;

/** STATUS_INFO_LENGTH_MISMATCH — retry with larger buffer. */
export const STATUS_INFO_LENGTH_MISMATCH = 0xC0000004;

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
export declare const WIN32_ERRORS: Record<number, string>;
/**
 * Translate a Win32 error code to a human-readable message.
 */
export declare function translateWin32Error(code: number): string;
/** Common NTSTATUS codes keyed by unsigned 32-bit representation. */
export declare const NTSTATUS_ERRORS: Record<number, string>;
/**
 * Translate an NTSTATUS code (signed int32 from koffi) to a human-readable message.
 */
export declare function translateNtStatus(status: number): string;
/** Check if an NTSTATUS value indicates an error (severity bits = 11). */
export declare function isNtError(status: number): boolean;
/** Check if an NTSTATUS value indicates a warning (e.g. partial copy). */
export declare function isNtWarning(status: number): boolean;
/** STATUS_PARTIAL_COPY — partial read/write completed. */
export declare const STATUS_PARTIAL_COPY = 2147483661;
/** STATUS_INFO_LENGTH_MISMATCH — retry with larger buffer. */
export declare const STATUS_INFO_LENGTH_MISMATCH = 3221225476;
//# sourceMappingURL=types.d.ts.map
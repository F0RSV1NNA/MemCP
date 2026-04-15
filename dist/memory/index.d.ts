/**
 * MemoryEngine — core read / write / query / scan operations.
 *
 * Uses ntdll Nt* functions for stealth:
 *   - NtReadVirtualMemory  instead of ReadProcessMemory
 *   - NtWriteVirtualMemory instead of WriteProcessMemory
 *   - NtQueryVirtualMemory instead of VirtualQueryEx
 *
 * Module enumeration uses PEB-walk to avoid kernel32.
 *
 * All addresses are BigInt internally; hex string conversion happens
 * at the tool-handler boundary.
 */
import type { RegionInfo, ModuleInfo, WriteResult, SafetyConfig } from '../types.js';
import type { ProcessManager } from './process-manager.js';
export declare class MemoryEngine {
    private readonly processManager;
    private readonly safetyConfig;
    constructor(processManager: ProcessManager, safetyConfig: SafetyConfig);
    /**
     * Read `size` bytes from the target process at `address`.
     * Uses NtReadVirtualMemory (ntdll) — bypasses kernel32 hooks.
     * Opens handle per-operation for stealth.
     * Aligns reads to cache-line boundaries (64 bytes) for larger reads.
     */
    read(address: bigint, size: number): Buffer;
    /**
     * Write `data` to the target process at `address`.
     * Opens handle per-operation with write access.
     * Uses NtWriteVirtualMemory (ntdll) — bypasses kernel32 hooks.
     */
    write(address: bigint, data: Buffer): WriteResult;
    /**
     * Query memory region information at `address`.
     * Uses NtQueryVirtualMemory (ntdll) — bypasses kernel32 hooks.
     * Opens handle per-operation for stealth.
     */
    queryRegion(address: bigint): RegionInfo;
    /**
     * List loaded modules in the attached process.
     * Uses PEB-walk via NtReadVirtualMemory (no kernel32).
     * Opens handle per-operation for stealth.
     * @param filter  Optional case-insensitive substring filter.
     */
    getModules(filter?: string): ModuleInfo[];
    /**
     * Get the base address of a specific module by name.
     */
    getBaseAddress(moduleName: string): bigint;
    /**
     * Walk all memory regions in the attached process.
     * Uses NtQueryVirtualMemory (ntdll).
     * Opens handle per-operation for stealth.
     * @param filter  "committed", "reserved", or "all" (default).
     */
    getRegions(filter?: string): RegionInfo[];
    /**
     * Scan process memory for a byte pattern with wildcard support.
     * Uses NtQueryVirtualMemory for region walking and NtReadVirtualMemory
     * for data reads — fully bypasses kernel32 hooks.
     * Opens handle once for entire scan (per-chunk would be too slow).
     * Randomizes region scan order to defeat timing-based detection.
     */
    scan(pattern: Buffer, mask: Buffer, startAddress: bigint, endAddress: bigint, maxResults: number): bigint[];
    /**
     * Attempt to read memory that failed initial NtReadVirtualMemory by
     * temporarily changing page protection. Handles:
     *  - PAGE_EXECUTE-only pages → temporarily add READ (PAGE_EXECUTE_READ)
     *  - PAGE_GUARD pages → temporarily strip guard flag
     *  - PAGE_NOACCESS pages → temporarily set PAGE_READONLY
     *
     * Protection is restored immediately via try/finally to minimize
     * the detection window. Buffer and bytesRead are modified in place.
     * Returns true if the read succeeded via reprotection.
     */
    private tryReadWithReprotect;
    private matchPattern;
    private createMBI;
    private mbiToRegionInfo;
}
export { ProcessManager } from './process-manager.js';
export type { MemoryTransport } from './transport.js';
export { SyscallTransport } from './syscall-transport.js';
//# sourceMappingURL=index.d.ts.map
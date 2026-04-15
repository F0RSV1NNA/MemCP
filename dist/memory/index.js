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
import { translateNtStatus, isNtError, STATUS_PARTIAL_COPY } from './types.js';
import { NtReadVirtualMemory, NtWriteVirtualMemory, ntQueryVirtualMemory, ntProtectVirtualMemory, protectionToString, stateToString, typeToString, MEM_COMMIT, PROCESS_VM_READ, PROCESS_VM_WRITE, PROCESS_VM_OPERATION, PROCESS_QUERY_LIMITED_INFORMATION, PAGE_NOACCESS, PAGE_READONLY, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_GUARD, } from './winapi.js';
import { enumerateModules } from './peb-walker.js';
import { applyTimingJitter, jitterReadSize } from './timing.js';
export class MemoryEngine {
    processManager;
    safetyConfig;
    constructor(processManager, safetyConfig) {
        this.processManager = processManager;
        this.safetyConfig = safetyConfig;
    }
    // ── Read ─────────────────────────────────────────────────────────
    /**
     * Read `size` bytes from the target process at `address`.
     * Uses NtReadVirtualMemory (ntdll) — bypasses kernel32 hooks.
     * Opens handle per-operation for stealth.
     * Aligns reads to cache-line boundaries (64 bytes) for larger reads.
     */
    read(address, size) {
        return this.processManager.executeWithHandle(PROCESS_VM_READ | PROCESS_VM_OPERATION | PROCESS_QUERY_LIMITED_INFORMATION, (handle) => {
            // Apply cache-line alignment for reads > 8 bytes
            const CACHE_LINE = 64n;
            let readAddr = address;
            let readSize = size;
            let offset = 0;
            if (size > 8) {
                const alignedAddr = address & ~(CACHE_LINE - 1n);
                offset = Number(address - alignedAddr);
                readSize = offset + size;
                readAddr = alignedAddr;
            }
            const buffer = Buffer.alloc(readSize);
            const bytesRead = [0];
            applyTimingJitter();
            const status = NtReadVirtualMemory(handle, readAddr, buffer, readSize, bytesRead);
            if (status !== 0) {
                const unsigned = status >>> 0;
                // STATUS_PARTIAL_COPY with data — return what we got
                if (unsigned === STATUS_PARTIAL_COPY && Number(bytesRead[0]) > 0) {
                    const partial = buffer.subarray(0, Number(bytesRead[0]));
                    return offset > 0 ? partial.subarray(offset, offset + size) : partial;
                }
                // Reprotect fallback: temporarily add READ to protected pages
                if (this.tryReadWithReprotect(handle, readAddr, buffer, readSize, bytesRead)) {
                    const actual = Number(bytesRead[0]) || readSize;
                    const resultBuffer = actual < readSize ? buffer.subarray(0, actual) : buffer;
                    return offset > 0 ? resultBuffer.subarray(offset, offset + size) : resultBuffer;
                }
                throw new Error(`NtReadVirtualMemory failed at 0x${address.toString(16)}: ${translateNtStatus(status)}`);
            }
            // koffi may not populate the output uint64* correctly on some
            // Windows builds — if status is 0 (success) trust the full size.
            const actual = Number(bytesRead[0]) || readSize;
            const resultBuffer = actual < readSize ? buffer.subarray(0, actual) : buffer;
            // Extract the requested portion if we aligned
            return offset > 0 ? resultBuffer.subarray(offset, offset + size) : resultBuffer;
        });
    }
    // ── Write ────────────────────────────────────────────────────────
    /**
     * Write `data` to the target process at `address`.
     * Opens handle per-operation with write access.
     * Uses NtWriteVirtualMemory (ntdll) — bypasses kernel32 hooks.
     */
    write(address, data) {
        if (!this.safetyConfig.writeEnabled) {
            throw new Error('Write operations are disabled (MEMCP_WRITE_ENABLED=false)');
        }
        // Read old bytes for audit trail (separate handle)
        let oldBytes;
        try {
            const old = this.read(address, data.length);
            oldBytes = old.toString('hex');
        }
        catch {
            oldBytes = undefined;
        }
        return this.processManager.executeWithHandle(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_LIMITED_INFORMATION, (handle) => {
            const size = data.length;
            const bytesWritten = [0];
            applyTimingJitter();
            const status = NtWriteVirtualMemory(handle, address, data, size, bytesWritten);
            if (isNtError(status)) {
                throw new Error(`NtWriteVirtualMemory failed at 0x${address.toString(16)}: ${translateNtStatus(status)}`);
            }
            return {
                address: `0x${address.toString(16)}`,
                size: Number(bytesWritten[0]),
                success: true,
                oldBytes,
            };
        });
    }
    // ── Query ────────────────────────────────────────────────────────
    /**
     * Query memory region information at `address`.
     * Uses NtQueryVirtualMemory (ntdll) — bypasses kernel32 hooks.
     * Opens handle per-operation for stealth.
     */
    queryRegion(address) {
        return this.processManager.executeWithHandle(PROCESS_QUERY_LIMITED_INFORMATION, (handle) => {
            const mbi = this.createMBI();
            applyTimingJitter();
            const result = ntQueryVirtualMemory(handle, address, mbi);
            if (result === 0) {
                throw new Error(`NtQueryVirtualMemory failed at 0x${address.toString(16)}`);
            }
            return this.mbiToRegionInfo(mbi);
        });
    }
    // ── Modules ──────────────────────────────────────────────────────
    /**
     * List loaded modules in the attached process.
     * Uses PEB-walk via NtReadVirtualMemory (no kernel32).
     * Opens handle per-operation for stealth.
     * @param filter  Optional case-insensitive substring filter.
     */
    getModules(filter) {
        return this.processManager.executeWithHandle(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, (handle) => enumerateModules(handle, filter));
    }
    /**
     * Get the base address of a specific module by name.
     */
    getBaseAddress(moduleName) {
        const modules = this.getModules(moduleName);
        if (modules.length === 0) {
            throw new Error(`Module "${moduleName}" not found`);
        }
        const exact = modules.find(m => m.name.toLowerCase() === moduleName.toLowerCase());
        const mod = exact ?? modules[0];
        return BigInt(mod.baseAddress);
    }
    // ── Region Walking ───────────────────────────────────────────────
    /**
     * Walk all memory regions in the attached process.
     * Uses NtQueryVirtualMemory (ntdll).
     * Opens handle per-operation for stealth.
     * @param filter  "committed", "reserved", or "all" (default).
     */
    getRegions(filter) {
        return this.processManager.executeWithHandle(PROCESS_QUERY_LIMITED_INFORMATION, (handle) => {
            const regions = [];
            let address = 0n;
            const maxAddress = 0x7fffffffffffn; // user-space ceiling
            while (address < maxAddress) {
                const mbi = this.createMBI();
                applyTimingJitter();
                const result = ntQueryVirtualMemory(handle, address, mbi);
                if (result === 0)
                    break;
                const region = this.mbiToRegionInfo(mbi);
                const regionSize = BigInt(mbi.RegionSize);
                const mbiState = mbi.State;
                if (!filter || filter === 'all') {
                    regions.push(region);
                }
                else if (filter === 'committed' && mbiState === MEM_COMMIT) {
                    regions.push(region);
                }
                else if (filter === 'reserved' && region.state === 'MEM_RESERVE') {
                    regions.push(region);
                }
                address = BigInt(mbi.BaseAddress) + regionSize;
                if (regionSize === 0n)
                    break;
            }
            return regions;
        });
    }
    // ── Pattern Scan ─────────────────────────────────────────────────
    /**
     * Scan process memory for a byte pattern with wildcard support.
     * Uses NtQueryVirtualMemory for region walking and NtReadVirtualMemory
     * for data reads — fully bypasses kernel32 hooks.
     * Opens handle once for entire scan (per-chunk would be too slow).
     * Randomizes region scan order to defeat timing-based detection.
     */
    scan(pattern, mask, startAddress, endAddress, maxResults) {
        return this.processManager.executeWithHandle(PROCESS_VM_READ | PROCESS_VM_OPERATION | PROCESS_QUERY_LIMITED_INFORMATION, (handle) => {
            // Step 1: Collect all committed regions in scan range
            const regions = [];
            let address = startAddress;
            const patternLen = pattern.length;
            while (address < endAddress) {
                const mbi = this.createMBI();
                applyTimingJitter();
                const queryResult = ntQueryVirtualMemory(handle, address, mbi);
                if (queryResult === 0)
                    break;
                const regionBase = BigInt(mbi.BaseAddress);
                const regionSize = BigInt(mbi.RegionSize);
                if (mbi.State === MEM_COMMIT) {
                    const regionEnd = regionBase + regionSize;
                    const scanEnd = regionEnd < endAddress ? regionEnd : endAddress;
                    if (scanEnd > address) {
                        regions.push({ base: address, size: scanEnd - address });
                    }
                }
                address = regionBase + regionSize;
                if (regionSize === 0n)
                    break;
            }
            // Step 2: Shuffle regions using Fisher-Yates
            for (let i = regions.length - 1; i > 0; i--) {
                const j = Math.floor(Math.random() * (i + 1));
                [regions[i], regions[j]] = [regions[j], regions[i]];
            }
            // Step 3: Scan regions in randomized order
            const results = [];
            for (const region of regions) {
                if (results.length >= maxResults)
                    break;
                let cursor = region.base;
                const scanEnd = region.base + region.size;
                while (cursor < scanEnd && results.length < maxResults) {
                    const remaining = Number(scanEnd - cursor);
                    const baseChunk = Math.min(remaining, this.safetyConfig.maxScanRegion);
                    if (baseChunk < patternLen)
                        break;
                    const chunkSize = jitterReadSize(baseChunk, patternLen);
                    try {
                        const buffer = Buffer.alloc(chunkSize);
                        const bytesRead = [0];
                        applyTimingJitter();
                        const status = NtReadVirtualMemory(handle, cursor, buffer, chunkSize, bytesRead);
                        let data = null;
                        if (status === 0) {
                            const actual = Number(bytesRead[0]) || chunkSize;
                            data = actual < chunkSize ? buffer.subarray(0, actual) : buffer;
                        }
                        else {
                            // Reprotect fallback for protected pages (PAGE_EXECUTE, PAGE_GUARD, etc.)
                            const reprotBytes = [0];
                            if (this.tryReadWithReprotect(handle, cursor, buffer, chunkSize, reprotBytes)) {
                                const actual = Number(reprotBytes[0]) || chunkSize;
                                data = actual < chunkSize ? buffer.subarray(0, actual) : buffer;
                            }
                        }
                        if (data) {
                            for (let i = 0; i <= data.length - patternLen; i++) {
                                if (this.matchPattern(data, i, pattern, mask)) {
                                    results.push(cursor + BigInt(i));
                                    if (results.length >= maxResults)
                                        break;
                                }
                            }
                        }
                    }
                    catch {
                        // Unreadable chunk — skip
                    }
                    const step = chunkSize - (patternLen - 1);
                    if (step <= 0)
                        break;
                    cursor += BigInt(step);
                }
            }
            return results;
        });
    }
    // ── Private Helpers ──────────────────────────────────────────────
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
    tryReadWithReprotect(handle, address, buffer, size, bytesRead) {
        const mbi = this.createMBI();
        const queryResult = ntQueryVirtualMemory(handle, address, mbi);
        if (queryResult === 0)
            return false;
        const protect = mbi.Protect;
        const baseProtect = protect & 0xFF;
        const hasGuard = (protect & PAGE_GUARD) !== 0;
        let readableProtect;
        if (baseProtect === PAGE_EXECUTE) {
            readableProtect = PAGE_EXECUTE_READ;
        }
        else if (baseProtect === PAGE_NOACCESS) {
            readableProtect = PAGE_READONLY;
        }
        else if (hasGuard) {
            // Base is already readable — just strip the guard flag
            readableProtect = baseProtect;
        }
        else {
            // Protection should already allow reading — can't help here
            return false;
        }
        let oldProtect;
        try {
            oldProtect = ntProtectVirtualMemory(handle, address, BigInt(size), readableProtect);
        }
        catch {
            return false; // Reprotection blocked (kernel driver, anti-cheat, etc.)
        }
        try {
            bytesRead[0] = 0;
            const status = NtReadVirtualMemory(handle, address, buffer, size, bytesRead);
            return status === 0 || ((status >>> 0) === STATUS_PARTIAL_COPY && Number(bytesRead[0]) > 0);
        }
        finally {
            // Restore original protection IMMEDIATELY
            try {
                ntProtectVirtualMemory(handle, address, BigInt(size), oldProtect);
            }
            catch { /* best-effort restoration */ }
        }
    }
    matchPattern(data, offset, pattern, mask) {
        for (let i = 0; i < pattern.length; i++) {
            if (mask[i] === 0xFF && data[offset + i] !== pattern[i]) {
                return false;
            }
        }
        return true;
    }
    createMBI() {
        return {
            BaseAddress: 0n,
            AllocationBase: 0n,
            AllocationProtect: 0,
            PartitionId: 0,
            _pad: 0,
            RegionSize: 0n,
            State: 0,
            Protect: 0,
            Type: 0,
        };
    }
    mbiToRegionInfo(mbi) {
        const base = BigInt(mbi.BaseAddress);
        return {
            baseAddress: `0x${base.toString(16)}`,
            size: Number(mbi.RegionSize),
            state: stateToString(mbi.State),
            protection: protectionToString(mbi.Protect),
            type: typeToString(mbi.Type),
        };
    }
}
// Re-export ProcessManager for convenience
export { ProcessManager } from './process-manager.js';
export { SyscallTransport } from './syscall-transport.js';
//# sourceMappingURL=index.js.map
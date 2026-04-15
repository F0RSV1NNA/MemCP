/**
 * SafetyValidator — validates addresses, sizes, and protection
 * before any memory operation reaches the engine.
 */
import type { RegionInfo, SafetyConfig } from '../types.js';
/** Highest valid user-mode address on x64 Windows. */
export declare const MAX_USER_ADDRESS = 140737488355327n;
/** Lowest valid user-mode address (below this is the null-guard region). */
export declare const MIN_ADDRESS = 65536n;
export declare class SafetyValidator {
    private readonly config;
    constructor(config: SafetyConfig);
    /**
     * Validate a read request. Throws on invalid parameters.
     */
    validateRead(address: bigint, size: number): void;
    /**
     * Validate a write request. Throws on invalid parameters.
     * Applies stricter limits than reads.
     */
    validateWrite(address: bigint, size: number): void;
    /**
     * Check whether the protection flags of a memory region are safe to write to.
     * Returns a warning if the region is executable.
     */
    checkProtection(regionInfo: RegionInfo): {
        allowed: boolean;
        warning?: string;
    };
    /**
     * Validate a process target before attach.
     * Checks PID range and process name against blocklist.
     */
    validateProcessTarget(pid: number, processName?: string): void;
    private validateAddress;
    private validateSize;
    /** Ensure the address + size doesn't overflow into kernel space. */
    private validateRange;
}
//# sourceMappingURL=validator.d.ts.map
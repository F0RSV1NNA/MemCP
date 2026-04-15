/**
 * SafetyValidator — validates addresses, sizes, and protection
 * before any memory operation reaches the engine.
 */

import type { RegionInfo, SafetyConfig } from '../types.js';
import { BLOCKED_PROCESSES, MIN_SAFE_PID } from './limits.js';

/** Highest valid user-mode address on x64 Windows. */
export const MAX_USER_ADDRESS = 0x7FFFFFFFFFFFn;

/** Lowest valid user-mode address (below this is the null-guard region). */
export const MIN_ADDRESS = 0x10000n;

/** Protection values that include the EXECUTE bit. */
const EXECUTABLE_PROTECTIONS = new Set([
  'PAGE_EXECUTE',
  'PAGE_EXECUTE_READ',
  'PAGE_EXECUTE_READWRITE',
  'PAGE_EXECUTE_WRITECOPY',
]);

export class SafetyValidator {
  private readonly config: SafetyConfig;

  constructor(config: SafetyConfig) {
    this.config = config;
  }

  /**
   * Validate a read request. Throws on invalid parameters.
   */
  validateRead(address: bigint, size: number): void {
    this.validateAddress(address);
    this.validateSize(size, this.config.maxReadSize, 'read');
    this.validateRange(address, size);
  }

  /**
   * Validate a write request. Throws on invalid parameters.
   * Applies stricter limits than reads.
   */
  validateWrite(address: bigint, size: number): void {
    if (!this.config.writeEnabled) {
      throw new Error(
        'Write operations are disabled. Set MEMCP_WRITE_ENABLED=true to enable.',
      );
    }

    this.validateAddress(address);
    this.validateSize(size, this.config.maxWriteSize, 'write');
    this.validateRange(address, size);
  }

  /**
   * Check whether the protection flags of a memory region are safe to write to.
   * Returns a warning if the region is executable.
   */
  checkProtection(regionInfo: RegionInfo): { allowed: boolean; warning?: string } {
    const prot = regionInfo.protection;

    // Extract the base protection name (before any | modifiers)
    const baseProt = prot.split(' | ')[0];

    if (EXECUTABLE_PROTECTIONS.has(baseProt)) {
      return {
        allowed: true, // We warn but don't block
        warning:
          `Region at ${regionInfo.baseAddress} has executable protection (${prot}). ` +
          'Writing to executable memory may cause crashes or security issues.',
      };
    }

    return { allowed: true };
  }

  /**
   * Validate a process target before attach.
   * Checks PID range and process name against blocklist.
   */
  validateProcessTarget(pid: number, processName?: string): void {
    if (pid < MIN_SAFE_PID) {
      throw new Error(
        `Blocked: PID ${pid} is below minimum safe PID (${MIN_SAFE_PID}). ` +
        'This range is reserved for kernel and system processes.',
      );
    }

    if (processName) {
      const nameLower = processName.toLowerCase();
      if (BLOCKED_PROCESSES.has(nameLower)) {
        throw new Error(
          `Blocked: ${processName} is a protected system process. ` +
          'Targeting this process is not allowed for safety reasons.',
        );
      }
    }
  }

  // ── Private validation steps ─────────────────────────────────────

  private validateAddress(address: bigint): void {
    if (address === 0n) {
      throw new Error('Null pointer access — address 0x0 is not valid');
    }

    if (address < MIN_ADDRESS) {
      throw new Error(
        `Address 0x${address.toString(16)} is in the null-guard region ` +
        `(below 0x${MIN_ADDRESS.toString(16)})`,
      );
    }

    if (address > MAX_USER_ADDRESS) {
      throw new Error(
        `Address 0x${address.toString(16)} is in kernel space ` +
        `(above 0x${MAX_USER_ADDRESS.toString(16)}). ` +
        'Only user-mode addresses are allowed.',
      );
    }
  }

  private validateSize(size: number, limit: number, operation: string): void {
    if (size <= 0) {
      throw new Error(`Invalid ${operation} size: ${size} (must be > 0)`);
    }

    if (size > limit) {
      throw new Error(
        `${operation} size ${size} exceeds limit of ${limit} bytes. ` +
        'Adjust MEMCP_MAX_READ_SIZE or MEMCP_MAX_WRITE_SIZE if needed.',
      );
    }
  }

  /** Ensure the address + size doesn't overflow into kernel space. */
  private validateRange(address: bigint, size: number): void {
    const end = address + BigInt(size);
    if (end > MAX_USER_ADDRESS) {
      throw new Error(
        `Read/write range 0x${address.toString(16)}–0x${end.toString(16)} ` +
        'extends into kernel space',
      );
    }
  }
}

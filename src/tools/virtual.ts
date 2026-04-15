/**
 * Virtual memory management tools: allocate_memory, protect_memory, create_thread.
 *
 * These use NtAllocateVirtualMemory, NtProtectVirtualMemory, and
 * NtCreateThreadEx — direct syscalls to the target process.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { MemoryEngine } from "../memory/index.js";
import type { ProcessManager } from "../memory/process-manager.js";
import type { SafetyValidator } from "../safety/validator.js";
import type { AuditLogger } from "../safety/audit.js";
import type { SafetyConfig } from "../types.js";
import {
  formatAddress, parseAddress,
  textContent, errorContent,
} from "./utils.js";
import {
  ntAllocateVirtualMemory,
  ntProtectVirtualMemory,
  ntCreateThreadEx,
  protectionToString,
  PROCESS_VM_READ,
  PROCESS_VM_WRITE,
  PROCESS_VM_OPERATION,
  PROCESS_QUERY_LIMITED_INFORMATION,
  PROCESS_ALL_ACCESS,
} from "../memory/winapi.js";

/** Map friendly protection names to Windows constants. */
const PROTECTION_NAMES: Record<string, number> = {
  "R":    0x02,  // PAGE_READONLY
  "RW":   0x04,  // PAGE_READWRITE
  "RX":   0x20,  // PAGE_EXECUTE_READ
  "RWX":  0x40,  // PAGE_EXECUTE_READWRITE
  "WC":   0x08,  // PAGE_WRITECOPY
  "XWC":  0x80,  // PAGE_EXECUTE_WRITECOPY
  "NA":   0x01,  // PAGE_NOACCESS
  "X":    0x10,  // PAGE_EXECUTE
};

function resolveProtection(prot: string): number {
  // Try friendly name first
  const upper = prot.toUpperCase().replace(/[_ ]/g, "");
  if (PROTECTION_NAMES[upper] !== undefined) return PROTECTION_NAMES[upper];

  // Try as hex constant
  if (/^(0x)?[0-9a-fA-F]+$/.test(prot)) {
    return parseInt(prot, prot.startsWith("0x") ? 16 : 16);
  }

  throw new Error(
    `Unknown protection "${prot}". Use: R, RW, RX, RWX, WC, XWC, NA, X, or a hex constant.`
  );
}

export function registerVirtualTools(
  server: McpServer,
  engine: MemoryEngine,
  processManager: ProcessManager,
  validator: SafetyValidator,
  auditLogger: AuditLogger,
  limits: SafetyConfig,
): void {

  // ── allocate_memory ─────────────────────────────────────────────
  server.tool(
    "allocate_memory",
    "Allocate memory in the target process using NtAllocateVirtualMemory. " +
    "Returns the allocated address. Useful for code injection, shellcode, or data buffers.",
    {
      size: z.number().int().positive()
        .describe("Number of bytes to allocate (will be rounded up to page boundary)"),
      protection: z.string().default("RWX")
        .describe("Memory protection: R, RW, RX, RWX, WC, XWC, NA, X, or hex constant (default: RWX)"),
      preferred_address: z.string().optional()
        .describe("Optional preferred address (hex). System may allocate elsewhere if unavailable."),
    },
    async ({ size, protection, preferred_address }) => {
      try {
        if (!limits.writeEnabled) {
          return errorContent("Write operations are disabled (MEMCP_WRITE_ENABLED=false). allocate_memory requires writes to be enabled.");
        }

        const prot = resolveProtection(protection);
        const preferredAddr = preferred_address ? parseAddress(preferred_address) : 0n;

        const allocatedAddr = processManager.executeWithHandle(
          PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_LIMITED_INFORMATION,
          (handle) => ntAllocateVirtualMemory(handle, preferredAddr, BigInt(size), prot)
        );

        auditLogger.logWrite(allocatedAddr, 0, Buffer.alloc(0), Buffer.alloc(0));

        return textContent(
          `✓ Allocated memory in target process\n` +
          `  Address:    ${formatAddress(allocatedAddr)}\n` +
          `  Size:       ${size} bytes (page-aligned)\n` +
          `  Protection: ${protectionToString(prot)} (${protection})\n` +
          (preferred_address ? `  Requested:  ${preferred_address}\n` : "")
        );
      } catch (err) {
        return errorContent(`allocate_memory failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // ── protect_memory ──────────────────────────────────────────────
  server.tool(
    "protect_memory",
    "Change memory protection on a region in the target process using NtProtectVirtualMemory. " +
    "Returns the old protection. Needed before writing to read-only or execute-only regions.",
    {
      address: z.string().describe("Hex address of the region to change protection on"),
      size: z.number().int().positive()
        .describe("Size of the region in bytes"),
      protection: z.string()
        .describe("New protection: R, RW, RX, RWX, WC, XWC, NA, X, or hex constant"),
    },
    async ({ address, size, protection }) => {
      try {
        if (!limits.writeEnabled) {
          return errorContent("Write operations are disabled. protect_memory requires writes to be enabled.");
        }

        const addr = parseAddress(address);
        const newProt = resolveProtection(protection);

        const oldProt = processManager.executeWithHandle(
          PROCESS_VM_OPERATION | PROCESS_QUERY_LIMITED_INFORMATION,
          (handle) => ntProtectVirtualMemory(handle, addr, BigInt(size), newProt)
        );

        return textContent(
          `✓ Memory protection changed\n` +
          `  Address:        ${formatAddress(addr)}\n` +
          `  Size:           ${size} bytes\n` +
          `  Old protection: ${protectionToString(oldProt)}\n` +
          `  New protection: ${protectionToString(newProt)} (${protection})`
        );
      } catch (err) {
        return errorContent(`protect_memory failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // ── create_thread ───────────────────────────────────────────────
  server.tool(
    "create_thread",
    "Create a remote thread in the target process using NtCreateThreadEx. " +
    "Executes code at the given start address. Use after allocate_memory + write_bytes to run injected code.",
    {
      start_address: z.string()
        .describe("Hex address of the function/shellcode to execute in the target"),
      parameter: z.string().default("0x0")
        .describe("Hex address of a parameter to pass to the thread function (default: 0x0)"),
      suspended: z.boolean().default(false)
        .describe("Create the thread in a suspended state (default: false)"),
    },
    async ({ start_address, parameter, suspended }) => {
      try {
        if (!limits.writeEnabled) {
          return errorContent("Write operations are disabled. create_thread requires writes to be enabled.");
        }

        const startAddr = parseAddress(start_address);
        const paramAddr = parseAddress(parameter);

        const { threadHandle, threadId } = processManager.executeWithHandle(
          PROCESS_ALL_ACCESS,
          (handle) => ntCreateThreadEx(handle, startAddr, paramAddr, suspended)
        );

        return textContent(
          `✓ Remote thread created\n` +
          `  Thread ID:     ${threadId}\n` +
          `  Start address: ${formatAddress(startAddr)}\n` +
          `  Parameter:     ${formatAddress(paramAddr)}\n` +
          `  Suspended:     ${suspended}\n` +
          (suspended ? "  Use NtResumeThread to start execution.\n" : "  Thread is running.\n")
        );
      } catch (err) {
        return errorContent(`create_thread failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );
}

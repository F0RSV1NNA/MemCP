/**
 * Virtual memory management tools: allocate_memory, protect_memory, create_thread.
 *
 * These use NtAllocateVirtualMemory, NtProtectVirtualMemory, and
 * NtCreateThreadEx — direct syscalls to the target process.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { MemoryEngine } from "../memory/index.js";
import type { ProcessManager } from "../memory/process-manager.js";
import type { SafetyValidator } from "../safety/validator.js";
import type { AuditLogger } from "../safety/audit.js";
import type { SafetyConfig } from "../types.js";
export declare function registerVirtualTools(server: McpServer, engine: MemoryEngine, processManager: ProcessManager, validator: SafetyValidator, auditLogger: AuditLogger, limits: SafetyConfig): void;
//# sourceMappingURL=virtual.d.ts.map
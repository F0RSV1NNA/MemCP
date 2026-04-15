/**
 * Analysis tools: diff_memory, watch_address, resolve_pointer_chain.
 *
 * These are the core reverse-engineering analysis primitives that let
 * an AI agent find dynamic values, track changes, and navigate pointer
 * structures in a live process.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { MemoryEngine } from "../memory/index.js";
import type { SafetyValidator } from "../safety/validator.js";
import type { AuditLogger } from "../safety/audit.js";
import type { SafetyConfig } from "../types.js";
export declare function registerAnalysisTools(server: McpServer, engine: MemoryEngine, validator: SafetyValidator, _auditLogger: AuditLogger, limits: SafetyConfig): void;
//# sourceMappingURL=analysis.d.ts.map
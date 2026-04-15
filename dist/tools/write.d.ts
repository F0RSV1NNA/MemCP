/**
 * Memory write tools: write_bytes, write_int, write_float, write_string.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { MemoryEngine } from "../memory/index.js";
import type { SafetyValidator } from "../safety/validator.js";
import type { AuditLogger } from "../safety/audit.js";
import type { SafetyConfig } from "../types.js";
export declare function registerWriteTools(server: McpServer, engine: MemoryEngine, validator: SafetyValidator, auditLogger: AuditLogger, limits: SafetyConfig): void;
//# sourceMappingURL=write.d.ts.map
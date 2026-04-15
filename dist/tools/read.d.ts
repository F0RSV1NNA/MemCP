/**
 * Memory read tools: read_bytes, read_int, read_float, read_string, read_pointer.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { MemoryEngine } from "../memory/index.js";
import type { SafetyValidator } from "../safety/validator.js";
import type { AuditLogger } from "../safety/audit.js";
import type { SafetyConfig } from "../types.js";
export declare function registerReadTools(server: McpServer, engine: MemoryEngine, validator: SafetyValidator, _auditLogger: AuditLogger, limits: SafetyConfig): void;
//# sourceMappingURL=read.d.ts.map
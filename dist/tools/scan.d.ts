/**
 * Memory scan tools: scan_memory, scan_value.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { MemoryEngine } from "../memory/index.js";
import type { SafetyValidator } from "../safety/validator.js";
import type { AuditLogger } from "../safety/audit.js";
import type { SafetyConfig } from "../types.js";
export declare function registerScanTools(server: McpServer, engine: MemoryEngine, _validator: SafetyValidator, _auditLogger: AuditLogger, limits: SafetyConfig): void;
//# sourceMappingURL=scan.d.ts.map
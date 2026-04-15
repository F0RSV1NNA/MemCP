/**
 * Structured read tool: read_struct.
 *
 * Lets the AI agent define C-like structs and read them as named objects
 * from process memory — the single most useful tool for live RE.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { MemoryEngine } from "../memory/index.js";
import type { SafetyValidator } from "../safety/validator.js";
import type { AuditLogger } from "../safety/audit.js";
import type { SafetyConfig } from "../types.js";
export declare function registerStructTools(server: McpServer, engine: MemoryEngine, validator: SafetyValidator, _auditLogger: AuditLogger, limits: SafetyConfig): void;
//# sourceMappingURL=struct.d.ts.map
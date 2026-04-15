/**
 * Process management tools: list_processes, attach, detach, process_info.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ProcessManager } from "../memory/process-manager.js";
import type { SafetyValidator } from "../safety/validator.js";
import type { AuditLogger } from "../safety/audit.js";
export declare function registerProcessTools(server: McpServer, processManager: ProcessManager, validator: SafetyValidator, _auditLogger: AuditLogger): void;
//# sourceMappingURL=process.d.ts.map
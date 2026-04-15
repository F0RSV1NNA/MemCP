/**
 * MCP Server setup — creates and configures the MemCP server instance.
 *
 * Instantiates all subsystems (process manager, memory engine, safety layer)
 * and registers all 16 tools via the tools hub.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { MemoryEngine } from "./memory/index.js";
import { ProcessManager } from "./memory/process-manager.js";
import { SafetyValidator } from "./safety/validator.js";
import { AuditLogger } from "./safety/audit.js";
export interface ServerContext {
    server: McpServer;
    processManager: ProcessManager;
    engine: MemoryEngine;
    validator: SafetyValidator;
    auditLogger: AuditLogger;
}
/**
 * Create and configure the MCP server with all tools registered.
 * Returns the server and subsystem references for lifecycle management.
 */
export declare function createServer(): ServerContext;
//# sourceMappingURL=server.d.ts.map
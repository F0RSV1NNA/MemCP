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
import { loadLimits } from "./safety/limits.js";
import { AuditLogger } from "./safety/audit.js";
import { registerAllTools } from "./tools/index.js";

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
export function createServer(): ServerContext {
  const limits = loadLimits();

  // Core subsystems
  const processManager = new ProcessManager();
  const engine = new MemoryEngine(processManager, limits);
  const validator = new SafetyValidator(limits);
  const auditLogger = new AuditLogger(limits.auditLog);

  // MCP server
  const server = new McpServer(
    {
      name: "memcp",
      version: "0.1.0",
    },
    {
      capabilities: {
        tools: {},
      },
    },
  );

  // Register all 23 tools
  registerAllTools(server, engine, processManager, validator, auditLogger, limits);

  return { server, processManager, engine, validator, auditLogger };
}

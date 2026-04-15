/**
 * Tool registration hub — single entry point that registers all MCP tools.
 */

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { MemoryEngine } from "../memory/index.js";
import type { ProcessManager } from "../memory/process-manager.js";
import type { SafetyValidator } from "../safety/validator.js";
import type { AuditLogger } from "../safety/audit.js";
import type { SafetyConfig } from "../types.js";

import { registerProcessTools } from "./process.js";
import { registerReadTools } from "./read.js";
import { registerWriteTools } from "./write.js";
import { registerModuleTools } from "./modules.js";
import { registerScanTools } from "./scan.js";
import { registerStructTools } from "./struct.js";
import { registerAnalysisTools } from "./analysis.js";
import { registerVirtualTools } from "./virtual.js";

/**
 * Register all MCP tools with the server.
 *
 * Tool groups:
 *   - Process  (4): list_processes, attach, detach, process_info
 *   - Read     (5): read_bytes, read_int, read_float, read_string, read_pointer
 *   - Write    (4): write_bytes, write_int, write_float, write_string
 *   - Modules  (3): get_modules, get_base_address, get_regions
 *   - Scan     (2): scan_memory, scan_value
 *   - Struct   (1): read_struct
 *   - Analysis (3): diff_memory, watch_address, resolve_pointer_chain
 *   - Virtual  (3): allocate_memory, protect_memory, create_thread
 */
export function registerAllTools(
  server: McpServer,
  engine: MemoryEngine,
  processManager: ProcessManager,
  validator: SafetyValidator,
  auditLogger: AuditLogger,
  limits: SafetyConfig,
): void {
  registerProcessTools(server, processManager, validator, auditLogger);
  registerReadTools(server, engine, validator, auditLogger, limits);
  registerWriteTools(server, engine, validator, auditLogger, limits);
  registerModuleTools(server, engine, validator, auditLogger);
  registerScanTools(server, engine, validator, auditLogger, limits);
  registerStructTools(server, engine, validator, auditLogger, limits);
  registerAnalysisTools(server, engine, validator, auditLogger, limits);
  registerVirtualTools(server, engine, processManager, validator, auditLogger, limits);
}

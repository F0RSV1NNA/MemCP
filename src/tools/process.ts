/**
 * Process management tools: list_processes, attach, detach, process_info.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { ProcessManager } from "../memory/process-manager.js";
import type { SafetyValidator } from "../safety/validator.js";
import type { AuditLogger } from "../safety/audit.js";
import { textContent, errorContent } from "./utils.js";

export function registerProcessTools(
  server: McpServer,
  processManager: ProcessManager,
  validator: SafetyValidator,
  _auditLogger: AuditLogger,
): void {

  // ── list_processes ──────────────────────────────────────────────
  server.tool(
    "list_processes",
    "Enumerate running processes. Optional filter matches process names.",
    { filter: z.string().optional().describe("Optional name filter (case-insensitive substring match)") },
    async ({ filter }) => {
      try {
        const processes = processManager.listProcesses(filter);
        if (processes.length === 0) {
          return textContent(filter
            ? `No processes found matching "${filter}".`
            : "No processes found.");
        }

        const header = `Found ${processes.length} process(es):\n`;
        const divider = "─".repeat(50) + "\n";
        const rows = processes.map(p =>
          `  PID ${String(p.pid).padStart(7)}  │  ${p.name}`
        ).join("\n");

        return textContent(header + divider + rows);
      } catch (err) {
        return errorContent(`Failed to list processes: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // ── attach ──────────────────────────────────────────────────────
  server.tool(
    "attach",
    "Attach to a target process by PID or name. Only one process can be attached at a time.",
    {
      pid: z.number().int().positive().optional().describe("Process ID to attach to"),
      name: z.string().optional().describe("Process name to attach to (e.g. 'notepad.exe')"),
    },
    async ({ pid, name }) => {
      try {
        if (pid === undefined && name === undefined) {
          return errorContent("Either 'pid' or 'name' must be provided.");
        }

        // If PID is provided, validate it
        if (pid !== undefined) {
          validator.validateProcessTarget(pid, name);
        }

        const info = processManager.attach({ pid, name });

        // After attach, also validate the process name if we didn't have it before
        if (pid !== undefined && name === undefined) {
          validator.validateProcessTarget(info.pid, info.name);
        }

        const lines = [
          `✓ Attached to process`,
          `  PID:          ${info.pid}`,
          `  Name:         ${info.name}`,
          `  Architecture: ${info.arch}`,
          `  Base Address: ${info.baseAddress}`,
        ];

        return textContent(lines.join("\n"));
      } catch (err) {
        return errorContent(`Failed to attach: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // ── detach ──────────────────────────────────────────────────────
  server.tool(
    "detach",
    "Detach from the currently attached process.",
    {},
    async () => {
      try {
        processManager.detach();
        return textContent("✓ Detached from process.");
      } catch (err) {
        return errorContent(`Failed to detach: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // ── process_info ────────────────────────────────────────────────
  server.tool(
    "process_info",
    "Get detailed information about the currently attached process.",
    {},
    async () => {
      try {
        const info = processManager.getProcessInfo();

        const lines = [
          `Process Information`,
          `${"─".repeat(40)}`,
          `  PID:          ${info.pid}`,
          `  Name:         ${info.name}`,
          `  Architecture: ${info.arch}`,
          `  Base Address: ${info.baseAddress}`,
        ];

        return textContent(lines.join("\n"));
      } catch (err) {
        return errorContent(`Failed to get process info: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );
}

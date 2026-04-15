/**
 * Module and region tools: get_modules, get_base_address, get_regions.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { MemoryEngine } from "../memory/index.js";
import type { SafetyValidator } from "../safety/validator.js";
import type { AuditLogger } from "../safety/audit.js";
import { formatSize, textContent, errorContent } from "./utils.js";

export function registerModuleTools(
  server: McpServer,
  engine: MemoryEngine,
  _validator: SafetyValidator,
  _auditLogger: AuditLogger,
): void {

  // ── get_modules ─────────────────────────────────────────────────
  server.tool(
    "get_modules",
    "List loaded modules (DLLs/EXEs) in the attached process. Optional filter matches module names.",
    {
      filter: z.string().optional()
        .describe("Optional name filter (case-insensitive substring match)"),
    },
    async ({ filter }) => {
      try {
        const modules = engine.getModules(filter);

        if (modules.length === 0) {
          return textContent(filter
            ? `No modules found matching "${filter}".`
            : "No modules found.");
        }

        const header = `Found ${modules.length} module(s):\n`;
        const divider = "─".repeat(70) + "\n";

        const rows = modules.map(m =>
          `  ${m.baseAddress.padEnd(20)}  ${formatSize(m.size).padStart(10)}  ${m.name}`
        ).join("\n");

        const colHeader = `  ${"Base Address".padEnd(20)}  ${"Size".padStart(10)}  Name\n`;

        return textContent(header + divider + colHeader + divider + rows);
      } catch (err) {
        return errorContent(`get_modules failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // ── get_base_address ────────────────────────────────────────────
  server.tool(
    "get_base_address",
    "Get the base address of a specific loaded module by name.",
    {
      module: z.string().describe("Module name or partial match (e.g. 'notepad.exe', 'ntdll')"),
    },
    async ({ module: moduleName }) => {
      try {
        const baseAddr = engine.getBaseAddress(moduleName);
        const addrStr = "0x" + baseAddr.toString(16).toUpperCase();

        // Also get full module list to find size info
        const modules = engine.getModules(moduleName);
        const mod = modules.find(m =>
          m.name.toLowerCase() === moduleName.toLowerCase()
        ) ?? modules[0];

        const lines = [
          `Module: ${mod?.name ?? moduleName}`,
          `  Base Address: ${addrStr}`,
        ];
        if (mod) {
          lines.push(`  Size:         ${formatSize(mod.size)}`);
          lines.push(`  Path:         ${mod.path}`);
        }

        return textContent(lines.join("\n"));
      } catch (err) {
        return errorContent(`get_base_address failed for "${moduleName}": ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // ── get_regions ─────────────────────────────────────────────────
  server.tool(
    "get_regions",
    "List memory regions (via VirtualQueryEx) in the attached process. Filter by state and optionally protection.",
    {
      filter: z.enum(["committed", "reserved", "all"]).default("committed")
        .describe("Region state filter (default: committed)"),
      protection: z.string().optional()
        .describe("Optional protection filter (e.g. 'RW', 'RX', 'RWX') — applied client-side"),
    },
    async ({ filter, protection }) => {
      try {
        const regions = engine.getRegions(filter);

        // Client-side protection filter if provided
        const filtered = protection
          ? regions.filter(r => r.protection.toUpperCase().includes(protection.toUpperCase()))
          : regions;

        if (filtered.length === 0) {
          return textContent("No memory regions found matching the given filters.");
        }

        const header = `Found ${filtered.length} region(s) (filter: ${filter}${protection ? `, protection: ${protection}` : ""}):\n`;
        const divider = "─".repeat(80) + "\n";
        const colHeader = `  ${"Base Address".padEnd(20)}  ${"Size".padStart(10)}  ${"State".padEnd(12)}  ${"Protection".padEnd(24)}  Type\n`;

        const rows = filtered.map(r =>
          `  ${r.baseAddress.padEnd(20)}  ${formatSize(r.size).padStart(10)}  ${r.state.padEnd(12)}  ${r.protection.padEnd(24)}  ${r.type}`
        ).join("\n");

        return textContent(header + divider + colHeader + divider + rows);
      } catch (err) {
        return errorContent(`get_regions failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );
}

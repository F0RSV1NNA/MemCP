/**
 * Memory scan tools: scan_memory, scan_value.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { MemoryEngine } from "../memory/index.js";
import type { SafetyValidator } from "../safety/validator.js";
import type { AuditLogger } from "../safety/audit.js";
import type { SafetyConfig } from "../types.js";
import { formatAddress, textContent, errorContent, writeIntToBuffer, writeFloatToBuffer } from "./utils.js";

/** Default scan range: full user-mode address space. */
const DEFAULT_START = 0x10000n;
const DEFAULT_END = 0x7FFFFFFFFFFFn;

/**
 * Parse a hex pattern string (e.g. "FF ?? 00 AB") into pattern + mask buffers.
 * '??' bytes get mask 0x00 (wildcard), concrete bytes get mask 0xFF.
 */
function parsePattern(hex: string): { pattern: Buffer; mask: Buffer } {
  const tokens = hex.trim().split(/\s+/);
  const patternBytes: number[] = [];
  const maskBytes: number[] = [];

  for (const token of tokens) {
    if (token === "??" || token === "?") {
      patternBytes.push(0x00);
      maskBytes.push(0x00);
    } else {
      const byte = parseInt(token, 16);
      if (isNaN(byte) || byte < 0 || byte > 255) {
        throw new Error(`Invalid byte in pattern: "${token}"`);
      }
      patternBytes.push(byte);
      maskBytes.push(0xFF);
    }
  }

  return {
    pattern: Buffer.from(patternBytes),
    mask: Buffer.from(maskBytes),
  };
}

/**
 * Resolve scan range. If a module name is given, scope to that module.
 * Otherwise scan the full user-mode address space.
 */
function resolveScanRange(
  engine: MemoryEngine,
  region?: string,
): { start: bigint; end: bigint } {
  if (!region) {
    return { start: DEFAULT_START, end: DEFAULT_END };
  }

  const modules = engine.getModules(region);
  if (modules.length === 0) {
    throw new Error(`Module "${region}" not found — cannot scope scan.`);
  }

  const exact = modules.find(m => m.name.toLowerCase() === region.toLowerCase());
  const mod = exact ?? modules[0];

  const base = BigInt(mod.baseAddress);
  return { start: base, end: base + BigInt(mod.size) };
}

export function registerScanTools(
  server: McpServer,
  engine: MemoryEngine,
  _validator: SafetyValidator,
  _auditLogger: AuditLogger,
  limits: SafetyConfig,
): void {

  // ── scan_memory ─────────────────────────────────────────────────
  server.tool(
    "scan_memory",
    "Search for a byte pattern in process memory. Supports '??' wildcards for unknown bytes (e.g. 'FF ?? 00 AB').",
    {
      pattern: z.string()
        .describe("Hex byte pattern with optional '??' wildcards (e.g. 'FF 00 ?? AB 12')"),
      region: z.string().optional()
        .describe("Optional module name to scope the search to"),
      max_results: z.number().int().positive().default(100)
        .describe("Maximum number of results to return (default: 100)"),
    },
    async ({ pattern: patternStr, region, max_results }) => {
      try {
        const effectiveMax = Math.min(max_results, limits.maxScanResults);
        const { pattern, mask } = parsePattern(patternStr);
        const { start, end } = resolveScanRange(engine, region);

        const results = engine.scan(pattern, mask, start, end, effectiveMax);

        if (results.length === 0) {
          return textContent(
            `No matches found for pattern "${patternStr}"` +
            (region ? ` in module "${region}"` : "") + "."
          );
        }

        const header = `Found ${results.length} match(es) for "${patternStr}"` +
          (region ? ` in "${region}"` : "") +
          (results.length >= effectiveMax ? ` (capped at ${effectiveMax})` : "") +
          ":\n\n";

        const rows = results.map((addr, i) =>
          `  ${String(i + 1).padStart(4)}.  ${formatAddress(addr)}`
        ).join("\n");

        return textContent(header + rows);
      } catch (err) {
        return errorContent(`scan_memory failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // ── scan_value ──────────────────────────────────────────────────
  server.tool(
    "scan_value",
    "Search for a typed value (integer or float) in process memory.",
    {
      type: z.enum(["i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "f32", "f64"])
        .describe("Value type to scan for"),
      value: z.number()
        .describe("Value to search for"),
      region: z.string().optional()
        .describe("Optional module name to scope the search to"),
      max_results: z.number().int().positive().default(100)
        .describe("Maximum number of results to return (default: 100)"),
    },
    async ({ type, value, region, max_results }) => {
      try {
        const effectiveMax = Math.min(max_results, limits.maxScanResults);

        // Convert value to byte pattern (exact match — all mask bytes 0xFF)
        let patternBuf: Buffer;
        if (type === "f32" || type === "f64") {
          patternBuf = writeFloatToBuffer(type, value);
        } else {
          patternBuf = writeIntToBuffer(type, value);
        }

        const maskBuf = Buffer.alloc(patternBuf.length, 0xFF);
        const { start, end } = resolveScanRange(engine, region);

        const results = engine.scan(patternBuf, maskBuf, start, end, effectiveMax);

        const patternHex = Array.from(patternBuf)
          .map(b => b.toString(16).toUpperCase().padStart(2, "0"))
          .join(" ");

        if (results.length === 0) {
          return textContent(
            `No matches found for ${type} value ${value}` +
            (region ? ` in module "${region}"` : "") + "."
          );
        }

        const header = `Found ${results.length} match(es) for ${type} = ${value} (pattern: ${patternHex})` +
          (region ? ` in "${region}"` : "") +
          (results.length >= effectiveMax ? ` (capped at ${effectiveMax})` : "") +
          ":\n\n";

        const rows = results.map((addr, i) =>
          `  ${String(i + 1).padStart(4)}.  ${formatAddress(addr)}`
        ).join("\n");

        return textContent(header + rows);
      } catch (err) {
        return errorContent(`scan_value failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );
}

/**
 * Memory read tools: read_bytes, read_int, read_float, read_string, read_pointer.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { MemoryEngine } from "../memory/index.js";
import type { SafetyValidator } from "../safety/validator.js";
import type { AuditLogger } from "../safety/audit.js";
import type { SafetyConfig } from "../types.js";
import {
  parseAddress, formatAddress, hexDump,
  textContent, errorContent,
  INT_TYPE_SIZES, FLOAT_TYPE_SIZES,
  readIntFromBuffer, readFloatFromBuffer,
} from "./utils.js";

export function registerReadTools(
  server: McpServer,
  engine: MemoryEngine,
  validator: SafetyValidator,
  _auditLogger: AuditLogger,
  limits: SafetyConfig,
): void {

  // ── read_bytes ──────────────────────────────────────────────────
  server.tool(
    "read_bytes",
    "Read raw bytes from memory at the given address. Returns a hex dump with ASCII preview.",
    {
      address: z.string().describe("Hex address to read from (e.g. '0x7FF6A1B20000')"),
      size: z.number().int().positive().max(limits.maxReadSize)
        .describe(`Number of bytes to read (max ${limits.maxReadSize})`),
    },
    async ({ address, size }) => {
      try {
        const addr = parseAddress(address);
        validator.validateRead(addr, size);

        const buffer = await engine.read(addr, size);
        const dump = hexDump(buffer, addr);
        const header = `Read ${buffer.length} byte(s) from ${formatAddress(addr)}:\n\n`;

        return textContent(header + dump);
      } catch (err) {
        return errorContent(`read_bytes failed at ${address}: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // ── read_int ────────────────────────────────────────────────────
  server.tool(
    "read_int",
    "Read an integer value from memory. Supports signed/unsigned 8–64 bit integers (little-endian).",
    {
      address: z.string().describe("Hex address to read from"),
      type: z.enum(["i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64"])
        .describe("Integer type to read"),
    },
    async ({ address, type }) => {
      try {
        const addr = parseAddress(address);
        const size = INT_TYPE_SIZES[type];
        validator.validateRead(addr, size);

        const buffer = await engine.read(addr, size);
        const value = readIntFromBuffer(buffer, type);

        const hexValue = typeof value === "string"
          ? value  // Already in hex format for i64/u64
          : typeof value === "bigint"
          ? "0x" + value.toString(16).toUpperCase()
          : "0x" + (Number(value) >>> 0).toString(16).toUpperCase();

        return textContent(
          `${type} at ${formatAddress(addr)}\n` +
          `  Value: ${value.toString()}\n` +
          `  Hex:   ${hexValue}\n` +
          `  Raw:   ${buffer.toString("hex").toUpperCase()}`
        );
      } catch (err) {
        return errorContent(`read_int failed at ${address}: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // ── read_float ──────────────────────────────────────────────────
  server.tool(
    "read_float",
    "Read a float (f32) or double (f64) value from memory (little-endian IEEE 754).",
    {
      address: z.string().describe("Hex address to read from"),
      type: z.enum(["f32", "f64"]).describe("Float type: f32 (4 bytes) or f64 (8 bytes)"),
    },
    async ({ address, type }) => {
      try {
        const addr = parseAddress(address);
        const size = FLOAT_TYPE_SIZES[type];
        validator.validateRead(addr, size);

        const buffer = await engine.read(addr, size);
        const value = readFloatFromBuffer(buffer, type);

        return textContent(
          `${type} at ${formatAddress(addr)}\n` +
          `  Value: ${value}\n` +
          `  Raw:   ${buffer.toString("hex").toUpperCase()}`
        );
      } catch (err) {
        return errorContent(`read_float failed at ${address}: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // ── read_string ─────────────────────────────────────────────────
  server.tool(
    "read_string",
    "Read a null-terminated string from memory. Supports ASCII, UTF-8, and UTF-16LE encodings.",
    {
      address: z.string().describe("Hex address to read from"),
      encoding: z.enum(["ascii", "utf8", "utf16"]).default("utf8")
        .describe("String encoding (default: utf8)"),
      max_length: z.number().int().positive().default(256)
        .describe("Maximum bytes to read before giving up (default: 256)"),
    },
    async ({ address, encoding, max_length }) => {
      try {
        const addr = parseAddress(address);
        const readSize = Math.min(max_length, limits.maxReadSize);
        validator.validateRead(addr, readSize);

        const buffer = await engine.read(addr, readSize);

        let decoded: string;
        let terminatorSize: number;

        if (encoding === "utf16") {
          terminatorSize = 2;
          // Find null terminator (two zero bytes on even boundary)
          let end = buffer.length;
          for (let i = 0; i < buffer.length - 1; i += 2) {
            if (buffer[i] === 0 && buffer[i + 1] === 0) {
              end = i;
              break;
            }
          }
          decoded = buffer.subarray(0, end).toString("utf16le");
        } else {
          terminatorSize = 1;
          const nullIdx = buffer.indexOf(0);
          const strBuf = nullIdx >= 0 ? buffer.subarray(0, nullIdx) : buffer;
          decoded = strBuf.toString(encoding === "ascii" ? "ascii" : "utf8");
        }

        return textContent(
          `String at ${formatAddress(addr)} (${encoding}):\n` +
          `  Value:    "${decoded}"\n` +
          `  Length:   ${decoded.length} chars\n` +
          `  Encoding: ${encoding}\n` +
          `  Terminator size: ${terminatorSize} byte(s)`
        );
      } catch (err) {
        return errorContent(`read_string failed at ${address}: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // ── read_pointer ────────────────────────────────────────────────
  server.tool(
    "read_pointer",
    "Read a pointer (8 bytes on x64) and optionally follow the pointer chain up to a given depth.",
    {
      address: z.string().describe("Hex address to read the pointer from"),
      depth: z.number().int().min(1).max(10).default(1)
        .describe("How many levels of indirection to follow (default: 1, max: 10)"),
    },
    async ({ address, depth }) => {
      try {
        const POINTER_SIZE = 8; // x64
        const chain: { address: string; pointsTo: string }[] = [];
        let currentAddr = parseAddress(address);

        for (let i = 0; i < depth; i++) {
          validator.validateRead(currentAddr, POINTER_SIZE);
          const buffer = await engine.read(currentAddr, POINTER_SIZE);
          const pointsTo = buffer.readBigUInt64LE(0);

          chain.push({
            address: formatAddress(currentAddr),
            pointsTo: formatAddress(pointsTo),
          });

          if (pointsTo === 0n) {
            // Null pointer — stop following
            break;
          }
          currentAddr = pointsTo;
        }

        const lines = chain.map((entry, i) => {
          const prefix = i === 0 ? "→" : "  →";
          return `  ${" ".repeat(i * 2)}${prefix} [${entry.address}] = ${entry.pointsTo}`;
        });

        const header = `Pointer chain (depth ${chain.length}/${depth}):\n`;
        return textContent(header + lines.join("\n"));
      } catch (err) {
        return errorContent(`read_pointer failed at ${address}: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );
}

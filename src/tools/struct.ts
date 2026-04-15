/**
 * Structured read tool: read_struct.
 *
 * Lets the AI agent define C-like structs and read them as named objects
 * from process memory — the single most useful tool for live RE.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { MemoryEngine } from "../memory/index.js";
import type { SafetyValidator } from "../safety/validator.js";
import type { AuditLogger } from "../safety/audit.js";
import type { SafetyConfig } from "../types.js";
import {
  parseAddress, formatAddress,
  textContent, errorContent,
  INT_TYPE_SIZES, FLOAT_TYPE_SIZES,
  readIntFromBuffer, readFloatFromBuffer,
} from "./utils.js";

/** All primitive types we allow in struct field definitions. */
const PRIMITIVE_TYPES = [
  "i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64",
  "f32", "f64",
  "bool",
  "pointer",
] as const;

type PrimitiveType = typeof PRIMITIVE_TYPES[number];

/** Size in bytes for each primitive type. */
function primitiveSize(type: PrimitiveType): number {
  if (type in INT_TYPE_SIZES) return INT_TYPE_SIZES[type];
  if (type in FLOAT_TYPE_SIZES) return FLOAT_TYPE_SIZES[type];
  if (type === "bool") return 1;
  if (type === "pointer") return 8;
  throw new Error(`Unknown primitive type: ${type}`);
}

/** Read a single primitive value from a buffer at a given offset. */
function readPrimitive(
  buffer: Buffer,
  offset: number,
  type: PrimitiveType,
): string | number | bigint | boolean {
  const slice = buffer.subarray(offset, offset + primitiveSize(type));

  if (type === "bool") {
    return slice[0] !== 0;
  }
  if (type === "pointer") {
    const ptr = slice.readBigUInt64LE(0);
    return "0x" + ptr.toString(16).toUpperCase().padStart(16, "0");
  }
  if (type === "f32" || type === "f64") {
    return readFloatFromBuffer(slice, type);
  }
  return readIntFromBuffer(slice, type);
}

/** Format a primitive value for display. */
function formatValue(value: string | number | bigint | boolean, type: PrimitiveType): string {
  if (type === "bool") return String(value);
  if (type === "pointer") return String(value);
  if (typeof value === "bigint") {
    return `${value} (0x${value.toString(16).toUpperCase()})`;
  }
  if (type === "f32" || type === "f64") {
    return String(value);
  }
  // Integer types
  const num = Number(value);
  return `${num} (0x${(num >>> 0).toString(16).toUpperCase()})`;
}

export function registerStructTools(
  server: McpServer,
  engine: MemoryEngine,
  validator: SafetyValidator,
  _auditLogger: AuditLogger,
  limits: SafetyConfig,
): void {

  // ── read_struct ─────────────────────────────────────────────────
  server.tool(
    "read_struct",
    "Read a structured type from memory. Define C-like struct fields with name, type, and offset. " +
    "Returns all field values as a named object. Supports: i8/u8/i16/u16/i32/u32/i64/u64/f32/f64/bool/pointer.",
    {
      address: z.string().describe("Hex address of the struct base (e.g. '0x7FF6A1B20000')"),
      fields: z.array(z.object({
        name: z.string().describe("Field name (e.g. 'health')"),
        type: z.enum(["i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64",
                       "f32", "f64", "bool", "pointer"])
          .describe("Primitive type of the field"),
        offset: z.number().int().min(0)
          .describe("Byte offset from struct base address"),
      })).min(1).max(64)
        .describe("Array of struct field definitions [{name, type, offset}, ...]"),
    },
    async ({ address, fields }) => {
      try {
        const baseAddr = parseAddress(address);

        // Compute total read size: max(offset + sizeof(type)) across all fields
        let maxEnd = 0;
        for (const field of fields) {
          const fieldEnd = field.offset + primitiveSize(field.type as PrimitiveType);
          if (fieldEnd > maxEnd) maxEnd = fieldEnd;
        }

        if (maxEnd > limits.maxReadSize) {
          return errorContent(
            `Struct spans ${maxEnd} bytes, exceeds max read size of ${limits.maxReadSize} bytes.`
          );
        }

        validator.validateRead(baseAddr, maxEnd);
        const buffer = await engine.read(baseAddr, maxEnd);

        // Read each field
        const result: Record<string, unknown> = {};
        const lines: string[] = [
          `Struct at ${formatAddress(baseAddr)} (${maxEnd} bytes, ${fields.length} fields):`,
          "─".repeat(60),
        ];

        for (const field of fields) {
          const fieldAddr = formatAddress(baseAddr + BigInt(field.offset));
          const value = readPrimitive(buffer, field.offset, field.type as PrimitiveType);
          result[field.name] = value;

          const display = formatValue(value, field.type as PrimitiveType);
          lines.push(
            `  +0x${field.offset.toString(16).padStart(4, "0")}  ${field.name.padEnd(24)}  ${field.type.padEnd(8)}  ${display}`
          );
        }

        return textContent(lines.join("\n"));
      } catch (err) {
        return errorContent(`read_struct failed at ${address}: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );
}

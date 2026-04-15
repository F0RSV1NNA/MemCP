/**
 * Memory write tools: write_bytes, write_int, write_float, write_string.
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
  writeIntToBuffer, writeFloatToBuffer,
} from "./utils.js";

export function registerWriteTools(
  server: McpServer,
  engine: MemoryEngine,
  validator: SafetyValidator,
  auditLogger: AuditLogger,
  limits: SafetyConfig,
): void {

  // ── write_bytes ─────────────────────────────────────────────────
  server.tool(
    "write_bytes",
    "Write raw bytes to memory at the given address. Data is hex-encoded (e.g. 'FF00AB12').",
    {
      address: z.string().describe("Hex address to write to"),
      data: z.string().regex(/^[0-9a-fA-F]*$/, "Data must be hex-encoded bytes (e.g. 'FF00AB12')")
        .describe("Hex-encoded bytes to write"),
    },
    async ({ address, data }) => {
      try {
        if (data.length % 2 !== 0) {
          return errorContent("Hex data must have an even number of characters.");
        }

        const addr = parseAddress(address);
        const newBytes = Buffer.from(data, "hex");

        if (newBytes.length > limits.maxWriteSize) {
          return errorContent(`Write size ${newBytes.length} exceeds maximum of ${limits.maxWriteSize} bytes.`);
        }

        validator.validateWrite(addr, newBytes.length);

        // Read old bytes for audit trail
        const oldBytes = engine.read(addr, newBytes.length);
        engine.write(addr, newBytes);
        auditLogger.logWrite(addr, newBytes.length, oldBytes, newBytes);

        return textContent(
          `✓ Wrote ${newBytes.length} byte(s) at ${formatAddress(addr)}\n` +
          `  Old: ${oldBytes.toString("hex").toUpperCase()}\n` +
          `  New: ${newBytes.toString("hex").toUpperCase()}`
        );
      } catch (err) {
        return errorContent(`write_bytes failed at ${address}: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // ── write_int ───────────────────────────────────────────────────
  server.tool(
    "write_int",
    "Write an integer value to memory. Supports signed/unsigned 8–64 bit (little-endian).",
    {
      address: z.string().describe("Hex address to write to"),
      type: z.enum(["i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64"])
        .describe("Integer type to write"),
      value: z.union([z.number(), z.string()])
        .describe("Integer value to write. For i64/u64 types, use string (e.g., '0x7FFFFFFFFFFFFFFF') to preserve precision."),
    },
    async ({ address, type, value }) => {
      try {
        const addr = parseAddress(address);
        const size = INT_TYPE_SIZES[type];
        validator.validateWrite(addr, size);

        // Read old value
        const oldBuf = engine.read(addr, size);
        const oldValue = readIntFromBuffer(oldBuf, type);

        // Write new value
        const newBuf = writeIntToBuffer(type, value);
        engine.write(addr, newBuf);
        auditLogger.logWrite(addr, size, oldBuf, newBuf);

        return textContent(
          `✓ Wrote ${type} at ${formatAddress(addr)}\n` +
          `  Old: ${oldValue.toString()}\n` +
          `  New: ${value}\n` +
          `  Raw: ${newBuf.toString("hex").toUpperCase()}`
        );
      } catch (err) {
        return errorContent(`write_int failed at ${address}: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // ── write_float ─────────────────────────────────────────────────
  server.tool(
    "write_float",
    "Write a float (f32) or double (f64) to memory (little-endian IEEE 754).",
    {
      address: z.string().describe("Hex address to write to"),
      type: z.enum(["f32", "f64"]).describe("Float type: f32 (4 bytes) or f64 (8 bytes)"),
      value: z.number().describe("Float value to write"),
    },
    async ({ address, type, value }) => {
      try {
        const addr = parseAddress(address);
        const size = FLOAT_TYPE_SIZES[type];
        validator.validateWrite(addr, size);

        // Read old value
        const oldBuf = engine.read(addr, size);
        const oldValue = readFloatFromBuffer(oldBuf, type);

        // Write new value
        const newBuf = writeFloatToBuffer(type, value);
        engine.write(addr, newBuf);
        auditLogger.logWrite(addr, size, oldBuf, newBuf);

        return textContent(
          `✓ Wrote ${type} at ${formatAddress(addr)}\n` +
          `  Old: ${oldValue}\n` +
          `  New: ${value}\n` +
          `  Raw: ${newBuf.toString("hex").toUpperCase()}`
        );
      } catch (err) {
        return errorContent(`write_float failed at ${address}: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // ── write_string ────────────────────────────────────────────────
  server.tool(
    "write_string",
    "Write a string to memory. Supports ASCII, UTF-8, and UTF-16LE. Null-terminates by default.",
    {
      address: z.string().describe("Hex address to write to"),
      value: z.string().describe("String value to write"),
      encoding: z.enum(["ascii", "utf8", "utf16"]).default("utf8")
        .describe("String encoding (default: utf8)"),
      null_terminate: z.boolean().default(true)
        .describe("Append null terminator (default: true)"),
    },
    async ({ address, value, encoding, null_terminate }) => {
      try {
        const addr = parseAddress(address);

        let encoded: Buffer;
        if (encoding === "utf16") {
          const strBuf = Buffer.from(value, "utf16le");
          encoded = null_terminate
            ? Buffer.concat([strBuf, Buffer.alloc(2)]) // two null bytes for UTF-16
            : strBuf;
        } else {
          const enc = encoding === "ascii" ? "ascii" : "utf8";
          const strBuf = Buffer.from(value, enc);
          encoded = null_terminate
            ? Buffer.concat([strBuf, Buffer.alloc(1)])
            : strBuf;
        }

        if (encoded.length > limits.maxWriteSize) {
          return errorContent(
            `Encoded string is ${encoded.length} bytes, exceeds max write size of ${limits.maxWriteSize} bytes.`
          );
        }

        validator.validateWrite(addr, encoded.length);

        // Read old bytes for audit
        const oldBytes = engine.read(addr, encoded.length);
        engine.write(addr, encoded);
        auditLogger.logWrite(addr, encoded.length, oldBytes, encoded);

        return textContent(
          `✓ Wrote string at ${formatAddress(addr)}\n` +
          `  Value:    "${value}"\n` +
          `  Encoding: ${encoding}\n` +
          `  Size:     ${encoded.length} byte(s) (null_terminate: ${null_terminate})\n` +
          `  Raw:      ${encoded.toString("hex").toUpperCase()}`
        );
      } catch (err) {
        return errorContent(`write_string failed at ${address}: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );
}

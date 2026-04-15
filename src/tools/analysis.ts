/**
 * Analysis tools: diff_memory, watch_address, resolve_pointer_chain.
 *
 * These are the core reverse-engineering analysis primitives that let
 * an AI agent find dynamic values, track changes, and navigate pointer
 * structures in a live process.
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

// ── In-memory snapshot store for diff_memory ──────────────────────

interface MemorySnapshot {
  address: bigint;
  size: number;
  data: Buffer;
  timestamp: number;
}

const snapshotStore = new Map<string, MemorySnapshot>();
let snapshotCounter = 0;

// ── Helpers ───────────────────────────────────────────────────────

function readTypedValue(
  engine: MemoryEngine,
  address: bigint,
  type: string,
): { value: string | number | bigint; raw: Buffer } {
  const isFloat = type === "f32" || type === "f64";
  const size = isFloat ? FLOAT_TYPE_SIZES[type] : INT_TYPE_SIZES[type];
  if (!size) throw new Error(`Unknown type: ${type}`);

  const raw = engine.read(address, size);
  const value = isFloat
    ? readFloatFromBuffer(raw, type)
    : readIntFromBuffer(raw, type);

  return { value, raw };
}

export function registerAnalysisTools(
  server: McpServer,
  engine: MemoryEngine,
  validator: SafetyValidator,
  _auditLogger: AuditLogger,
  limits: SafetyConfig,
): void {

  // ── diff_memory ─────────────────────────────────────────────────
  server.tool(
    "diff_memory",
    "Compare memory against a previous snapshot. On first call (no snapshot_id), takes a snapshot and returns its ID. " +
    "On second call (with snapshot_id), reads memory again and reports all changed bytes with offsets. " +
    "Critical for finding dynamic values like health, score, ammo.",
    {
      address: z.string().describe("Hex address to snapshot/compare"),
      size: z.number().int().positive().max(65536)
        .describe("Number of bytes to snapshot (max 65536)"),
      snapshot_id: z.string().optional()
        .describe("Previous snapshot ID to compare against. Omit to take a new snapshot."),
    },
    async ({ address, size, snapshot_id }) => {
      try {
        const addr = parseAddress(address);
        const readSize = Math.min(size, limits.maxReadSize);
        validator.validateRead(addr, readSize);

        const currentData = engine.read(addr, readSize);

        // ── Take snapshot mode ──
        if (!snapshot_id) {
          const id = `snap_${++snapshotCounter}`;
          snapshotStore.set(id, {
            address: addr,
            size: readSize,
            data: Buffer.from(currentData),
            timestamp: Date.now(),
          });

          return textContent(
            `✓ Snapshot taken\n` +
            `  ID:      ${id}\n` +
            `  Address: ${formatAddress(addr)}\n` +
            `  Size:    ${readSize} bytes\n` +
            `  Time:    ${new Date().toISOString()}\n\n` +
            `Call diff_memory again with snapshot_id="${id}" after the value changes to see the diff.`
          );
        }

        // ── Compare mode ──
        const snapshot = snapshotStore.get(snapshot_id);
        if (!snapshot) {
          return errorContent(
            `Snapshot "${snapshot_id}" not found. Available: ${[...snapshotStore.keys()].join(", ") || "(none)"}`
          );
        }

        // Address and size must match
        if (snapshot.address !== addr) {
          return errorContent(
            `Address mismatch: snapshot was at ${formatAddress(snapshot.address)}, ` +
            `but you specified ${formatAddress(addr)}.`
          );
        }

        const compareSize = Math.min(snapshot.size, readSize, currentData.length, snapshot.data.length);
        const changes: { offset: number; old: number; new_: number }[] = [];

        for (let i = 0; i < compareSize; i++) {
          if (snapshot.data[i] !== currentData[i]) {
            changes.push({
              offset: i,
              old: snapshot.data[i],
              new_: currentData[i],
            });
          }
        }

        const elapsed = Date.now() - snapshot.timestamp;

        if (changes.length === 0) {
          return textContent(
            `No changes detected at ${formatAddress(addr)} (${compareSize} bytes compared, ${elapsed}ms elapsed).`
          );
        }

        const header =
          `Found ${changes.length} changed byte(s) at ${formatAddress(addr)}\n` +
          `  Compared: ${compareSize} bytes\n` +
          `  Elapsed:  ${elapsed}ms since snapshot\n` +
          "─".repeat(55) + "\n" +
          `  ${"Offset".padEnd(12)}  ${"Old".padEnd(6)}  ${"New".padEnd(6)}  Offset (hex)\n` +
          "─".repeat(55) + "\n";

        const rows = changes.slice(0, 200).map(c =>
          `  +${String(c.offset).padEnd(11)} ` +
          ` ${c.old.toString(16).toUpperCase().padStart(2, "0").padEnd(6)} ` +
          ` ${c.new_.toString(16).toUpperCase().padStart(2, "0").padEnd(6)} ` +
          ` +0x${c.offset.toString(16)}`
        ).join("\n");

        const footer = changes.length > 200
          ? `\n... and ${changes.length - 200} more changes (showing first 200)`
          : "";

        // Clean up used snapshot
        snapshotStore.delete(snapshot_id);

        return textContent(header + rows + footer);
      } catch (err) {
        return errorContent(`diff_memory failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // ── watch_address ───────────────────────────────────────────────
  server.tool(
    "watch_address",
    "Poll a memory address and return when the value changes (or after timeout). " +
    "Reads the current value, then polls at the given interval. " +
    "Returns the old value, new value, and time elapsed.",
    {
      address: z.string().describe("Hex address to watch"),
      type: z.enum(["i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "f32", "f64"])
        .describe("Value type to monitor"),
      interval_ms: z.number().int().positive().default(100)
        .describe("Polling interval in milliseconds (default: 100)"),
      timeout_ms: z.number().int().positive().default(10000)
        .describe("Maximum time to wait in milliseconds (default: 10000)"),
    },
    async ({ address, type, interval_ms, timeout_ms }) => {
      try {
        const addr = parseAddress(address);
        const isFloat = type === "f32" || type === "f64";
        const size = isFloat ? FLOAT_TYPE_SIZES[type] : INT_TYPE_SIZES[type];
        validator.validateRead(addr, size);

        // Clamp timeout to 30 seconds max to avoid blocking MCP too long
        const effectiveTimeout = Math.min(timeout_ms, 30000);
        const effectiveInterval = Math.max(interval_ms, 10); // min 10ms

        // Read initial value
        const initial = readTypedValue(engine, addr, type);
        const startTime = Date.now();
        let polls = 0;

        // Synchronous polling loop (koffi reads are synchronous)
        const sleepArray = new Int32Array(new SharedArrayBuffer(4));
        while (Date.now() - startTime < effectiveTimeout) {
          Atomics.wait(sleepArray, 0, 0, effectiveInterval);
          polls++;

          const current = readTypedValue(engine, addr, type);

          // Compare raw bytes for exact change detection
          if (!current.raw.equals(initial.raw)) {
            const elapsed = Date.now() - startTime;
            return textContent(
              `✓ Value changed at ${formatAddress(addr)} (${type})\n` +
              `  Old:     ${initial.value.toString()}\n` +
              `  New:     ${current.value.toString()}\n` +
              `  Elapsed: ${elapsed}ms (${polls} polls)\n` +
              `  Raw old: ${initial.raw.toString("hex").toUpperCase()}\n` +
              `  Raw new: ${current.raw.toString("hex").toUpperCase()}`
            );
          }
        }

        return textContent(
          `⏱ Timeout — no change detected at ${formatAddress(addr)} (${type})\n` +
          `  Value:   ${initial.value.toString()}\n` +
          `  Waited:  ${effectiveTimeout}ms (${polls} polls at ${effectiveInterval}ms interval)`
        );
      } catch (err) {
        return errorContent(`watch_address failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // ── resolve_pointer_chain ───────────────────────────────────────
  server.tool(
    "resolve_pointer_chain",
    "Follow a multi-level pointer chain: read base → add offset[0] → read → add offset[1] → read → ... " +
    "Returns all intermediate addresses and the final resolved address. " +
    "Essential for game hacking and navigating object hierarchies.",
    {
      base_address: z.string().describe("Starting address (hex) — typically a module base + static offset"),
      offsets: z.array(z.number().int()).min(1).max(20)
        .describe("Array of offsets to apply at each level (e.g. [0x10, 0x20, 0x8])"),
      read_final: z.enum(["i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "f32", "f64", "pointer", "none"])
        .default("none")
        .describe("Optionally read a typed value at the final resolved address (default: none)"),
    },
    async ({ base_address, offsets, read_final }) => {
      try {
        const POINTER_SIZE = 8;
        const baseAddr = parseAddress(base_address);
        const chain: { level: number; address: string; deref: string; offset: string }[] = [];

        let currentAddr = baseAddr;

        for (let i = 0; i < offsets.length; i++) {
          const offset = offsets[i];

          // Read pointer at current address
          validator.validateRead(currentAddr, POINTER_SIZE);
          const ptrBuf = engine.read(currentAddr, POINTER_SIZE);
          const pointsTo = ptrBuf.readBigUInt64LE(0);

          if (pointsTo === 0n) {
            chain.push({
              level: i,
              address: formatAddress(currentAddr),
              deref: "NULL",
              offset: `+0x${offset.toString(16)}`,
            });
            return textContent(
              buildChainOutput(chain, baseAddr, offsets) + "\n\n⚠ Chain broken: NULL pointer at level " + i
            );
          }

          chain.push({
            level: i,
            address: formatAddress(currentAddr),
            deref: formatAddress(pointsTo),
            offset: `+0x${offset.toString(16)}`,
          });

          // Apply offset for next level
          currentAddr = pointsTo + BigInt(offset);
        }

        const finalAddr = currentAddr;
        let finalValue = "";

        // Optionally read a value at the final address
        if (read_final && read_final !== "none") {
          try {
            if (read_final === "pointer") {
              validator.validateRead(finalAddr, POINTER_SIZE);
              const buf = engine.read(finalAddr, POINTER_SIZE);
              const ptr = buf.readBigUInt64LE(0);
              finalValue = `\n  Final value (pointer): ${formatAddress(ptr)}`;
            } else {
              const { value } = readTypedValue(engine, finalAddr, read_final);
              finalValue = `\n  Final value (${read_final}): ${value.toString()}`;
            }
          } catch (err) {
            finalValue = `\n  Final read failed: ${err instanceof Error ? err.message : String(err)}`;
          }
        }

        return textContent(
          buildChainOutput(chain, baseAddr, offsets) +
          `\n  ═══ Final address: ${formatAddress(finalAddr)}` +
          finalValue
        );
      } catch (err) {
        return errorContent(`resolve_pointer_chain failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );
}

function buildChainOutput(
  chain: { level: number; address: string; deref: string; offset: string }[],
  baseAddr: bigint,
  offsets: number[],
): string {
  const lines: string[] = [
    `Pointer chain from ${formatAddress(baseAddr)} (${offsets.length} offsets):`,
    "─".repeat(70),
  ];

  for (const entry of chain) {
    const indent = "  ".repeat(entry.level + 1);
    lines.push(
      `${indent}[${entry.address}] → ${entry.deref}  ${entry.offset}`
    );
  }

  return lines.join("\n");
}

/**
 * Shared utility functions for MCP tool handlers.
 * Handles address parsing, formatting, hex dumps, and size display.
 */
/**
 * Parse a hex address string (e.g. "0x7FF6A1B20000") to BigInt.
 * Accepts "0x" prefix or plain hex digits.
 */
export function parseAddress(hex) {
    const trimmed = hex.trim();
    if (/^0x[0-9a-fA-F]+$/.test(trimmed)) {
        return BigInt(trimmed);
    }
    if (/^[0-9a-fA-F]+$/.test(trimmed)) {
        return BigInt("0x" + trimmed);
    }
    throw new Error(`Invalid address format: "${hex}". Expected hex string like "0x7FF6A1B20000".`);
}
/**
 * Format a BigInt address to a "0x" prefixed hex string, zero-padded to 16 chars for x64.
 */
export function formatAddress(addr) {
    return "0x" + addr.toString(16).toUpperCase().padStart(16, "0");
}
/**
 * Produce a classic hex dump with addresses and ASCII sidebar.
 * 16 bytes per line.
 */
export function hexDump(buffer, baseAddress) {
    const lines = [];
    const bytesPerLine = 16;
    for (let offset = 0; offset < buffer.length; offset += bytesPerLine) {
        const addr = baseAddress + BigInt(offset);
        const addrStr = formatAddress(addr);
        const slice = buffer.subarray(offset, Math.min(offset + bytesPerLine, buffer.length));
        // Hex part
        const hexParts = [];
        for (let i = 0; i < bytesPerLine; i++) {
            if (i < slice.length) {
                hexParts.push(slice[i].toString(16).toUpperCase().padStart(2, "0"));
            }
            else {
                hexParts.push("  ");
            }
        }
        // Group into pairs of 8 for readability
        const hexLeft = hexParts.slice(0, 8).join(" ");
        const hexRight = hexParts.slice(8).join(" ");
        // ASCII part
        const asciiParts = [];
        for (let i = 0; i < slice.length; i++) {
            const byte = slice[i];
            asciiParts.push(byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : ".");
        }
        const ascii = asciiParts.join("");
        lines.push(`${addrStr}  ${hexLeft}  ${hexRight}  |${ascii}|`);
    }
    return lines.join("\n");
}
/**
 * Format a byte count into a human-readable size string.
 */
export function formatSize(bytes) {
    if (bytes < 1024)
        return `${bytes} B`;
    if (bytes < 1024 * 1024)
        return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1024 * 1024 * 1024)
        return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}
/**
 * Build the standard MCP text content response.
 */
export function textContent(text) {
    return { content: [{ type: "text", text }] };
}
/**
 * Build an MCP error content response (isError flag set).
 */
export function errorContent(text) {
    return { content: [{ type: "text", text }], isError: true };
}
/**
 * Size in bytes for each integer type.
 */
export const INT_TYPE_SIZES = {
    i8: 1, u8: 1,
    i16: 2, u16: 2,
    i32: 4, u32: 4,
    i64: 8, u64: 8,
};
/**
 * Size in bytes for each float type.
 */
export const FLOAT_TYPE_SIZES = {
    f32: 4,
    f64: 8,
};
/**
 * Read an integer from a buffer based on type string (little-endian).
 * For i64/u64 types, returns hex string to avoid precision loss.
 */
export function readIntFromBuffer(buf, type) {
    switch (type) {
        case "i8": return buf.readInt8(0);
        case "u8": return buf.readUInt8(0);
        case "i16": return buf.readInt16LE(0);
        case "u16": return buf.readUInt16LE(0);
        case "i32": return buf.readInt32LE(0);
        case "u32": return buf.readUInt32LE(0);
        case "i64": return '0x' + buf.readBigInt64LE(0).toString(16);
        case "u64": return '0x' + buf.readBigUInt64LE(0).toString(16);
        default: throw new Error(`Unknown integer type: ${type}`);
    }
}
/**
 * Write an integer value into a buffer based on type string (little-endian).
 * For i64/u64 types, accepts both number and string (recommended for precision).
 */
export function writeIntToBuffer(type, value) {
    const size = INT_TYPE_SIZES[type];
    if (!size)
        throw new Error(`Unknown integer type: ${type}`);
    const buf = Buffer.alloc(size);
    switch (type) {
        case "i8":
            buf.writeInt8(Number(value), 0);
            break;
        case "u8":
            buf.writeUInt8(Number(value), 0);
            break;
        case "i16":
            buf.writeInt16LE(Number(value), 0);
            break;
        case "u16":
            buf.writeUInt16LE(Number(value), 0);
            break;
        case "i32":
            buf.writeInt32LE(Number(value), 0);
            break;
        case "u32":
            buf.writeUInt32LE(Number(value), 0);
            break;
        case "i64": {
            const big = typeof value === 'string' ? BigInt(value) : BigInt(Math.trunc(value));
            buf.writeBigInt64LE(big, 0);
            break;
        }
        case "u64": {
            const big = typeof value === 'string' ? BigInt(value) : BigInt(Math.trunc(value));
            buf.writeBigUInt64LE(big, 0);
            break;
        }
    }
    return buf;
}
/**
 * Read a float from a buffer based on type string (little-endian).
 */
export function readFloatFromBuffer(buf, type) {
    switch (type) {
        case "f32": return buf.readFloatLE(0);
        case "f64": return buf.readDoubleLE(0);
        default: throw new Error(`Unknown float type: ${type}`);
    }
}
/**
 * Write a float value into a buffer based on type string (little-endian).
 */
export function writeFloatToBuffer(type, value) {
    const size = FLOAT_TYPE_SIZES[type];
    if (!size)
        throw new Error(`Unknown float type: ${type}`);
    const buf = Buffer.alloc(size);
    switch (type) {
        case "f32":
            buf.writeFloatLE(value, 0);
            break;
        case "f64":
            buf.writeDoubleLE(value, 0);
            break;
    }
    return buf;
}
//# sourceMappingURL=utils.js.map
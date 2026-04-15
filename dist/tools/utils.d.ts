/**
 * Shared utility functions for MCP tool handlers.
 * Handles address parsing, formatting, hex dumps, and size display.
 */
/**
 * Parse a hex address string (e.g. "0x7FF6A1B20000") to BigInt.
 * Accepts "0x" prefix or plain hex digits.
 */
export declare function parseAddress(hex: string): bigint;
/**
 * Format a BigInt address to a "0x" prefixed hex string, zero-padded to 16 chars for x64.
 */
export declare function formatAddress(addr: bigint): string;
/**
 * Produce a classic hex dump with addresses and ASCII sidebar.
 * 16 bytes per line.
 */
export declare function hexDump(buffer: Buffer, baseAddress: bigint): string;
/**
 * Format a byte count into a human-readable size string.
 */
export declare function formatSize(bytes: number): string;
/**
 * Build the standard MCP text content response.
 */
export declare function textContent(text: string): {
    content: {
        type: "text";
        text: string;
    }[];
};
/**
 * Build an MCP error content response (isError flag set).
 */
export declare function errorContent(text: string): {
    content: {
        type: "text";
        text: string;
    }[];
    isError: boolean;
};
/**
 * Size in bytes for each integer type.
 */
export declare const INT_TYPE_SIZES: Record<string, number>;
/**
 * Size in bytes for each float type.
 */
export declare const FLOAT_TYPE_SIZES: Record<string, number>;
/**
 * Read an integer from a buffer based on type string (little-endian).
 * For i64/u64 types, returns hex string to avoid precision loss.
 */
export declare function readIntFromBuffer(buf: Buffer, type: string): bigint | number | string;
/**
 * Write an integer value into a buffer based on type string (little-endian).
 * For i64/u64 types, accepts both number and string (recommended for precision).
 */
export declare function writeIntToBuffer(type: string, value: number | bigint | string): Buffer;
/**
 * Read a float from a buffer based on type string (little-endian).
 */
export declare function readFloatFromBuffer(buf: Buffer, type: string): number;
/**
 * Write a float value into a buffer based on type string (little-endian).
 */
export declare function writeFloatToBuffer(type: string, value: number): Buffer;
//# sourceMappingURL=utils.d.ts.map
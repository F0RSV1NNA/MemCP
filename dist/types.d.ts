/**
 * Shared type definitions for MemCP.
 * These types are used across tool handlers, safety, and memory layers.
 */
export interface ProcessInfo {
    pid: number;
    name: string;
    arch: string;
    baseAddress: string;
}
export interface RegionInfo {
    baseAddress: string;
    size: number;
    state: string;
    protection: string;
    type: string;
}
export interface ModuleInfo {
    name: string;
    baseAddress: string;
    size: number;
    path: string;
}
export interface ReadResult {
    data: Buffer;
    address: string;
    size: number;
}
export interface WriteResult {
    address: string;
    size: number;
    success: boolean;
    oldBytes?: string;
}
export interface ScanResult {
    address: string;
    offset?: string;
}
export type IntType = 'i8' | 'u8' | 'i16' | 'u16' | 'i32' | 'u32' | 'i64' | 'u64';
export type FloatType = 'f32' | 'f64';
export type StringEncoding = 'ascii' | 'utf8' | 'utf16';
export interface SafetyConfig {
    maxReadSize: number;
    maxWriteSize: number;
    maxScanResults: number;
    maxScanRegion: number;
    auditLog: boolean;
    writeEnabled: boolean;
}
//# sourceMappingURL=types.d.ts.map
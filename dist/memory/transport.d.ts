/**
 * Memory access transport abstraction.
 * Implementations provide different mechanisms for reading/writing process memory.
 */
import type { HANDLE } from './types.js';
export interface MemoryTransport {
    readonly name: string;
    /** Open a process handle with requested access rights */
    openProcess(pid: number, access: number): HANDLE;
    /** Close a process handle */
    closeHandle(handle: HANDLE): void;
    /** Read memory from a process */
    readMemory(handle: HANDLE, address: bigint, size: number): Buffer;
    /** Write memory to a process */
    writeMemory(handle: HANDLE, address: bigint, data: Buffer): number;
    /** Query virtual memory region info */
    queryMemory(handle: HANDLE, address: bigint): {
        baseAddress: bigint;
        regionSize: bigint;
        state: number;
        protect: number;
        type: number;
    };
    /** Enumerate loaded modules via PEB walk */
    enumerateModules(handle: HANDLE): Array<{
        name: string;
        base: bigint;
        size: number;
    }>;
    /** Enumerate all processes */
    enumerateProcesses(): Array<{
        pid: number;
        name: string;
    }>;
    /** Allocate virtual memory in target process */
    allocateMemory(handle: HANDLE, address: bigint, size: bigint, allocationType: number, protect: number): bigint;
    /** Change memory protection in target process */
    protectMemory(handle: HANDLE, address: bigint, size: bigint, newProtect: number): number;
    /** Create remote thread in target process */
    createThread(handle: HANDLE, startAddress: bigint, parameter: bigint): HANDLE;
}
//# sourceMappingURL=transport.d.ts.map
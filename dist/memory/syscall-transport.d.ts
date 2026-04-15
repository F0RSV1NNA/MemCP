/**
 * SyscallTransport — memory transport implementation using direct syscalls.
 * Wraps the NT API functions from winapi.ts and peb-walker.ts.
 */
import type { MemoryTransport } from './transport.js';
import type { HANDLE } from './types.js';
export declare class SyscallTransport implements MemoryTransport {
    readonly name = "syscall";
    openProcess(pid: number, access: number): HANDLE;
    closeHandle(handle: HANDLE): void;
    readMemory(handle: HANDLE, address: bigint, size: number): Buffer;
    writeMemory(handle: HANDLE, address: bigint, data: Buffer): number;
    queryMemory(handle: HANDLE, address: bigint): {
        baseAddress: bigint;
        regionSize: bigint;
        state: number;
        protect: number;
        type: number;
    };
    enumerateModules(handle: HANDLE): Array<{
        name: string;
        base: bigint;
        size: number;
    }>;
    enumerateProcesses(): Array<{
        pid: number;
        name: string;
    }>;
    allocateMemory(handle: HANDLE, address: bigint, size: bigint, allocationType: number, protect: number): bigint;
    protectMemory(handle: HANDLE, address: bigint, size: bigint, newProtect: number): number;
    createThread(handle: HANDLE, startAddress: bigint, parameter: bigint): HANDLE;
}
//# sourceMappingURL=syscall-transport.d.ts.map
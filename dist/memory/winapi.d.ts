/**
 * Windows API bindings via koffi — stealth layer.
 *
 * Uses direct syscalls (runtime stubs) to bypass in-memory ntdll hooks.
 * Module enumeration is performed via PEB-walk (no kernel32).
 */
import koffi from 'koffi';
import type { ProcessInfo } from '../types.js';
export declare const PROCESS_VM_READ = 16;
export declare const PROCESS_VM_WRITE = 32;
export declare const PROCESS_VM_OPERATION = 8;
export declare const PROCESS_QUERY_INFORMATION = 1024;
export declare const PROCESS_QUERY_LIMITED_INFORMATION = 4096;
export declare const PROCESS_ALL_ACCESS = 2097151;
export declare const PAGE_NOACCESS = 1;
export declare const PAGE_READONLY = 2;
export declare const PAGE_READWRITE = 4;
export declare const PAGE_WRITECOPY = 8;
export declare const PAGE_EXECUTE = 16;
export declare const PAGE_EXECUTE_READ = 32;
export declare const PAGE_EXECUTE_READWRITE = 64;
export declare const PAGE_EXECUTE_WRITECOPY = 128;
export declare const PAGE_GUARD = 256;
export declare const PAGE_NOCACHE = 512;
export declare const PAGE_WRITECOMBINE = 1024;
export declare const MEM_COMMIT = 4096;
export declare const MEM_RESERVE = 8192;
export declare const MEM_FREE = 65536;
export declare const MEM_PRIVATE = 131072;
export declare const MEM_MAPPED = 262144;
export declare const MEM_IMAGE = 16777216;
export declare const ProcessBasicInformation = 0;
export declare function protectionToString(prot: number): string;
export declare function stateToString(state: number): string;
export declare function typeToString(type: number): string;
/**
 * MEMORY_BASIC_INFORMATION (x64) — output from NtQueryVirtualMemory.
 */
export declare const MEMORY_BASIC_INFORMATION: koffi.IKoffiCType;
export declare function decodeWideString(arr: number[]): string;
/**
 * NtClose — close any NT handle.
 * Replaces kernel32!CloseHandle for handles opened via Nt* APIs.
 */
export declare const NtClose: (...callArgs: any[]) => any;
/**
 * NtReadVirtualMemory — read bytes from a target process.
 * Replaces kernel32!ReadProcessMemory.
 */
export declare const NtReadVirtualMemory: (...callArgs: any[]) => any;
/**
 * NtWriteVirtualMemory — write bytes to a target process.
 * Replaces kernel32!WriteProcessMemory.
 */
export declare const NtWriteVirtualMemory: (...callArgs: any[]) => any;
/**
 * NtQueryVirtualMemory — query memory region info.
 * Replaces kernel32!VirtualQueryEx.
 */
export declare const NtQueryVirtualMemory: (...callArgs: any[]) => any;
/**
 * NtQueryInformationProcess — used for PEB discovery.
 */
export declare const NtQueryInformationProcess: (...callArgs: any[]) => any;
/**
 * Open a process handle via NtOpenProcess.
 * Returns the handle as an opaque koffi pointer.
 */
export declare function ntOpenProcess(pid: number, access: number): unknown;
/**
 * Close an NT handle via NtClose.
 */
export declare function ntCloseHandle(handle: unknown): void;
/**
 * Query virtual memory region via NtQueryVirtualMemory.
 * Returns bytes written to the MBI struct (0 on failure).
 */
export declare function ntQueryVirtualMemory(handle: unknown, address: bigint, mbi: Record<string, unknown>): number;
/**
 * Allocate virtual memory in the target process via NtAllocateVirtualMemory.
 * Returns the allocated base address.
 */
export declare function ntAllocateVirtualMemory(handle: unknown, preferredAddress: bigint, size: bigint, protect: number): bigint;
/**
 * Change memory protection via NtProtectVirtualMemory.
 * Returns the old protection value.
 */
export declare function ntProtectVirtualMemory(handle: unknown, address: bigint, size: bigint, newProtect: number): number;
/**
 * Create a remote thread via NtCreateThreadEx.
 * Returns the thread handle and thread ID.
 */
export declare function ntCreateThreadEx(processHandle: unknown, startAddress: bigint, parameter: bigint, suspended: boolean): {
    threadHandle: bigint;
    threadId: number;
};
/**
 * Enumerate all running processes via NtQuerySystemInformation.
 * Replaces CreateToolhelp32Snapshot + Process32First/Next.
 */
export declare function ntEnumerateProcesses(): ProcessInfo[];
//# sourceMappingURL=winapi.d.ts.map
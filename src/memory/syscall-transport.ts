/**
 * SyscallTransport — memory transport implementation using direct syscalls.
 * Wraps the NT API functions from winapi.ts and peb-walker.ts.
 */

import type { MemoryTransport } from './transport.js';
import type { HANDLE } from './types.js';
import {
  ntOpenProcess,
  ntCloseHandle,
  NtReadVirtualMemory,
  NtWriteVirtualMemory,
  ntQueryVirtualMemory,
  ntAllocateVirtualMemory,
  ntProtectVirtualMemory,
  ntCreateThreadEx,
  ntEnumerateProcesses,
  MEMORY_BASIC_INFORMATION,
} from './winapi.js';
import { enumerateModules } from './peb-walker.js';
import { translateNtStatus } from './types.js';

export class SyscallTransport implements MemoryTransport {
  readonly name = 'syscall';

  openProcess(pid: number, access: number): HANDLE {
    return ntOpenProcess(pid, access);
  }

  closeHandle(handle: HANDLE): void {
    ntCloseHandle(handle);
  }

  readMemory(handle: HANDLE, address: bigint, size: number): Buffer {
    const buffer = Buffer.alloc(size);
    const bytesRead = [0];
    
    const status = NtReadVirtualMemory(handle, address, buffer, size, bytesRead);
    
    if (status !== 0) {
      throw new Error(
        `NtReadVirtualMemory failed at 0x${address.toString(16)}: ${translateNtStatus(status)}`
      );
    }
    
    return buffer;
  }

  writeMemory(handle: HANDLE, address: bigint, data: Buffer): number {
    const bytesWritten = [0];
    
    const status = NtWriteVirtualMemory(handle, address, data, data.length, bytesWritten);
    
    if (status !== 0) {
      throw new Error(
        `NtWriteVirtualMemory failed at 0x${address.toString(16)}: ${translateNtStatus(status)}`
      );
    }
    
    return Number(bytesWritten[0]) || data.length;
  }

  queryMemory(handle: HANDLE, address: bigint): {
    baseAddress: bigint;
    regionSize: bigint;
    state: number;
    protect: number;
    type: number;
  } {
    const mbi: Record<string, unknown> = {};
    const bytesWritten = ntQueryVirtualMemory(handle, address, mbi);
    
    if (bytesWritten === 0) {
      throw new Error(`NtQueryVirtualMemory failed at 0x${address.toString(16)}`);
    }
    
    return {
      baseAddress: BigInt(mbi.BaseAddress as number),
      regionSize: BigInt(mbi.RegionSize as number),
      state: Number(mbi.State),
      protect: Number(mbi.Protect),
      type: Number(mbi.Type),
    };
  }

  enumerateModules(handle: HANDLE): Array<{
    name: string;
    base: bigint;
    size: number;
  }> {
    const modules = enumerateModules(handle);
    
    return modules.map(m => ({
      name: m.name,
      base: BigInt(m.baseAddress),
      size: m.size,
    }));
  }

  enumerateProcesses(): Array<{
    pid: number;
    name: string;
  }> {
    const processes = ntEnumerateProcesses();
    
    return processes.map(p => ({
      pid: p.pid,
      name: p.name,
    }));
  }

  allocateMemory(
    handle: HANDLE,
    address: bigint,
    size: bigint,
    allocationType: number,
    protect: number
  ): bigint {
    return ntAllocateVirtualMemory(handle, address, size, protect);
  }

  protectMemory(
    handle: HANDLE,
    address: bigint,
    size: bigint,
    newProtect: number
  ): number {
    return ntProtectVirtualMemory(handle, address, size, newProtect);
  }

  createThread(handle: HANDLE, startAddress: bigint, parameter: bigint): HANDLE {
    const result = ntCreateThreadEx(handle, startAddress, parameter, false);
    // Return the thread handle as a bigint (koffi pointer-like value)
    return result.threadHandle as unknown as HANDLE;
  }
}

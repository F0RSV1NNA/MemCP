/**
 * SyscallTransport — memory transport implementation using direct syscalls.
 * Wraps the NT API functions from winapi.ts and peb-walker.ts.
 */
import { ntOpenProcess, ntCloseHandle, NtReadVirtualMemory, NtWriteVirtualMemory, ntQueryVirtualMemory, ntAllocateVirtualMemory, ntProtectVirtualMemory, ntCreateThreadEx, ntEnumerateProcesses, } from './winapi.js';
import { enumerateModules } from './peb-walker.js';
import { translateNtStatus } from './types.js';
export class SyscallTransport {
    name = 'syscall';
    openProcess(pid, access) {
        return ntOpenProcess(pid, access);
    }
    closeHandle(handle) {
        ntCloseHandle(handle);
    }
    readMemory(handle, address, size) {
        const buffer = Buffer.alloc(size);
        const bytesRead = [0];
        const status = NtReadVirtualMemory(handle, address, buffer, size, bytesRead);
        if (status !== 0) {
            throw new Error(`NtReadVirtualMemory failed at 0x${address.toString(16)}: ${translateNtStatus(status)}`);
        }
        return buffer;
    }
    writeMemory(handle, address, data) {
        const bytesWritten = [0];
        const status = NtWriteVirtualMemory(handle, address, data, data.length, bytesWritten);
        if (status !== 0) {
            throw new Error(`NtWriteVirtualMemory failed at 0x${address.toString(16)}: ${translateNtStatus(status)}`);
        }
        return Number(bytesWritten[0]) || data.length;
    }
    queryMemory(handle, address) {
        const mbi = {};
        const bytesWritten = ntQueryVirtualMemory(handle, address, mbi);
        if (bytesWritten === 0) {
            throw new Error(`NtQueryVirtualMemory failed at 0x${address.toString(16)}`);
        }
        return {
            baseAddress: BigInt(mbi.BaseAddress),
            regionSize: BigInt(mbi.RegionSize),
            state: Number(mbi.State),
            protect: Number(mbi.Protect),
            type: Number(mbi.Type),
        };
    }
    enumerateModules(handle) {
        const modules = enumerateModules(handle);
        return modules.map(m => ({
            name: m.name,
            base: BigInt(m.baseAddress),
            size: m.size,
        }));
    }
    enumerateProcesses() {
        const processes = ntEnumerateProcesses();
        return processes.map(p => ({
            pid: p.pid,
            name: p.name,
        }));
    }
    allocateMemory(handle, address, size, allocationType, protect) {
        return ntAllocateVirtualMemory(handle, address, size, protect);
    }
    protectMemory(handle, address, size, newProtect) {
        return ntProtectVirtualMemory(handle, address, size, newProtect);
    }
    createThread(handle, startAddress, parameter) {
        const result = ntCreateThreadEx(handle, startAddress, parameter, false);
        // Return the thread handle as a bigint (koffi pointer-like value)
        return result.threadHandle;
    }
}
//# sourceMappingURL=syscall-transport.js.map
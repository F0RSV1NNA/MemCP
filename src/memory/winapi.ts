/**
 * Windows API bindings via koffi — stealth layer.
 *
 * Uses direct syscalls (runtime stubs) to bypass in-memory ntdll hooks.
 * Module enumeration is performed via PEB-walk (no kernel32).
 */

import koffi from 'koffi';
import type { ProcessInfo } from '../types.js';
import {
  translateNtStatus,
  isNtError,
  STATUS_INFO_LENGTH_MISMATCH,
} from './types.js';
import { createSyscallFunction } from './syscall.js';

// ── Load DLLs ──────────────────────────────────────────────────────

// ── Constants ──────────────────────────────────────────────────────

// Process access rights
export const PROCESS_VM_READ            = 0x0010;
export const PROCESS_VM_WRITE           = 0x0020;
export const PROCESS_VM_OPERATION       = 0x0008;
export const PROCESS_QUERY_INFORMATION  = 0x0400;
export const PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
export const PROCESS_ALL_ACCESS         = 0x001FFFFF;

// Memory page protection
export const PAGE_NOACCESS          = 0x01;
export const PAGE_READONLY          = 0x02;
export const PAGE_READWRITE         = 0x04;
export const PAGE_WRITECOPY         = 0x08;
export const PAGE_EXECUTE           = 0x10;
export const PAGE_EXECUTE_READ      = 0x20;
export const PAGE_EXECUTE_READWRITE = 0x40;
export const PAGE_EXECUTE_WRITECOPY = 0x80;
export const PAGE_GUARD             = 0x100;
export const PAGE_NOCACHE           = 0x200;
export const PAGE_WRITECOMBINE      = 0x400;

// Memory state
export const MEM_COMMIT     = 0x1000;
export const MEM_RESERVE    = 0x2000;
export const MEM_FREE       = 0x10000;

// Memory type
export const MEM_PRIVATE    = 0x20000;
export const MEM_MAPPED     = 0x40000;
export const MEM_IMAGE      = 0x1000000;

// NtQuerySystemInformation class
const SystemProcessInformation = 5;

// NtQueryInformationProcess class
export const ProcessBasicInformation = 0;

// NtQueryVirtualMemory class
const MemoryBasicInformationClass = 0;

// ── SYSTEM_PROCESS_INFORMATION field offsets (x64) ─────────────────
// Variable-length struct returned by NtQuerySystemInformation(5).
// We parse the raw buffer manually since the struct contains a
// variable-length Threads[] array followed by the image name string.

const SPI_NEXT_ENTRY_OFFSET   = 0;   // uint32
const SPI_NUMBER_OF_THREADS   = 4;   // uint32
const SPI_IMAGE_NAME_LENGTH   = 56;  // uint16 (UNICODE_STRING.Length in bytes)
const SPI_IMAGE_NAME_BUFFER   = 64;  // uint64 (UNICODE_STRING.Buffer pointer)
const SPI_UNIQUE_PROCESS_ID   = 80;  // uint64 (HANDLE)
const SYSTEM_THREAD_INFO_SIZE  = 80;  // sizeof(SYSTEM_THREAD_INFORMATION)

// Header size varies by Windows version (256 classic, 624 on Win11).
// Detected at runtime in ntEnumerateProcesses().

// ── Protection / State lookup helpers ──────────────────────────────

const PROTECTION_MAP: Record<number, string> = {
  [PAGE_NOACCESS]:          'PAGE_NOACCESS',
  [PAGE_READONLY]:          'PAGE_READONLY',
  [PAGE_READWRITE]:         'PAGE_READWRITE',
  [PAGE_WRITECOPY]:         'PAGE_WRITECOPY',
  [PAGE_EXECUTE]:           'PAGE_EXECUTE',
  [PAGE_EXECUTE_READ]:      'PAGE_EXECUTE_READ',
  [PAGE_EXECUTE_READWRITE]: 'PAGE_EXECUTE_READWRITE',
  [PAGE_EXECUTE_WRITECOPY]: 'PAGE_EXECUTE_WRITECOPY',
};

const STATE_MAP: Record<number, string> = {
  [MEM_COMMIT]:  'MEM_COMMIT',
  [MEM_RESERVE]: 'MEM_RESERVE',
  [MEM_FREE]:    'MEM_FREE',
};

const TYPE_MAP: Record<number, string> = {
  [MEM_PRIVATE]: 'MEM_PRIVATE',
  [MEM_MAPPED]:  'MEM_MAPPED',
  [MEM_IMAGE]:   'MEM_IMAGE',
};

export function protectionToString(prot: number): string {
  const base = prot & 0xFF;
  const modifiers: string[] = [];
  if (prot & PAGE_GUARD)        modifiers.push('PAGE_GUARD');
  if (prot & PAGE_NOCACHE)      modifiers.push('PAGE_NOCACHE');
  if (prot & PAGE_WRITECOMBINE) modifiers.push('PAGE_WRITECOMBINE');

  const baseName = PROTECTION_MAP[base] ?? `0x${base.toString(16)}`;
  return modifiers.length > 0
    ? `${baseName} | ${modifiers.join(' | ')}`
    : baseName;
}

export function stateToString(state: number): string {
  return STATE_MAP[state] ?? `0x${state.toString(16)}`;
}

export function typeToString(type: number): string {
  return TYPE_MAP[type] ?? `0x${type.toString(16)}`;
}

// ── Struct Definitions ─────────────────────────────────────────────

/**
 * MEMORY_BASIC_INFORMATION (x64) — output from NtQueryVirtualMemory.
 */
export const MEMORY_BASIC_INFORMATION = koffi.struct('MEMORY_BASIC_INFORMATION', {
  BaseAddress:       'uint64',
  AllocationBase:    'uint64',
  AllocationProtect: 'uint32',
  PartitionId:       'uint16',
  _pad:              'uint16',
  RegionSize:        'uint64',
  State:             'uint32',
  Protect:           'uint32',
  Type:              'uint32',
});

/**
 * Single-slot wrapper so we can receive an output HANDLE via
 * koffi.out(koffi.pointer(…)).  Binary layout is identical to a raw
 * HANDLE (8 bytes on x64).
 */
const HANDLE_HOLDER = koffi.struct('HANDLE_HOLDER', {
  value: 'void *',
});

// ── Helper: decode UTF-16LE uint16[] to JS string ──────────────────

export function decodeWideString(arr: number[]): string {
  const end = arr.indexOf(0);
  const codes = end === -1 ? arr : arr.slice(0, end);
  return String.fromCharCode(...codes);
}

// ── Direct Syscall Bindings ────────────────────────────────────────
// Built at runtime from clean syscall numbers.

/**
 * NtOpenProcess — open a handle to a process.
 * Replaces kernel32!OpenProcess.
 */
const _NtOpenProcess = createSyscallFunction('NtOpenProcess', 'int32', [
  koffi.out(koffi.pointer(HANDLE_HOLDER)), // PHANDLE  ProcessHandle
  'uint32',                                 // ACCESS_MASK DesiredAccess
  'void *',                                 // POBJECT_ATTRIBUTES
  'void *',                                 // PCLIENT_ID
]);

/**
 * NtClose — close any NT handle.
 * Replaces kernel32!CloseHandle for handles opened via Nt* APIs.
 */
export const NtClose = createSyscallFunction('NtClose', 'int32', [
  'void *', // HANDLE
]);

/**
 * NtReadVirtualMemory — read bytes from a target process.
 * Replaces kernel32!ReadProcessMemory.
 */
export const NtReadVirtualMemory = createSyscallFunction(
  'NtReadVirtualMemory', 'int32', [
    'void *',  // ProcessHandle
    'uint64',  // BaseAddress
    'void *',  // Buffer (output)
    'uint64',   // NumberOfBytesToRead
    'uint64 *', // NumberOfBytesRead (output)
  ],
);

/**
 * NtWriteVirtualMemory — write bytes to a target process.
 * Replaces kernel32!WriteProcessMemory.
 */
export const NtWriteVirtualMemory = createSyscallFunction(
  'NtWriteVirtualMemory', 'int32', [
    'void *',  // ProcessHandle
    'uint64',  // BaseAddress
    'void *',  // Buffer (input data)
    'uint64',   // NumberOfBytesToWrite
    'uint64 *', // NumberOfBytesWritten (output)
  ],
);

/**
 * NtQueryVirtualMemory — query memory region info.
 * Replaces kernel32!VirtualQueryEx.
 */
export const NtQueryVirtualMemory = createSyscallFunction(
  'NtQueryVirtualMemory', 'int32', [
    'void *',                                           // ProcessHandle
    'uint64',                                           // BaseAddress
    'int32',                                            // MemoryInformationClass
    koffi.out(koffi.pointer(MEMORY_BASIC_INFORMATION)), // MemoryInformation
    'uint64',                                            // MemoryInformationLength
    'uint64 *',                                          // ReturnLength (output)
  ],
);

/**
 * NtQuerySystemInformation — query kernel system tables.
 * With class 5 (SystemProcessInformation) replaces
 * kernel32!CreateToolhelp32Snapshot + Process32First/Next.
 */
const _NtQuerySystemInformation = createSyscallFunction(
  'NtQuerySystemInformation', 'int32', [
    'int32',    // SYSTEM_INFORMATION_CLASS
    'void *',   // SystemInformation buffer
    'uint32',   // SystemInformationLength
    'uint32 *', // ReturnLength (output)
  ],
);
/**
 * NtQueryInformationProcess — used for PEB discovery.
 */
export const NtQueryInformationProcess = createSyscallFunction(
  'NtQueryInformationProcess', 'int32', [
    'void *',  // ProcessHandle
    'int32',   // ProcessInformationClass
    'void *',  // ProcessInformation
    'uint32',  // ProcessInformationLength
    'uint32 *', // ReturnLength (output)
  ],
);

// ── Convenience Wrappers ───────────────────────────────────────────
// These build the NT structs (OBJECT_ATTRIBUTES, CLIENT_ID) as raw
// buffers and handle NTSTATUS error translation.

/**
 * Build a zeroed OBJECT_ATTRIBUTES buffer (48 bytes on x64).
 * Length is pre-filled; all other fields are NULL/0.
 */
function buildObjectAttributes(): Buffer {
  const buf = Buffer.alloc(48);
  buf.writeUInt32LE(48, 0); // Length = sizeof(OBJECT_ATTRIBUTES)
  return buf;
}

/**
 * Build a CLIENT_ID buffer (16 bytes on x64) for the given PID.
 */
function buildClientId(pid: number): Buffer {
  const buf = Buffer.alloc(16);
  buf.writeBigUInt64LE(BigInt(pid), 0); // UniqueProcess
  // UniqueThread = 0 (already zeroed)
  return buf;
}

/**
 * Open a process handle via NtOpenProcess.
 * Returns the handle as an opaque koffi pointer.
 */
export function ntOpenProcess(pid: number, access: number): unknown {
  const holder = { value: null };
  const oa  = buildObjectAttributes();
  const cid = buildClientId(pid);

  const status = _NtOpenProcess(holder, access, oa, cid);
  if (status !== 0) {
    throw new Error(
      `NtOpenProcess failed for PID ${pid}: ${translateNtStatus(status)}`,
    );
  }
  if (!holder.value) {
    throw new Error(`NtOpenProcess returned null handle for PID ${pid}`);
  }
  return holder.value;
}

/**
 * Close an NT handle via NtClose.
 */
export function ntCloseHandle(handle: unknown): void {
  NtClose(handle);
}

/**
 * Query virtual memory region via NtQueryVirtualMemory.
 * Returns bytes written to the MBI struct (0 on failure).
 */
export function ntQueryVirtualMemory(
  handle: unknown,
  address: bigint,
  mbi: Record<string, unknown>,
): number {
  const mbiSize = koffi.sizeof(MEMORY_BASIC_INFORMATION);
  const returnLength = [0];
  const status = NtQueryVirtualMemory(
    handle, address, MemoryBasicInformationClass, mbi, mbiSize, returnLength,
  );
  if (isNtError(status)) return 0;
  return Number(returnLength[0]) || mbiSize;
}

/**
 * Auto-detect SYSTEM_PROCESS_INFORMATION header size.
 *
 * The struct header changed across Windows versions (256 classic,
 * 624+ on Win11).  We find an entry with 0 threads and a non-empty
 * image name — the string position relative to the entry start
 * equals the header size (since there are no thread entries).
 */
function detectHeaderSize(buf: Buffer): number {
  const CLASSIC_HEADER = 256;
  let off = 0;

  // eslint-disable-next-line no-constant-condition
  while (true) {
    if (off + 88 > buf.length) break;
    const next    = buf.readUInt32LE(off + SPI_NEXT_ENTRY_OFFSET);
    const threads = buf.readUInt32LE(off + SPI_NUMBER_OF_THREADS);
    const nameLen = buf.readUInt16LE(off + SPI_IMAGE_NAME_LENGTH);

    if (threads === 0 && nameLen > 0 && next > 0) {
      const entryEnd = off + next;
      // Scan from the classic header position forward looking for
      // a run of printable ASCII chars matching nameLen bytes.
      for (let s = off + CLASSIC_HEADER; s + nameLen <= entryEnd; s += 8) {
        let ok = true;
        for (let c = 0; c < nameLen; c += 2) {
          const ch = buf.readUInt16LE(s + c);
          if (ch < 0x20 || ch > 0x7E) { ok = false; break; }
        }
        if (ok) return s - off;
      }
      break;                // could not find string — fall through to default
    }

    if (next === 0) break;
    off += next;
  }

  return CLASSIC_HEADER;   // fallback for older Windows
}

// ── NtAllocateVirtualMemory ────────────────────────────────────────
// Allocate memory in a remote process.

const _NtAllocateVirtualMemory = createSyscallFunction(
  'NtAllocateVirtualMemory', 'int32', [
    'void *',    // ProcessHandle
    'uint64 *',  // *BaseAddress (in/out)
    'uint64',    // ZeroBits
    'uint64 *',  // *RegionSize (in/out)
    'uint32',    // AllocationType
    'uint32',    // Protect
  ],
);

/**
 * Allocate virtual memory in the target process via NtAllocateVirtualMemory.
 * Returns the allocated base address.
 */
export function ntAllocateVirtualMemory(
  handle: unknown,
  preferredAddress: bigint,
  size: bigint,
  protect: number,
): bigint {
  const baseAddr = [preferredAddress];
  const regionSize = [size];
  const allocType = MEM_COMMIT | MEM_RESERVE;

  const status = _NtAllocateVirtualMemory(
    handle, baseAddr, 0n, regionSize, allocType, protect,
  );

  if (isNtError(status)) {
    throw new Error(
      `NtAllocateVirtualMemory failed: ${translateNtStatus(status)}`,
    );
  }

  return BigInt(baseAddr[0]);
}

// ── NtProtectVirtualMemory ────────────────────────────────────────
// Change memory protection in a remote process.

const _NtProtectVirtualMemory = createSyscallFunction(
  'NtProtectVirtualMemory', 'int32', [
    'void *',    // ProcessHandle
    'uint64 *',  // *BaseAddress (in/out)
    'uint64 *',  // *RegionSize (in/out)
    'uint32',    // NewProtect
    'uint32 *',  // OldProtect (out)
  ],
);

/**
 * Change memory protection via NtProtectVirtualMemory.
 * Returns the old protection value.
 */
export function ntProtectVirtualMemory(
  handle: unknown,
  address: bigint,
  size: bigint,
  newProtect: number,
): number {
  const baseAddr = [address];
  const regionSize = [size];
  const oldProtect = [0];

  const status = _NtProtectVirtualMemory(
    handle, baseAddr, regionSize, newProtect, oldProtect,
  );

  if (isNtError(status)) {
    throw new Error(
      `NtProtectVirtualMemory failed: ${translateNtStatus(status)}`,
    );
  }

  return Number(oldProtect[0]);
}

// ── NtCreateThreadEx ──────────────────────────────────────────────
// Create a remote thread in the target process.

const _NtCreateThreadEx = createSyscallFunction(
  'NtCreateThreadEx', 'int32', [
    'uint64 *',  // *ThreadHandle (out)
    'uint32',    // DesiredAccess
    'void *',    // ObjectAttributes (NULL)
    'void *',    // ProcessHandle
    'uint64',    // StartRoutine
    'uint64',    // Argument
    'uint32',    // CreateFlags (THREAD_CREATE_FLAGS_CREATE_SUSPENDED = 1)
    'uint64',    // ZeroBits
    'uint64',    // StackSize
    'uint64',    // MaximumStackSize
    'void *',    // AttributeList (NULL)
  ],
);

/**
 * Create a remote thread via NtCreateThreadEx.
 * Returns the thread handle and thread ID.
 */
export function ntCreateThreadEx(
  processHandle: unknown,
  startAddress: bigint,
  parameter: bigint,
  suspended: boolean,
): { threadHandle: bigint; threadId: number } {
  const threadHandle = [0n];
  const THREAD_ALL_ACCESS = 0x001FFFFF;
  const createFlags = suspended ? 1 : 0; // THREAD_CREATE_FLAGS_CREATE_SUSPENDED

  const status = _NtCreateThreadEx(
    threadHandle,
    THREAD_ALL_ACCESS,
    null,
    processHandle,
    startAddress,
    parameter,
    createFlags,
    0n,   // ZeroBits
    0n,   // StackSize (default)
    0n,   // MaximumStackSize (default)
    null, // AttributeList
  );

  if (isNtError(status)) {
    throw new Error(
      `NtCreateThreadEx failed: ${translateNtStatus(status)}`,
    );
  }

  // We return 0 for thread ID since we'd need NtQueryInformationThread
  // to get the actual TID; the handle is the primary identifier.
  return {
    threadHandle: BigInt(threadHandle[0]),
    threadId: Number(BigInt(threadHandle[0]) & 0xFFFFFFFFn),
  };
}

/**
 * Enumerate all running processes via NtQuerySystemInformation.
 * Replaces CreateToolhelp32Snapshot + Process32First/Next.
 */
export function ntEnumerateProcesses(): ProcessInfo[] {
  // Initial buffer — grow until NtQuerySystemInformation succeeds
  let bufSize = 1024 * 256; // 256 KB starting point
  let buf = Buffer.alloc(bufSize);
  const returnLength = [0];

  // eslint-disable-next-line no-constant-condition
  while (true) {
    const status = _NtQuerySystemInformation(
      SystemProcessInformation, buf, bufSize, returnLength,
    );
    const unsigned = status >>> 0;

    if (unsigned === STATUS_INFO_LENGTH_MISMATCH) {
      // Grow buffer: use returned length + 16 KB headroom
      bufSize = (Number(returnLength[0]) || bufSize * 2) + 16384;
      buf = Buffer.alloc(bufSize);
      continue;
    }

    if (status !== 0) {
      throw new Error(
        `NtQuerySystemInformation failed: ${translateNtStatus(status)}`,
      );
    }
    break;
  }

  // Detect the actual header size for this Windows version
  const headerSize = detectHeaderSize(buf);

  // Walk the linked list of SYSTEM_PROCESS_INFORMATION entries
  const results: ProcessInfo[] = [];
  let offset = 0;

  // eslint-disable-next-line no-constant-condition
  while (true) {
    if (offset + 88 > buf.length) break;

    const nextEntryOffset = buf.readUInt32LE(offset + SPI_NEXT_ENTRY_OFFSET);
    const numberOfThreads = buf.readUInt32LE(offset + SPI_NUMBER_OF_THREADS);
    const imageNameLength = buf.readUInt16LE(offset + SPI_IMAGE_NAME_LENGTH); // bytes
    const pid = Number(buf.readBigUInt64LE(offset + SPI_UNIQUE_PROCESS_ID));

    let name = '';
    if (imageNameLength > 0) {
      // Image name string sits after the header + thread entries
      const stringOffset =
        offset + headerSize + numberOfThreads * SYSTEM_THREAD_INFO_SIZE;
      const entryEnd = nextEntryOffset === 0
        ? buf.length
        : offset + nextEntryOffset;

      if (
        stringOffset >= 0 &&
        stringOffset + imageNameLength <= entryEnd &&
        stringOffset + imageNameLength <= buf.length
      ) {
        const charCount = imageNameLength / 2;
        const chars: string[] = [];
        for (let i = 0; i < charCount; i++) {
          chars.push(
            String.fromCharCode(buf.readUInt16LE(stringOffset + i * 2)),
          );
        }
        name = chars.join('');
      }
    }

    results.push({ pid, name, arch: 'x64', baseAddress: '0x0' });

    if (nextEntryOffset === 0) break;
    offset += nextEntryOffset;
  }

  return results;
}

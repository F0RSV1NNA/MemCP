/**
 * PEB-walk module enumeration (x64).
 * Avoids kernel32 Toolhelp snapshots entirely.
 */

import type { ModuleInfo } from '../types.js';
import type { HANDLE } from './types.js';
import { NtReadVirtualMemory, NtQueryInformationProcess, ProcessBasicInformation } from './winapi.js';
import { applyTimingJitter } from './timing.js';
import { STATUS_PARTIAL_COPY, translateNtStatus } from './types.js';

const PROCESS_BASIC_INFO_SIZE = 48;

// Offsets (x64)
const PEB_LDR_OFFSET = 0x18;
const LDR_INMEMORY_OFFSET = 0x20;

const LDR_DLLBASE_OFFSET = 0x20;
const LDR_SIZEOFIMAGE_OFFSET = 0x30;
const LDR_FULLDLL_OFFSET = 0x38;
const LDR_BASEDLL_OFFSET = 0x48;

const LIST_ENTRY_FLINK_OFFSET = 0x00;

function readRemote(
  handle: HANDLE,
  address: bigint,
  size: number,
): Buffer {
  const buffer = Buffer.alloc(size);
  const bytesRead = [0];
  applyTimingJitter();
  const status = NtReadVirtualMemory(handle, address, buffer, size, bytesRead);

  if (status !== 0) {
    const unsigned = status >>> 0;
    if (unsigned === STATUS_PARTIAL_COPY && Number(bytesRead[0]) > 0) {
      return buffer.subarray(0, Number(bytesRead[0]));
    }
    throw new Error(`NtReadVirtualMemory failed: ${translateNtStatus(status)}`);
  }

  // koffi may not populate the output uint64* correctly — if status
  // is 0 (success) trust the requested size.
  const actual = Number(bytesRead[0]) || size;
  if (actual < size) {
    return buffer.subarray(0, actual);
  }
  return buffer;
}

function readPointer(handle: HANDLE, address: bigint): bigint {
  const buf = readRemote(handle, address, 8);
  if (buf.length < 8) return 0n;
  return buf.readBigUInt64LE(0);
}

function readUint32(handle: HANDLE, address: bigint): number {
  const buf = readRemote(handle, address, 4);
  if (buf.length < 4) return 0;
  return buf.readUInt32LE(0);
}

function readUnicodeString(handle: HANDLE, address: bigint): string {
  const header = readRemote(handle, address, 16);
  if (header.length < 16) return '';
  const length = header.readUInt16LE(0);
  const maxLength = header.readUInt16LE(2);
  const bufferPtr = header.readBigUInt64LE(8);

  if (length === 0 || bufferPtr === 0n) return '';
  const capped = Math.min(length, maxLength, 0x1000);
  const strBuf = readRemote(handle, bufferPtr, capped);
  return strBuf.toString('utf16le').replace(/\u0000+$/g, '');
}

function getPebAddress(handle: HANDLE): bigint {
  const buffer = Buffer.alloc(PROCESS_BASIC_INFO_SIZE);
  const returnLength = [0];

  applyTimingJitter();
  const status = NtQueryInformationProcess(
    handle,
    ProcessBasicInformation,
    buffer,
    buffer.length,
    returnLength,
  );

  if (status !== 0) {
    throw new Error(`NtQueryInformationProcess failed: ${translateNtStatus(status)}`);
  }

  return buffer.readBigUInt64LE(0x08);
}

export function enumerateModules(handle: HANDLE, filter?: string): ModuleInfo[] {
  const modules: ModuleInfo[] = [];
  const peb = getPebAddress(handle);
  if (!peb) return modules;

  const ldr = readPointer(handle, peb + BigInt(PEB_LDR_OFFSET));
  if (!ldr) return modules;

  const listHead = ldr + BigInt(LDR_INMEMORY_OFFSET);
  let current = readPointer(handle, listHead + BigInt(LIST_ENTRY_FLINK_OFFSET));

  const seen = new Set<bigint>();
  const filterLc = filter?.toLowerCase();

  while (current !== 0n && current !== listHead && !seen.has(current)) {
    seen.add(current);

    const baseAddr = readPointer(handle, current + BigInt(LDR_DLLBASE_OFFSET));
    const size = readUint32(handle, current + BigInt(LDR_SIZEOFIMAGE_OFFSET));
    const fullName = readUnicodeString(handle, current + BigInt(LDR_FULLDLL_OFFSET));
    const baseName = readUnicodeString(handle, current + BigInt(LDR_BASEDLL_OFFSET));

    const name = baseName || fullName;
    if (!filterLc || name.toLowerCase().includes(filterLc)) {
      modules.push({
        name,
        baseAddress: `0x${baseAddr.toString(16)}`,
        size,
        path: fullName,
      });
    }

    current = readPointer(handle, current + BigInt(LIST_ENTRY_FLINK_OFFSET));
  }

  return modules;
}

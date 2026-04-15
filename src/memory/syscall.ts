/**
 * Direct syscall stubs — bypass in-memory ntdll hooks.
 *
 * STEALTH APPROACH (v3):
 * 1. PRIMARY: Read syscall numbers from ntdll.dll ON DISK — a clean,
 *    un-hooked copy. This defeats both IAT hooks and inline hooks that
 *    modify the in-memory ntdll prologue bytes.
 * 2. FALLBACK: If the disk read fails (permissions, path, PE parse error),
 *    fall back to the in-memory extraction via koffi.view().
 *
 * We then build tiny RWX syscall thunks and invoke them via koffi.call().
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import koffi from 'koffi';
import type { IKoffiCType } from 'koffi';

type TypeSpec = string | IKoffiCType;

const ntdll = koffi.load('ntdll.dll');

// Local allocation constants
const MEM_COMMIT = 0x1000;
const MEM_RESERVE = 0x2000;
const PAGE_READWRITE = 0x04;
const PAGE_EXECUTE_READ = 0x20;

// kernel32 is already loaded by Node.js itself. Using VirtualAlloc on
// our OWN process to create executable memory for syscall stubs has zero
// stealth impact — anti-cheat in the TARGET process cannot observe this.
const kernel32Local = koffi.load('kernel32.dll');
const VirtualAlloc = kernel32Local.func(
  '__stdcall', 'VirtualAlloc', 'void *', [
    'void *',  // lpAddress (null = system chooses)
    'uint64',  // dwSize
    'uint32',  // flAllocationType
    'uint32',  // flProtect
  ],
);

const VirtualProtect = kernel32Local.func(
  '__stdcall', 'VirtualProtect', 'int32', [
    'void *',   // lpAddress
    'uint64',   // dwSize
    'uint32',   // flNewProtect
    'uint32 *', // lpflOldProtect
  ],
);

const STUB_SIZE = 12; // mov r10, rcx; mov eax, imm32; syscall; ret
const STUB_SCAN_BYTES = 32;
const STUB_PAGE_SIZE = 4096; // Single page for stub pool

const stubCache = new Map<string, any>();

// Stub pool state — single page allocated as RW, reprotected to RX after writing
let stubPoolPage: any | null = null;
let stubPoolOffset = 0;
let stubPoolFinalized = false;
const stubPools: any[] = []; // All allocated pages for cleanup

// ── PE Parsing — Extract syscall numbers from on-disk ntdll.dll ────
//
// Reading from disk guarantees we see the original, un-hooked bytes.
// EDR/anti-cheat inline hooks only modify the in-memory copy.

interface SectionEntry {
  virtualAddress: number;
  virtualSize: number;
  pointerToRawData: number;
  sizeOfRawData: number;
}

/**
 * Convert an RVA (Relative Virtual Address) to a file offset using
 * the section table. Returns -1 if the RVA doesn't fall within any section.
 */
function rvaToFileOffset(rva: number, sections: SectionEntry[]): number {
  for (const s of sections) {
    if (rva >= s.virtualAddress && rva < s.virtualAddress + s.virtualSize) {
      return s.pointerToRawData + (rva - s.virtualAddress);
    }
  }
  return -1;
}

/**
 * Read a null-terminated ASCII string from a buffer at the given offset.
 */
function readAsciiZ(buf: Buffer, offset: number, maxLen = 256): string {
  const end = Math.min(offset + maxLen, buf.length);
  let i = offset;
  while (i < end && buf[i] !== 0) i++;
  return buf.toString('ascii', offset, i);
}

/**
 * Parse ntdll.dll from disk and build a map of Nt* function name → syscall number.
 *
 * PE structure walked:
 *   DOS Header → PE Header → Optional Header → Export Directory → function bytes
 */
function parseDiskNtdll(): Map<string, number> | null {
  const syscallMap = new Map<string, number>();

  let pe: Buffer;
  try {
    const ntdllPath = join(
      process.env.SystemRoot ?? 'C:\\Windows',
      'System32',
      'ntdll.dll',
    );
    pe = readFileSync(ntdllPath);
  } catch {
    return null; // File not readable — caller should fall back
  }

  // ── DOS Header ──
  if (pe.length < 0x40) return null;
  const dosMagic = pe.readUInt16LE(0);
  if (dosMagic !== 0x5A4D) return null; // "MZ"

  const peOffset = pe.readUInt32LE(0x3C); // e_lfanew
  if (peOffset + 4 > pe.length) return null;

  // ── PE Signature ──
  const peSig = pe.readUInt32LE(peOffset);
  if (peSig !== 0x00004550) return null; // "PE\0\0"

  // ── COFF Header (20 bytes, starts at peOffset + 4) ──
  const coffOffset = peOffset + 4;
  if (coffOffset + 20 > pe.length) return null;

  const numberOfSections = pe.readUInt16LE(coffOffset + 2);
  const sizeOfOptionalHeader = pe.readUInt16LE(coffOffset + 16);

  // ── Optional Header ──
  const optOffset = coffOffset + 20;
  if (optOffset + sizeOfOptionalHeader > pe.length) return null;

  const optMagic = pe.readUInt16LE(optOffset);
  if (optMagic !== 0x020B) return null; // PE32+ (x64) only

  // Data Directories start at optOffset + 112 (0x70) for PE32+
  const dataDirOffset = optOffset + 112;
  if (dataDirOffset + 8 > pe.length) return null;

  // Export Directory is Data Directory[0]
  const exportDirRva = pe.readUInt32LE(dataDirOffset);
  const exportDirSize = pe.readUInt32LE(dataDirOffset + 4);
  if (exportDirRva === 0 || exportDirSize === 0) return null;

  // ── Section Headers (immediately after optional header) ──
  const sectionsOffset = optOffset + sizeOfOptionalHeader;
  const sections: SectionEntry[] = [];

  for (let i = 0; i < numberOfSections; i++) {
    const sOff = sectionsOffset + i * 40;
    if (sOff + 40 > pe.length) break;

    sections.push({
      virtualSize: pe.readUInt32LE(sOff + 8),
      virtualAddress: pe.readUInt32LE(sOff + 12),
      sizeOfRawData: pe.readUInt32LE(sOff + 16),
      pointerToRawData: pe.readUInt32LE(sOff + 20),
    });
  }

  // ── Export Directory ──
  const exportFileOffset = rvaToFileOffset(exportDirRva, sections);
  if (exportFileOffset < 0 || exportFileOffset + 40 > pe.length) return null;

  const numberOfFunctions = pe.readUInt32LE(exportFileOffset + 20);
  const numberOfNames = pe.readUInt32LE(exportFileOffset + 24);
  const addrOfFunctionsRva = pe.readUInt32LE(exportFileOffset + 28);
  const addrOfNamesRva = pe.readUInt32LE(exportFileOffset + 32);
  const addrOfOrdinalsRva = pe.readUInt32LE(exportFileOffset + 36);

  const functionsFileOff = rvaToFileOffset(addrOfFunctionsRva, sections);
  const namesFileOff = rvaToFileOffset(addrOfNamesRva, sections);
  const ordinalsFileOff = rvaToFileOffset(addrOfOrdinalsRva, sections);

  if (functionsFileOff < 0 || namesFileOff < 0 || ordinalsFileOff < 0) return null;

  // Bounds check the arrays
  if (
    namesFileOff + numberOfNames * 4 > pe.length ||
    ordinalsFileOff + numberOfNames * 2 > pe.length ||
    functionsFileOff + numberOfFunctions * 4 > pe.length
  ) {
    return null;
  }

  // ── Walk exports, extract syscall numbers for Nt* functions ──
  for (let i = 0; i < numberOfNames; i++) {
    const nameRva = pe.readUInt32LE(namesFileOff + i * 4);
    const nameFileOff = rvaToFileOffset(nameRva, sections);
    if (nameFileOff < 0) continue;

    const funcName = readAsciiZ(pe, nameFileOff);

    // Only process Nt* syscall stubs (skip Rtl*, Ldr*, etc.)
    if (!funcName.startsWith('Nt')) continue;

    const ordinal = pe.readUInt16LE(ordinalsFileOff + i * 2);
    if (ordinal >= numberOfFunctions) continue;

    const funcRva = pe.readUInt32LE(functionsFileOff + ordinal * 4);

    // Skip forwarded exports (RVA points inside the export directory)
    if (
      funcRva >= exportDirRva &&
      funcRva < exportDirRva + exportDirSize
    ) {
      continue;
    }

    const funcFileOff = rvaToFileOffset(funcRva, sections);
    if (funcFileOff < 0 || funcFileOff + STUB_SCAN_BYTES > pe.length) continue;

    // Scan for the syscall stub pattern:
    //   4C 8B D1    mov r10, rcx
    //   B8 XX XX XX XX  mov eax, <syscall_number>
    for (let j = 0; j <= STUB_SCAN_BYTES - 8; j++) {
      if (
        pe[funcFileOff + j] === 0x4C &&
        pe[funcFileOff + j + 1] === 0x8B &&
        pe[funcFileOff + j + 2] === 0xD1 &&
        pe[funcFileOff + j + 3] === 0xB8
      ) {
        const num =
          (pe[funcFileOff + j + 4]) |
          (pe[funcFileOff + j + 5] << 8) |
          (pe[funcFileOff + j + 6] << 16) |
          (pe[funcFileOff + j + 7] << 24);
        syscallMap.set(funcName, num >>> 0);
        break;
      }
    }
  }

  return syscallMap.size > 0 ? syscallMap : null;
}

// ── Disk-based syscall table (parsed once at module load) ──────────

let diskSyscallTable: Map<string, number> | null = null;
let diskParseAttempted = false;

function getDiskSyscallTable(): Map<string, number> | null {
  if (!diskParseAttempted) {
    diskParseAttempted = true;
    try {
      diskSyscallTable = parseDiskNtdll();
    } catch {
      diskSyscallTable = null;
    }
  }
  return diskSyscallTable;
}

/**
 * Extract syscall number from the ON-DISK ntdll.dll (clean, un-hooked copy).
 * Returns null if the function isn't found on disk.
 */
function extractSyscallNumberFromDisk(name: string): number | null {
  const table = getDiskSyscallTable();
  if (!table) return null;
  return table.get(name) ?? null;
}

/**
 * Extract syscall number from the IN-MEMORY ntdll (may be hooked).
 * This is the original approach — kept as fallback.
 */
function extractSyscallNumberFromMemory(name: string): number {
  const sym = ntdll.symbol(name, 'void *');
  if (!sym) {
    throw new Error(`ntdll symbol not found: ${name}`);
  }

  const view = new Uint8Array(koffi.view(sym, STUB_SCAN_BYTES));

  for (let i = 0; i <= view.length - 8; i++) {
    if (
      view[i] === 0x4C &&
      view[i + 1] === 0x8B &&
      view[i + 2] === 0xD1 &&
      view[i + 3] === 0xB8
    ) {
      const num =
        (view[i + 4]) |
        (view[i + 5] << 8) |
        (view[i + 6] << 16) |
        (view[i + 7] << 24);
      return num >>> 0;
    }
  }

  throw new Error(
    `Syscall pattern not found for ${name} — function may be hooked`,
  );
}

/**
 * Extract syscall number with disk-first strategy:
 *   1. Try on-disk ntdll.dll (clean, defeats inline hooks)
 *   2. Fall back to in-memory ntdll (koffi.view)
 *   3. Cross-validate when both sources succeed
 */
function extractSyscallNumber(name: string): number {
  const diskNumber = extractSyscallNumberFromDisk(name);

  // If disk succeeded, use it — it's guaranteed clean
  if (diskNumber !== null) {
    // Optional cross-validation: detect if in-memory copy is hooked
    try {
      const memNumber = extractSyscallNumberFromMemory(name);
      if (memNumber !== diskNumber) {
        // In-memory ntdll is hooked — disk number is authoritative
        // (This is purely diagnostic; we always prefer the disk value)
      }
    } catch {
      // In-memory extraction failed (hooked) — disk value is our lifeline
    }
    return diskNumber;
  }

  // Disk parse failed entirely — fall back to in-memory
  return extractSyscallNumberFromMemory(name);
}

// ── Stub Allocation & Caching ──────────────────────────────────────

/**
 * Allocate a new stub page as PAGE_READWRITE.
 * Pages are reprotected to PAGE_EXECUTE_READ after all stubs are written.
 */
function allocateStubPage(): any {
  const page = VirtualAlloc(
    null,
    STUB_PAGE_SIZE,
    MEM_COMMIT | MEM_RESERVE,
    PAGE_READWRITE,
  );

  if (!page) {
    throw new Error('VirtualAlloc failed for syscall stub page (PAGE_READWRITE)');
  }

  stubPools.push(page);
  return page;
}

/**
 * Reprotect all stub pages to PAGE_EXECUTE_READ (RX).
 * Called lazily on first stub invocation.
 */
function finalizeStubs(): void {
  if (stubPoolFinalized) return;
  stubPoolFinalized = true;

  const oldProtect = new Uint32Array(1);
  for (const page of stubPools) {
    const result = VirtualProtect(page, STUB_PAGE_SIZE, PAGE_EXECUTE_READ, oldProtect);
    if (!result) {
      // Non-fatal — log and continue (stub might still execute)
      console.warn('VirtualProtect to PAGE_EXECUTE_READ failed for stub page');
    }
  }
}

/**
 * Allocate a syscall stub in the current RW page.
 * Stubs are written contiguously; pages are reprotected to RX before execution.
 */
function allocateStub(syscallNumber: number): any {
  // Allocate a new page if needed
  if (!stubPoolPage || stubPoolOffset + STUB_SIZE > STUB_PAGE_SIZE) {
    stubPoolPage = allocateStubPage();
    stubPoolOffset = 0;
  }

  const stubBytes = new Uint8Array([
    0x4C, 0x8B, 0xD1, // mov r10, rcx
    0xB8,              // mov eax, imm32
    syscallNumber & 0xFF,
    (syscallNumber >> 8) & 0xFF,
    (syscallNumber >> 16) & 0xFF,
    (syscallNumber >> 24) & 0xFF,
    0x0F, 0x05,        // syscall
    0xC3,              // ret
  ]);

  // Write stub bytes to the RW page at current offset
  const pageView = new Uint8Array(koffi.view(stubPoolPage, STUB_PAGE_SIZE));
  pageView.set(stubBytes, stubPoolOffset);

  // Calculate stub pointer (base page address + offset)
  const baseAddr = koffi.address(stubPoolPage);
  const stubAddr = baseAddr + BigInt(stubPoolOffset);
  const addrBuf = Buffer.alloc(8);
  addrBuf.writeBigUInt64LE(stubAddr);
  const stubPtr = koffi.decode(addrBuf, 'void *');

  stubPoolOffset += STUB_SIZE;
  return stubPtr;
}

function getStubPointer(name: string): any {
  const cached = stubCache.get(name);
  if (cached) return cached;

  const syscallNumber = extractSyscallNumber(name);
  const stubPtr = allocateStub(syscallNumber);
  stubCache.set(name, stubPtr);
  return stubPtr;
}

export function createSyscallFunction(
  name: string,
  result: TypeSpec,
  args: TypeSpec[],
): (...callArgs: any[]) => any {
  const stubPtr = getStubPointer(name);
  const proto = koffi.proto('__stdcall', result, args);
  return (...callArgs: any[]) => {
    // Finalize stubs on first use (reprotect RW pages → RX)
    finalizeStubs();
    return koffi.call(stubPtr, proto, ...callArgs);
  };
}

/**
 * Query whether the disk-based syscall table loaded successfully.
 * Useful for diagnostics — if false, we're using in-memory extraction.
 */
export function isDiskSyscallTableLoaded(): boolean {
  return getDiskSyscallTable() !== null;
}

/**
 * Get the number of syscall numbers extracted from disk.
 * Returns 0 if disk parsing failed.
 */
export function getDiskSyscallCount(): number {
  return getDiskSyscallTable()?.size ?? 0;
}

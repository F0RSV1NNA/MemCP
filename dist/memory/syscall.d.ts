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
import type { IKoffiCType } from 'koffi';
type TypeSpec = string | IKoffiCType;
export declare function createSyscallFunction(name: string, result: TypeSpec, args: TypeSpec[]): (...callArgs: any[]) => any;
/**
 * Query whether the disk-based syscall table loaded successfully.
 * Useful for diagnostics — if false, we're using in-memory extraction.
 */
export declare function isDiskSyscallTableLoaded(): boolean;
/**
 * Get the number of syscall numbers extracted from disk.
 * Returns 0 if disk parsing failed.
 */
export declare function getDiskSyscallCount(): number;
export {};
//# sourceMappingURL=syscall.d.ts.map
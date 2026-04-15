/**
 * ProcessManager — handles process enumeration, attach, and detach.
 *
 * Uses ntdll Nt* functions for stealth:
 *   - NtQuerySystemInformation(5) for process enumeration
 *   - NtOpenProcess for handle creation
 *   - NtClose for handle teardown
 *
 * Opens with minimal access rights (PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION)
 * and lazily escalates to include write flags only when a write is first attempted.
 *
 * Only one process may be attached at a time (see ARCHITECTURE.md §6.4).
 */

import type { ProcessInfo } from '../types.js';
import type { HANDLE } from './types.js';
import { translateNtStatus } from './types.js';
import {
  ntOpenProcess,
  ntCloseHandle,
  ntEnumerateProcesses,
  PROCESS_VM_READ,
  PROCESS_VM_WRITE,
  PROCESS_VM_OPERATION,
  PROCESS_QUERY_LIMITED_INFORMATION,
} from './winapi.js';

export class ProcessManager {
  private processInfo: ProcessInfo | null = null;
  private attachedPid: number | null = null;

  constructor() {
    const cleanup = (): void => { this.detach(); };
    process.on('exit', cleanup);
    process.on('SIGINT', cleanup);
    process.on('SIGTERM', cleanup);
  }

  // ── Public API ───────────────────────────────────────────────────

  /**
   * Enumerate running processes via NtQuerySystemInformation.
   * @param filter  Optional case-insensitive substring to match exe names.
   */
  listProcesses(filter?: string): ProcessInfo[] {
    const all = ntEnumerateProcesses();
    if (!filter) return all;
    const lc = filter.toLowerCase();
    return all.filter(p => p.name.toLowerCase().includes(lc));
  }

  /**
   * Attach to a process by PID or name.
   * Stores process info but does NOT open a persistent handle.
   */
  attach(options: { pid?: number; name?: string }): ProcessInfo {
    if (this.attachedPid) {
      throw new Error(
        'Already attached to a process. Call detach() first.',
      );
    }

    let targetPid: number;
    let targetName: string;

    if (options.pid !== undefined) {
      targetPid = options.pid;
      const procs = this.listProcesses();
      const match = procs.find(p => p.pid === targetPid);
      targetName = match?.name ?? 'unknown';
    } else if (options.name) {
      const procs = this.listProcesses(options.name);
      if (procs.length === 0) {
        throw new Error(`No process found matching "${options.name}"`);
      }
      if (procs.length > 1) {
        const pidList = procs.map(p => `${p.name} (${p.pid})`).join(', ');
        throw new Error(
          `Multiple processes match "${options.name}": ${pidList}. Specify a PID instead.`,
        );
      }
      targetPid = procs[0].pid;
      targetName = procs[0].name;
    } else {
      throw new Error('Either pid or name must be provided');
    }

    this.attachedPid = targetPid;
    this.processInfo = {
      pid: targetPid,
      name: targetName,
      arch: 'x64',
      baseAddress: '0x0',
    };

    return this.processInfo;
  }

  /**
   * Execute a function with a temporary handle opened with specific access rights.
   * The handle is automatically closed after the function returns.
   * This is the ONLY way to get a handle — no persistent handles are kept.
   */
  executeWithHandle<T>(access: number, fn: (handle: HANDLE) => T): T {
    if (!this.attachedPid) {
      throw new Error('Not attached to any process');
    }
    const handle = ntOpenProcess(this.attachedPid, access);
    try {
      return fn(handle);
    } finally {
      try { ntCloseHandle(handle); } catch { /* best-effort */ }
    }
  }

  /**
   * Detach from the currently attached process.
   * Clears state only — no handle to close.
   */
  detach(): void {
    this.processInfo = null;
    this.attachedPid = null;
  }

  /**
   * Whether a process is currently attached.
   */
  isAttached(): boolean {
    return this.attachedPid !== null;
  }

  /**
   * Return the PID of the currently attached process.
   */
  getAttachedPid(): number {
    if (!this.attachedPid) {
      throw new Error('Not attached to any process');
    }
    return this.attachedPid;
  }

  /**
   * Return info about the currently attached process.
   */
  getProcessInfo(): ProcessInfo {
    if (!this.processInfo) {
      throw new Error('Not attached to any process');
    }
    return { ...this.processInfo };
  }
}

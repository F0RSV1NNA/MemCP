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
export declare class ProcessManager {
    private processInfo;
    private attachedPid;
    constructor();
    /**
     * Enumerate running processes via NtQuerySystemInformation.
     * @param filter  Optional case-insensitive substring to match exe names.
     */
    listProcesses(filter?: string): ProcessInfo[];
    /**
     * Attach to a process by PID or name.
     * Stores process info but does NOT open a persistent handle.
     */
    attach(options: {
        pid?: number;
        name?: string;
    }): ProcessInfo;
    /**
     * Execute a function with a temporary handle opened with specific access rights.
     * The handle is automatically closed after the function returns.
     * This is the ONLY way to get a handle — no persistent handles are kept.
     */
    executeWithHandle<T>(access: number, fn: (handle: HANDLE) => T): T;
    /**
     * Detach from the currently attached process.
     * Clears state only — no handle to close.
     */
    detach(): void;
    /**
     * Whether a process is currently attached.
     */
    isAttached(): boolean;
    /**
     * Return the PID of the currently attached process.
     */
    getAttachedPid(): number;
    /**
     * Return info about the currently attached process.
     */
    getProcessInfo(): ProcessInfo;
}
//# sourceMappingURL=process-manager.d.ts.map
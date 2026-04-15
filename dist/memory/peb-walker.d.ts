/**
 * PEB-walk module enumeration (x64).
 * Avoids kernel32 Toolhelp snapshots entirely.
 */
import type { ModuleInfo } from '../types.js';
import type { HANDLE } from './types.js';
export declare function enumerateModules(handle: HANDLE, filter?: string): ModuleInfo[];
//# sourceMappingURL=peb-walker.d.ts.map
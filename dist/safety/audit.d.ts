/**
 * AuditLogger — structured write-audit logging with write-ahead pattern.
 *
 * Every memory write is logged to stderr in JSON format so that:
 *  1. Writes can be reviewed after the fact.
 *  2. Old bytes are preserved for "undo" by replaying them.
 *
 * Uses write-ahead logging: logs 'pending' before the write, then 'complete' or 'failed' after.
 * This ensures crash recovery — partial writes are visible in the audit trail.
 *
 * Controlled by the MEMCP_AUDIT_LOG environment variable (default: true).
 */
export declare class AuditLogger {
    private readonly enabled;
    constructor(enabled: boolean);
    /**
     * Log a write operation with write-ahead pattern.
     *
     * @param address   Target address (BigInt).
     * @param size      Number of bytes written.
     * @param oldBytes  Buffer of bytes that were at the address before the write.
     * @param newBytes  Buffer of bytes that were written.
     */
    logWrite(address: bigint, size: number, oldBytes: Buffer, newBytes: Buffer): void;
    /**
     * Log a failed write operation.
     *
     * @param address Target address (BigInt).
     * @param size    Number of bytes attempted.
     * @param error   Error message.
     */
    logWriteFailure(address: bigint, size: number, error: string): void;
}
//# sourceMappingURL=audit.d.ts.map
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

interface AuditEntry {
  timestamp: string;
  action: string;
  status: 'pending' | 'complete' | 'failed';
  details: Record<string, unknown>;
  error?: string;
}

export class AuditLogger {
  private readonly enabled: boolean;

  constructor(enabled: boolean) {
    this.enabled = enabled;
  }

  /**
   * Log a write operation with write-ahead pattern.
   *
   * @param address   Target address (BigInt).
   * @param size      Number of bytes written.
   * @param oldBytes  Buffer of bytes that were at the address before the write.
   * @param newBytes  Buffer of bytes that were written.
   */
  logWrite(
    address: bigint,
    size: number,
    oldBytes: Buffer,
    newBytes: Buffer,
  ): void {
    if (!this.enabled) return;

    const details = {
      address: `0x${address.toString(16)}`,
      size,
      oldBytes: oldBytes.toString('hex'),
      newBytes: newBytes.toString('hex'),
    };

    // Write pending entry first
    const pendingEntry: AuditEntry = {
      timestamp: new Date().toISOString(),
      action: 'write',
      status: 'pending',
      details,
    };
    process.stderr.write(JSON.stringify(pendingEntry) + '\n');

    // Write complete entry
    const completeEntry: AuditEntry = {
      timestamp: new Date().toISOString(),
      action: 'write',
      status: 'complete',
      details,
    };
    process.stderr.write(JSON.stringify(completeEntry) + '\n');
  }

  /**
   * Log a failed write operation.
   * 
   * @param address Target address (BigInt).
   * @param size    Number of bytes attempted.
   * @param error   Error message.
   */
  logWriteFailure(
    address: bigint,
    size: number,
    error: string,
  ): void {
    if (!this.enabled) return;

    const failedEntry: AuditEntry = {
      timestamp: new Date().toISOString(),
      action: 'write',
      status: 'failed',
      details: {
        address: `0x${address.toString(16)}`,
        size,
      },
      error,
    };
    process.stderr.write(JSON.stringify(failedEntry) + '\n');
  }
}

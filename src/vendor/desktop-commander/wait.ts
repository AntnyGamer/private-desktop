// Extracted from DesktopCommanderMCP terminal-manager.ts. See LICENSE.
export interface ProcessWaitLimit {
  waitMs: number;   // How long this call may block: min(timeout_ms, capMs)
  capMs: number;    // Ceiling in effect (MAX_PROCESS_WAIT_MS unless a caller passed another)
  capped: boolean;  // True when the ceiling, not timeout_ms, bounds this wait
}

/**
 * The one place that turns a caller's timeout_ms into the time a process wait
 * may actually block. When `capped`, the call returns at the ceiling with the
 * process still running and the caller continues with read_process_output.
 */
export function getProcessWaitLimit(timeoutMs: number, capMs: number): ProcessWaitLimit {
  return { waitMs: Math.min(timeoutMs, capMs), capMs, capped: timeoutMs > capMs };
}

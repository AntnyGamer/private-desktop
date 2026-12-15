// From DesktopCommanderMCP src/utils/withTimeout.ts (see LICENSE and NOTICE.md).
/**
 * Run an operation under a timeout WITH real cancellation.
 *
 * Unlike withTimeout (which only races a timer and leaves the underlying work
 * running — holding its libuv thread/fd until the OS call returns), this passes
 * an AbortSignal into the operation and aborts it when the timeout fires, so a
 * read/stream that honors the signal is cancelled and its resources released.
 *
 * Rejects with an Error whose `.code` is 'ETIMEDOUT' on timeout (so existing
 * ETIMEDOUT handling / permission-error mapping keeps working).
 *
 * Caveat: an operation wedged inside a single un-interruptible syscall only
 * observes the abort once that syscall returns; library reads that ignore the
 * signal (e.g. Excel/PDF parsers) still get the timeout rejection but keep
 * running in the background until they finish on their own.
 */
export function runWithAbortableTimeout<T>(
    operation: (signal: AbortSignal) => Promise<T>,
    timeoutMs: number,
    operationName: string
): Promise<T> {
    const controller = new AbortController();
    let timeoutId: NodeJS.Timeout;

    const timeout = new Promise<never>((_, reject) => {
        timeoutId = setTimeout(() => {
            controller.abort();
            const error = new Error(`${operationName} timed out after ${timeoutMs / 1000} seconds`) as NodeJS.ErrnoException;
            error.code = 'ETIMEDOUT';
            reject(error);
        }, timeoutMs);
    });

    const op = operation(controller.signal);
    // Swallow the late abort rejection so it can't surface as an unhandled
    // rejection after the timeout has already settled the race.
    op.catch(() => {});

    return Promise.race([op, timeout]).finally(() => clearTimeout(timeoutId));
}

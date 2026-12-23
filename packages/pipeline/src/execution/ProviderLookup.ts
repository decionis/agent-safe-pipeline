const UNKNOWN = Object.freeze({ status: "UNKNOWN" } as const);
type Answer<T> = T | typeof UNKNOWN;

/** A read may be abandoned even when a provider ignores its signal. */
export class ProviderLookup<T> {
  private readonly controller = new AbortController();
  private readonly waiters = new Set<(answer: Answer<T>) => void>();
  private readonly timer: ReturnType<typeof setTimeout>;
  private outcome?: { readonly answer: Answer<T> };

  public static timeout(value = 5_000): number {
    if (!Number.isSafeInteger(value) || value < 1 || value > 60_000)
      throw new RangeError("RECONCILIATION_TIMEOUT_INVALID");
    return value;
  }

  public constructor(
    timeoutMs: number,
    read: (signal: AbortSignal) => Promise<T>,
    private readonly close?: () => void,
  ) {
    this.timer = setTimeout(() => this.cancel(), timeoutMs);
    void Promise.resolve()
      .then<Answer<T>>(() =>
        this.controller.signal.aborted ? UNKNOWN : read(this.controller.signal),
      )
      .then(
        (answer) => this.finish(answer),
        () => this.finish(UNKNOWN),
      );
  }

  /** Each caller cancels only its own wait. The last waiter also cancels the shared read. */
  public wait(signal?: AbortSignal): Promise<Answer<T>> {
    if (this.outcome !== undefined)
      return Promise.resolve(signal?.aborted ? UNKNOWN : this.outcome.answer);
    return new Promise((resolve) => {
      const done = (answer: Answer<T>): void => {
        this.waiters.delete(done);
        signal?.removeEventListener("abort", abort);
        resolve(answer);
      };
      const abort = (): void => {
        done(UNKNOWN);
        if (this.waiters.size === 0) this.cancel();
      };
      this.waiters.add(done);
      if (signal?.aborted) abort();
      else signal?.addEventListener("abort", abort, { once: true });
    });
  }

  private cancel(): void {
    this.finish(UNKNOWN);
    this.controller.abort();
  }

  private finish(answer: Answer<T>): void {
    if (this.outcome !== undefined) return;
    this.outcome = { answer };
    clearTimeout(this.timer);
    this.close?.();
    for (const waiter of this.waiters) waiter(answer);
  }
}

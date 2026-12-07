import {
  closeSync,
  fstatSync,
  fsyncSync,
  ftruncateSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  writeSync,
} from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { nativeRecordDigest } from "./NativeRecord.js";

/** The queue, its position and the refused records, each one file in the edge state directory. */
export const OUTBOX_FILE = "native-records.jsonl";
export const OUTBOX_STATE_FILE = "native-records.json";
export const DEAD_LETTER_FILE = "native-records.dead.jsonl";

/** One record's line is never longer than this: a record is at most 16 KiB canonical. */
const MAX_LINE_BYTES = 64 * 1024;

const StateSchema = z.strictObject({
  version: z.literal(1),
  installation_id: z.string().min(1).max(100),
  company: z.string().min(1).max(200),
  /** The digest of the last record queued, for when the queue file is empty. */
  head: z
    .string()
    .regex(/^sha256:[0-9a-f]{64}$/)
    .nullable(),
  /** Bytes at the front of the queue file that are delivered or dead-lettered. */
  settled_bytes: z.number().int().nonnegative(),
});

type OutboxState = z.infer<typeof StateSchema>;

/** A refusal to open the queue: the code, never a path or a record. */
export class OutboxError extends Error {
  public constructor(
    public readonly code:
      | "EDGE_RECORDS_OUTBOX_UNREADABLE"
      | "EDGE_RECORDS_OUTBOX_CORRUPT"
      | "EDGE_RECORDS_OUTBOX_OTHER_INSTALLATION",
  ) {
    super(code);
    this.name = "OutboxError";
  }
}

/** The front of the queue: whole records, in the order they were decided. */
export interface OutboxBatch {
  readonly records: readonly Record<string, unknown>[];
  /** Each record's line length in the file, newline included. */
  readonly sizes: readonly number[];
}

/** A record Decionis refused for good, with its refusal code. */
export interface DeadLetter {
  readonly record: Readonly<Record<string, unknown>>;
  readonly code: string;
}

/**
 * The durable queue of native records waiting for Decionis, in chain order.
 *
 * A record is appended and synced to disk before the decision it records is
 * answered, so a crash never loses one that was acted on. The front of the
 * queue is dropped only once Decionis has sealed it, already held it, or
 * refused it for good, and only as a contiguous prefix: nothing is sent out
 * of order and nothing behind an undelivered record is skipped. A refused
 * record goes to the dead-letter file, with its code, and is never sent
 * again. The chain head (the last record's digest) survives a restart: it
 * is the digest of the queue's last line, or the stored head when the queue
 * is empty.
 */
export class NativeRecordOutbox {
  private readonly path: string;
  private readonly statePath: string;
  private readonly deadPath: string;
  private fd: number;
  private size: number;
  private state: OutboxState;
  private pending: number;

  public constructor(directory: string, installationId: string, company: string) {
    this.path = join(directory, OUTBOX_FILE);
    this.statePath = join(directory, OUTBOX_STATE_FILE);
    this.deadPath = join(directory, DEAD_LETTER_FILE);
    try {
      mkdirSync(directory, { recursive: true, mode: 0o700 });
      this.fd = openSync(this.path, "a+", 0o600);
    } catch {
      throw new OutboxError("EDGE_RECORDS_OUTBOX_UNREADABLE");
    }
    this.size = this.repairTail();
    const stored = this.readState();
    const pendingBytes = stored === null ? this.size : this.size - stored.settled_bytes;
    if (pendingBytes < 0) throw new OutboxError("EDGE_RECORDS_OUTBOX_CORRUPT");
    const sameChain =
      stored === null || (stored.installation_id === installationId && stored.company === company);
    if (!sameChain && pendingBytes > 0) {
      throw new OutboxError("EDGE_RECORDS_OUTBOX_OTHER_INSTALLATION");
    }
    // No state beside a queue file: everything in it is sent again, and
    // whatever Decionis already holds comes back as a duplicate.
    const settled = sameChain ? (stored?.settled_bytes ?? 0) : this.size;
    this.state = {
      version: 1,
      installation_id: installationId,
      company,
      head: sameChain ? (this.lastDigest() ?? stored?.head ?? null) : null,
      settled_bytes: settled,
    };
    this.pending = this.countLines(settled);
    if (!sameChain || stored === null) this.writeState();
  }

  /** The digest the next record names as `prev_record_digest`. */
  public get head(): string | null {
    return this.state.head;
  }

  /** Records queued and not yet settled. */
  public get backlog(): number {
    return this.pending;
  }

  /** Queues one record, synced to disk before this returns; throws when it cannot be kept. */
  public append(record: object, digest: string): void {
    const bytes = Buffer.from(`${JSON.stringify(record)}\n`, "utf8");
    let written = 0;
    try {
      while (written < bytes.length) {
        written += writeSync(this.fd, bytes, written, bytes.length - written, this.size + written);
      }
      fsyncSync(this.fd);
    } catch (error) {
      // A partial line is cut off again, so the queue stays whole lines.
      try {
        ftruncateSync(this.fd, this.size);
      } catch {
        // The next start repairs the tail.
      }
      throw error;
    }
    this.size += bytes.length;
    this.pending += 1;
    this.state = { ...this.state, head: digest };
  }

  /** Up to `limit` records from the front of the queue, within `maxBytes` (at least one). */
  public next(limit: number, maxBytes: number): OutboxBatch {
    const records: Record<string, unknown>[] = [];
    const sizes: number[] = [];
    let position = this.state.settled_bytes;
    let total = 0;
    while (records.length < limit && position < this.size) {
      const line = this.lineAt(position);
      if (line === null) break;
      if (records.length > 0 && total + line.length + 1 > maxBytes) break;
      try {
        records.push(JSON.parse(line.toString("utf8")) as Record<string, unknown>);
      } catch {
        throw new OutboxError("EDGE_RECORDS_OUTBOX_CORRUPT");
      }
      sizes.push(line.length + 1);
      total += line.length + 1;
      position += line.length + 1;
    }
    return { records, sizes };
  }

  /**
   * Drops the first `count` records of the last batch from the queue. The
   * dead letters among them are written (and synced) first, so a record is
   * never both gone from the queue and missing from the dead-letter file.
   */
  public settle(batch: OutboxBatch, count: number, dead: readonly DeadLetter[], at: string): void {
    if (count === 0) return;
    if (dead.length > 0) {
      const text = dead
        .map((letter) =>
          JSON.stringify({
            at,
            record_id: letter.record["record_id"] ?? null,
            code: letter.code,
            record: letter.record,
          }),
        )
        .join("\n");
      const fd = openSync(this.deadPath, "a", 0o600);
      try {
        writeSync(fd, `${text}\n`);
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
    }
    const bytes = batch.sizes.slice(0, count).reduce((sum, size) => sum + size, 0);
    this.state = { ...this.state, settled_bytes: this.state.settled_bytes + bytes };
    this.pending -= count;
    if (this.state.settled_bytes === this.size) {
      // Everything sent: the head is kept in the state, then the file emptied.
      // A crash between the two resends the file, which Decionis answers as duplicates.
      this.state = { ...this.state, settled_bytes: 0 };
      this.writeState();
      ftruncateSync(this.fd, 0);
      fsyncSync(this.fd);
      this.size = 0;
      return;
    }
    this.writeState();
  }

  public close(): void {
    try {
      closeSync(this.fd);
    } catch {
      // Already closed.
    }
  }

  /** Cuts a line a crash left half-written; returns the file's size after. */
  private repairTail(): number {
    const size = fstatSync(this.fd).size;
    if (size === 0) return 0;
    const window = Math.min(size, MAX_LINE_BYTES);
    const tail = Buffer.alloc(window);
    readSync(this.fd, tail, 0, window, size - window);
    if (tail[window - 1] === 0x0a) return size;
    const lastNewline = tail.lastIndexOf(0x0a);
    if (lastNewline < 0 && window < size) throw new OutboxError("EDGE_RECORDS_OUTBOX_CORRUPT");
    const kept = lastNewline < 0 ? 0 : size - window + lastNewline + 1;
    ftruncateSync(this.fd, kept);
    fsyncSync(this.fd);
    return kept;
  }

  /** The digest of the queue file's last record, or null when it is empty. */
  private lastDigest(): string | null {
    if (this.size === 0) return null;
    const window = Math.min(this.size, MAX_LINE_BYTES);
    const tail = Buffer.alloc(window);
    readSync(this.fd, tail, 0, window, this.size - window);
    const end = window - 1;
    const start = tail.lastIndexOf(0x0a, end - 1) + 1;
    try {
      const record = JSON.parse(tail.subarray(start, end).toString("utf8")) as Record<
        string,
        unknown
      >;
      return nativeRecordDigest(record);
    } catch {
      throw new OutboxError("EDGE_RECORDS_OUTBOX_CORRUPT");
    }
  }

  /** The line starting at `position`, without its newline; null when none is whole. */
  private lineAt(position: number): Buffer | null {
    const window = Math.min(this.size - position, MAX_LINE_BYTES);
    const buffer = Buffer.alloc(window);
    readSync(this.fd, buffer, 0, window, position);
    const end = buffer.indexOf(0x0a);
    return end < 0 ? null : buffer.subarray(0, end);
  }

  private countLines(from: number): number {
    let lines = 0;
    const chunk = Buffer.alloc(MAX_LINE_BYTES);
    for (let position = from; position < this.size; position += chunk.length) {
      const read = readSync(this.fd, chunk, 0, chunk.length, position);
      for (let index = 0; index < read; index += 1) if (chunk[index] === 0x0a) lines += 1;
      if (read === 0) break;
    }
    return lines;
  }

  private readState(): OutboxState | null {
    let text: string;
    try {
      text = readFileSync(this.statePath, "utf8");
    } catch (error) {
      if ((error as { readonly code?: unknown }).code === "ENOENT") return null;
      throw new OutboxError("EDGE_RECORDS_OUTBOX_UNREADABLE");
    }
    try {
      const parsed = StateSchema.safeParse(JSON.parse(text));
      if (parsed.success) return parsed.data;
    } catch {
      // Falls through to the refusal.
    }
    throw new OutboxError("EDGE_RECORDS_OUTBOX_CORRUPT");
  }

  /** Written whole and synced, then renamed over the old state. */
  private writeState(): void {
    const temporary = `${this.statePath}.tmp`;
    const fd = openSync(temporary, "w", 0o600);
    try {
      writeSync(fd, JSON.stringify(this.state));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(temporary, this.statePath);
  }
}

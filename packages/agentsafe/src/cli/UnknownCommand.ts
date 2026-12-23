/**
 * A command that is not one: refused with exit status 2, as one JSON line
 * where a log pipeline listens, and otherwise as a sentence that names the
 * closest command when one is a slip of the keyboard away.
 */
import type { CliProcess } from "./CliProcess.js";
import { invocationCommand } from "./Invocation.js";
import { speaksJson } from "./Proxy.js";

/**
 * The optimal string alignment distance: insertions, deletions,
 * substitutions, and two neighbouring characters swapped, each costing one.
 * `tset` is one step from `test`.
 */
export function editDistance(from: string, to: string): number {
  const steps: number[][] = Array.from({ length: from.length + 1 }, (_, i) =>
    Array.from({ length: to.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)),
  );
  const at = (i: number, j: number): number => steps[i]?.[j] ?? 0;
  for (let i = 1; i <= from.length; i += 1) {
    const row = steps[i] as number[];
    for (let j = 1; j <= to.length; j += 1) {
      const cost = from[i - 1] === to[j - 1] ? 0 : 1;
      row[j] = Math.min(at(i - 1, j) + 1, at(i, j - 1) + 1, at(i - 1, j - 1) + cost);
      if (i > 1 && j > 1 && from[i - 1] === to[j - 2] && from[i - 2] === to[j - 1]) {
        row[j] = Math.min(at(i, j), at(i - 2, j - 2) + 1);
      }
    }
  }
  return at(from.length, to.length);
}

/**
 * The command `input` was most likely meant to be, or null when none is
 * close: one step away for a word of up to four letters, two for a longer
 * one. The first of equally close commands wins.
 */
export function closestCommand(input: string, commands: readonly string[]): string | null {
  const allowed = input.length > 4 ? 2 : 1;
  const typed = input.toLowerCase();
  let closest: string | null = null;
  let distance = allowed + 1;
  for (const command of commands) {
    const steps = editDistance(typed, command);
    if (steps < distance) {
      closest = command;
      distance = steps;
    }
  }
  return closest;
}

/** The refusal for a person at a terminal: what was typed, the likely command, and where the list is. */
export function unknownCommandMessage(
  input: string,
  commands: readonly string[],
  invocation: string,
): string {
  const suggestion = closestCommand(input, commands);
  return `Unknown command '${input}'.${
    suggestion === null ? "" : ` Did you mean '${suggestion}'?`
  } Run '${invocation} help' for the list.\n`;
}

/**
 * Refuses `command` and exits 2. JSON is spoken where the process speaks it
 * (`--json`, `AGENTSAFE_LOG_FORMAT=json`, production), and the line is the
 * one it always was: the code, the command and `commands`. A person reads
 * a sentence instead, with a suggestion from `commands` and `more`.
 */
export function refuseUnknownCommand(
  io: CliProcess,
  argv: readonly string[],
  command: string,
  commands: readonly string[],
  more: readonly string[] = [],
): void {
  io.stderr(
    speaksJson(io, argv)
      ? `${JSON.stringify({ event: "UNKNOWN_COMMAND", command, commands })}\n`
      : unknownCommandMessage(
          command,
          [...new Set([...commands, ...more])],
          invocationCommand(io.env),
        ),
  );
  io.exit(2);
}

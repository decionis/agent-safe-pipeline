/**
 * Laying a report out for the terminal it lands on: how wide that terminal
 * is, a value wrapped under its label, and whether a table fits or each of
 * its rows has to stack under its title. Colour codes never count toward a
 * width, since a terminal does not show them.
 */
import process from "node:process";

/** The width a report is laid out for when the output is not a terminal, or one that will not say. */
export const DEFAULT_COLUMNS = 80;

/**
 * The terminal's width, or `DEFAULT_COLUMNS` when the output is piped, or a
 * terminal that reports no size, as one under `script` without a parent
 * terminal does.
 */
export function terminalColumns(
  isTTY: boolean,
  columns: number | undefined = process.stdout.columns,
): number {
  const width = isTTY ? (columns ?? 0) : 0;
  return width > 0 ? width : DEFAULT_COLUMNS;
}

const ESC = String.fromCharCode(27);
const COLOUR = new RegExp(`${ESC}\\[[0-9;]*m`, "g");

/** The width a terminal shows, without the colour codes. */
export function visibleLength(text: string): number {
  return text.replace(COLOUR, "").length;
}

/**
 * Words filled into lines of at most `room`, broken only at spaces. A word
 * wider than the room keeps a line of its own, whole.
 */
export function wrapWords(text: string, room: number): string[] {
  const lines: string[] = [];
  let current = "";
  for (const word of text.split(" ")) {
    const candidate = current === "" ? word : `${current} ${word}`;
    if (current !== "" && visibleLength(candidate) > room) {
      lines.push(current);
      current = word;
    } else {
      current = candidate;
    }
  }
  lines.push(current);
  return lines;
}

/** A sentence wrapped at `width`, one line under the other. */
export function wrapText(text: string, width: number): string {
  return wrapWords(text, width).join("\n");
}

/**
 * One labelled line: `indent`, the label in a column of `labelWidth`, a
 * space, and the value wrapped at words under itself so no line runs past
 * `width`.
 */
export function labelledRow(
  label: string,
  value: string,
  labelWidth: number,
  width: number,
  indent = "",
): string {
  const under = `${indent}${" ".repeat(labelWidth + 1)}`;
  const lines = wrapWords(value, width - under.length);
  return `${indent}${label.padEnd(labelWidth)} ${lines.join(`\n${under}`)}`;
}

/** Each column as wide as its heading or its widest cell. */
export function columnWidths(
  headings: readonly string[],
  rows: readonly (readonly string[])[],
): number[] {
  return headings.map((heading, column) =>
    Math.max(heading.length, ...rows.map((row) => (row[column] ?? "").length)),
  );
}

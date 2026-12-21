import { describe, expect, it } from "vitest";
import {
  DEFAULT_COLUMNS,
  columnWidths,
  labelledRow,
  terminalColumns,
  visibleLength,
  wrapText,
  wrapWords,
} from "../../src/cli/TerminalLayout.js";

const ESC = String.fromCharCode(27);

describe("terminalColumns", () => {
  it("is the terminal's width on a terminal that reports one", () => {
    expect(terminalColumns(true, 120)).toBe(120);
    expect(terminalColumns(true, 1)).toBe(1);
  });

  it("is 80 when the output is piped, whatever width is reported", () => {
    expect(DEFAULT_COLUMNS).toBe(80);
    expect(terminalColumns(false, 120)).toBe(80);
    expect(terminalColumns(false, undefined)).toBe(80);
  });

  it("is 80 on a terminal that reports no size, as one under script without a parent does", () => {
    expect(terminalColumns(true, undefined)).toBe(80);
    expect(terminalColumns(true, 0)).toBe(80);
  });

  it("reads this process's standard output when no width is handed in", () => {
    expect(terminalColumns(false)).toBe(80);
    expect(terminalColumns(true)).toBe(process.stdout.columns > 0 ? process.stdout.columns : 80);
  });
});

describe("visibleLength", () => {
  it("counts what a terminal shows, not the colour codes", () => {
    expect(visibleLength("plain")).toBe(5);
    expect(visibleLength(`${ESC}[1m${ESC}[32mok${ESC}[0m and ${ESC}[2mmore${ESC}[0m`)).toBe(11);
  });
});

describe("wrapWords", () => {
  it("fills each line to the room before it breaks, at a space", () => {
    expect(wrapWords("aa bb cc", 5)).toEqual(["aa bb", "cc"]);
    expect(wrapWords("aa bb cc", 8)).toEqual(["aa bb cc"]);
    expect(wrapWords("aa bb cc", 7)).toEqual(["aa bb", "cc"]);
  });

  it("keeps a word wider than the room whole, on a line of its own", () => {
    expect(wrapWords("abcdefgh", 3)).toEqual(["abcdefgh"]);
    expect(wrapWords("a abcdefgh b", 3)).toEqual(["a", "abcdefgh", "b"]);
  });

  it("does not count colour codes toward the room", () => {
    expect(wrapWords(`${ESC}[2maa bb${ESC}[0m`, 5)).toEqual([`${ESC}[2maa bb${ESC}[0m`]);
  });
});

describe("wrapText", () => {
  it("puts the wrapped lines one under the other", () => {
    expect(wrapText("Next: run this and then that", 12)).toBe("Next: run\nthis and\nthen that");
  });
});

describe("labelledRow", () => {
  it("puts the label in its column and wraps the value under itself within the width", () => {
    expect(labelledRow("Mode", "a b c", 6, 20)).toBe("Mode   a b c");
    expect(labelledRow("Mode", "aaaa bbbb cccc", 6, 16)).toBe("Mode   aaaa bbbb\n       cccc");
  });

  it("indents the label and every line under it", () => {
    expect(labelledRow("shadow", "aaaa bbbb", 8, 15, "  ")).toBe(
      "  shadow   aaaa\n           bbbb",
    );
    for (const line of labelledRow("x", "aa bb cc dd ee ff", 3, 12, "  ").split("\n")) {
      expect(line.length).toBeLessThanOrEqual(12);
    }
  });
});

describe("columnWidths", () => {
  it("makes each column as wide as its heading or its widest cell", () => {
    expect(
      columnWidths(
        ["", "direct", "a long heading"],
        [
          ["title", "x", "y"],
          ["a longer title", "reached 201", "z"],
        ],
      ),
    ).toEqual([14, 11, 14]);
  });

  it("counts a missing cell as empty", () => {
    expect(columnWidths(["ab", "cd"], [["abcd"]])).toEqual([4, 2]);
  });
});

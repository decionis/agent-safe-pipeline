import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { nodeCliProcess, nodeFiles } from "../../src/cli/CliProcess.js";

describe("the real process seam", () => {
  const directory = mkdtempSync(join(tmpdir(), "agentsafe-cli-"));
  afterAll(() => rmSync(directory, { recursive: true, force: true }));

  it("reads, writes with a mode, makes directories and removes files", () => {
    const files = nodeFiles();
    const nested = join(directory, "a", "b");
    files.mkdir(nested);
    const path = join(nested, "credentials.json");
    expect(files.exists(path)).toBe(false);
    expect(files.read(path)).toBeNull();
    files.write(path, "{}", 0o600);
    expect(files.exists(path)).toBe(true);
    expect(files.read(path)).toBe("{}");
    expect(statSync(path).mode & 0o777).toBe(0o600);
    files.write(path, "{ }");
    expect(files.read(path)).toBe("{ }");
    expect(files.list(nested)).toEqual(["credentials.json"]);
    expect(files.list(path)).toBeNull();
    expect(files.list(join(directory, "absent"))).toBeNull();
    files.remove(path);
    files.remove(path);
    expect(files.exists(path)).toBe(false);
  });

  it("appends to a file it creates readable by this user alone, and refuses one it cannot open", () => {
    const files = nodeFiles();
    const path = join(directory, "evidence.jsonl");
    const append = files.append(path, 0o600);
    append("one\n");
    append("two\n");
    expect(files.read(path)).toBe("one\ntwo\n");
    expect(statSync(path).mode & 0o777).toBe(0o600);
    files.append(path, 0o644)("three\n");
    expect(files.read(path)).toBe("one\ntwo\nthree\n");
    expect(statSync(path).mode & 0o777).toBe(0o600);
    expect(() => files.append(join(directory, "absent", "evidence.jsonl"), 0o600)).toThrow(
      expect.objectContaining({ code: "ENOENT" }),
    );
  });

  it("describes the process it runs in", () => {
    const io = nodeCliProcess();
    expect(io.cwd).toBe(process.cwd());
    expect(io.home.length).toBeGreaterThan(0);
    expect(typeof io.isTTY).toBe("boolean");
    expect(typeof io.color).toBe("boolean");
    expect(io.env).toBe(process.env);
    expect(io.fetch).toBe(fetch);
    let seen = "";
    const write = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string | Uint8Array) => {
      seen += String(chunk);
      return true;
    }) as typeof process.stderr.write;
    try {
      io.stderr("line\n");
    } finally {
      process.stderr.write = write;
    }
    expect(seen).toBe("line\n");
  });
});

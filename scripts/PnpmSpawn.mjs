import { spawnSync } from "node:child_process";

/** Whether pnpm has to be started through a shell here. */
export const isWindows = process.platform === "win32";

/**
 * pnpm's executable name on this platform.
 *
 * On Windows Node refuses to start a `.cmd` or `.bat` without a shell since 20.12 and 22, the fix for
 * CVE-2024-27980: `spawnSync("pnpm.cmd", ...)` fails with `EINVAL`, so the pre-commit hook stops before
 * it checks anything.
 */
export const pnpmCommand = isWindows ? "pnpm.cmd" : "pnpm";

/**
 * What cmd.exe passes through unchanged; everything else has to arrive quoted.
 *
 * A quote protects a space or an `&`, but not `%NAME%`: cmd expands that inside quotes too. A staged
 * path is a file name, where `%` is legal but rare, so a name like that still arrives changed.
 */
const SAFE_ARGUMENT = /^[\w./:@,+=-]+$/u;

/**
 * Quote one argument for cmd.exe.
 *
 * A shell builds the command line itself, so an argument holding a space, a `&` or a quote would
 * otherwise split or be read as a command. Windows file names cannot hold a quote, but the rule doubles
 * one anyway, so the helper is safe for any argument.
 */
export const quoteForCmd = (argument) =>
  SAFE_ARGUMENT.test(argument) ? argument : `"${argument.replaceAll('"', '""')}"`;

/** Spawn pnpm with the options `node:child_process` takes. Outside Windows the call is unchanged. */
export const spawnPnpm = (arguments_, options = {}) =>
  // shell with an arguments array is deprecated in Node (DEP0190) because node would concatenate the
  // arguments unescaped; the command line is built here instead, with every argument quoted on the way in.
  isWindows
    ? spawnSync([pnpmCommand, ...arguments_.map(quoteForCmd)].join(" "), {
        ...options,
        shell: true,
      })
    : spawnSync(pnpmCommand, arguments_, options);

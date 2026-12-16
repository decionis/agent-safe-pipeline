/**
 * How to name this command back to the person who ran it, so a "Next:" line
 * is one they can paste. After `npx @decionis/agentsafe test` there is no
 * `agentsafe` on the PATH, so the line says `npx @decionis/agentsafe`; from
 * every installed form it says `agentsafe`. npm runs a fetched package out
 * of its `_npx` cache and names an `npm exec` in `npm_command`; either is
 * enough, and the npx form also works where the package is installed.
 */
export const INSTALLED_COMMAND = "agentsafe";
export const NPX_COMMAND = "npx @decionis/agentsafe";

export function invocationCommand(
  env: Readonly<Record<string, string | undefined>> = process.env,
  script: string | undefined = process.argv[1],
): string {
  const fetched = (script ?? "").replace(/\\/g, "/").includes("/_npx/");
  return fetched || env["npm_command"] === "exec" ? NPX_COMMAND : INSTALLED_COMMAND;
}

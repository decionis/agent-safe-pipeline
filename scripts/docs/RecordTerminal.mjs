/**
 * Records a command's output as an asciinema cast and as an animated SVG in
 * a light and a dark theme, which a README can show with <picture>. No
 * dependency: output is captured from a pipe (so a program prints no
 * colours), and the SVG reveals each line at the moment it was printed.
 *
 *   node scripts/docs/RecordTerminal.mjs --out docs/images/legacy \
 *     --prompt "pnpm --filter @decionis/agent-safe-example-legacy demo" \
 *     -- node examples/legacy/dist/Index.js
 *
 * Writes <out>/demo.cast, <out>/light.svg and <out>/dark.svg. A line that
 * follows the previous one within --pace seconds is shown --pace seconds
 * after it, so a burst of output stays readable; the cast keeps real time.
 */
import { spawn } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import process from "node:process";
import { parseArgs } from "node:util";

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    out: { type: "string" },
    prompt: { type: "string" },
    pace: { type: "string", default: "0.12" },
    hold: { type: "string", default: "1.2" },
  },
});
if (values.out === undefined || values.prompt === undefined || positionals.length === 0) {
  throw new Error(
    "usage: RecordTerminal.mjs --out <dir> --prompt <shown command> -- <command> [args]",
  );
}
const pace = Number(values.pace);
/** How long the typed command shows before its output starts. */
const hold = Number(values.hold);

/** A terminal control sequence (CSI): ESC [, parameters, intermediates, a final byte. */
const ansi = new RegExp(
  `${String.fromCharCode(0x1b)}\\[[\\x30-\\x3F]*[\\x20-\\x2F]*[\\x40-\\x7E]`,
  "g",
);
const events = [];
const started = performance.now();
const child = spawn(positionals[0], positionals.slice(1), { stdio: ["ignore", "pipe", "pipe"] });
const capture = (chunk) =>
  events.push([(performance.now() - started) / 1000, chunk.toString("utf8").replace(ansi, "")]);
child.stdout.on("data", capture);
child.stderr.on("data", capture);
const code = await new Promise((resolve) => child.once("exit", resolve));
if (code !== 0) throw new Error(`the recorded command exited ${String(code)}`);

/** Each printed line with the time it was completed; blank lines keep their place. */
const lines = [];
let partial = "";
for (const [time, text] of events) {
  const pieces = (partial + text).split("\n");
  partial = pieces.pop() ?? "";
  for (const piece of pieces) lines.push({ time, text: piece.trimEnd() });
}
if (partial !== "") lines.push({ time: events.at(-1)?.[0] ?? 0, text: partial });
while (lines.length > 0 && lines[0].text === "") lines.shift();
while (lines.length > 0 && lines.at(-1).text === "") lines.pop();

const prompt = `$ ${values.prompt}`;
const columns = Math.max(prompt.length, ...lines.map((line) => [...line.text].length)) + 2;
const rows = lines.length + 3;

// The cast: the typed command, then the output in real time.
const cast = [
  JSON.stringify({ version: 2, width: columns, height: rows, env: { TERM: "xterm-256color" } }),
];
cast.push(JSON.stringify([0, "o", `${prompt}\r\n`]));
for (const [time, text] of events)
  cast.push(JSON.stringify([Number((hold + time).toFixed(3)), "o", text.replaceAll("\n", "\r\n")]));

// The SVG: the same lines, paced.
let shown = hold;
const timed = lines.map((line) => {
  shown = Math.max(hold + line.time, shown + (line.text === "" ? 0 : pace));
  return { ...line, at: shown };
});

const themes = {
  light: {
    background: "#ffffff",
    frame: "#d0d7de",
    bar: "#f6f8fa",
    text: "#1f2328",
    muted: "#59636e",
    prompt: "#0969da",
    ok: "#1a7f37",
    fail: "#cf222e",
  },
  dark: {
    background: "#0d1117",
    frame: "#3d444d",
    bar: "#161b22",
    text: "#e6edf3",
    muted: "#9198a1",
    prompt: "#4493f8",
    ok: "#3fb950",
    fail: "#f85149",
  },
};
const escape = (text) =>
  text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
const characterWidth = 7.83;
const lineHeight = 18;
const top = 44;
const left = 16;
const width = Math.ceil(columns * characterWidth + left * 2);
const height = top + rows * lineHeight + 8;

function colour(text, theme) {
  const trimmed = text.trimStart();
  if (trimmed.startsWith("ok ") || trimmed.startsWith("Verdict")) return theme.ok;
  if (trimmed.startsWith("FAIL")) return theme.fail;
  if (trimmed.startsWith("->")) return theme.muted;
  return theme.text;
}

function render(theme) {
  const text = timed
    .map((line, index) =>
      line.text === ""
        ? ""
        : `<text x="${left}" y="${top + (index + 3) * lineHeight}" fill="${colour(line.text, theme)}"${line.text.startsWith("Verdict") ? ' font-weight="700"' : ""} style="animation-delay:${line.at.toFixed(2)}s" xml:space="preserve">${escape(line.text)}</text>`,
    )
    .filter((element) => element !== "")
    .join("\n  ");
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-labelledby="title">
  <title id="title">Terminal recording: ${escape(values.prompt)}</title>
  <style>
    text { font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace; font-size: 13px; }
    .line text { opacity: 0; animation: appear 0.01s linear forwards; }
    @keyframes appear { to { opacity: 1; } }
    @media (prefers-reduced-motion: reduce) { .line text { animation: none; opacity: 1; } }
  </style>
  <rect x="0.5" y="0.5" width="${width - 1}" height="${height - 1}" rx="8" fill="${theme.background}" stroke="${theme.frame}"/>
  <path d="M0.5,28 V8.5 a8,8 0 0 1 8,-8 H${width - 8.5} a8,8 0 0 1 8,8 V28 Z" fill="${theme.bar}"/>
  <circle cx="18" cy="14" r="5" fill="#ff5f57"/><circle cx="34" cy="14" r="5" fill="#febc2e"/><circle cx="50" cy="14" r="5" fill="#28c840"/>
  <text x="${left}" y="${top + lineHeight}" fill="${theme.prompt}" xml:space="preserve">${escape(prompt)}</text>
  <g class="line">
  ${text}
  </g>
</svg>
`;
}

mkdirSync(values.out, { recursive: true });
writeFileSync(join(values.out, "demo.cast"), `${cast.join("\n")}\n`);
for (const [name, theme] of Object.entries(themes))
  writeFileSync(join(values.out, `${name}.svg`), render(theme));
process.stderr.write(
  `${String(lines.length)} lines, ${String(columns)} columns, ${timed.at(-1)?.at.toFixed(1) ?? "0"}s\n`,
);

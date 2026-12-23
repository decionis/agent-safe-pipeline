/**
 * Renders the README's flow diagram, docs/images/flow/{light,dark}.svg, and
 * its portrait form for narrow screens, {light,dark}-narrow.svg, so the two
 * themes cannot drift. The portrait form is drawn at about the width a phone
 * gives a README (360), so its words stay readable instead of shrinking with
 * a 1000-wide drawing. No dependency: the SVG is written by hand. Run after
 * changing the layout or the words:
 *
 *   node scripts/docs/RenderFlowDiagram.mjs
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const out = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "docs", "images", "flow");

const themes = {
  light: {
    text: "#1f2328",
    muted: "#59636e",
    fill: "#f6f8fa",
    stroke: "#d0d7de",
    line: "#818b98",
    accent: "#0969da",
    allow: "#1a7f37",
    escalate: "#9a6700",
    block: "#cf222e",
  },
  dark: {
    text: "#e6edf3",
    muted: "#9198a1",
    fill: "#161b22",
    stroke: "#3d444d",
    line: "#656c76",
    accent: "#4493f8",
    allow: "#3fb950",
    escalate: "#d29922",
    block: "#f85149",
  },
};

const font =
  "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif";
const mono = "ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, monospace";

function box(
  x,
  y,
  width,
  height,
  title,
  subtitle,
  colors,
  { strong = false, titleFont = font } = {},
) {
  return [
    `<rect x="${x}" y="${y}" width="${width}" height="${height}" rx="10" fill="${colors.fill}" stroke="${strong ? colors.accent : colors.stroke}" stroke-width="${strong ? 2 : 1.5}"/>`,
    `<text x="${x + width / 2}" y="${y + height / 2 - 4}" text-anchor="middle" font-family="${titleFont}" font-size="15" font-weight="600" fill="${colors.text}">${title}</text>`,
    `<text x="${x + width / 2}" y="${y + height / 2 + 15}" text-anchor="middle" font-family="${font}" font-size="12" fill="${colors.muted}">${subtitle}</text>`,
  ].join("\n  ");
}

function arrow(points, color, marker) {
  return `<polyline points="${points.map(([x, y]) => `${x},${y}`).join(" ")}" fill="none" stroke="${color}" stroke-width="1.75" marker-end="url(#${marker})"/>`;
}

function label(x, y, text, color, anchor = "start", size = 12, weight = 400, family = font) {
  return `<text x="${x}" y="${y}" text-anchor="${anchor}" font-family="${family}" font-size="${size}" font-weight="${weight}" fill="${color}">${text}</text>`;
}

function render(colors) {
  const markers = ["line", "allow", "escalate"]
    .map(
      (name) =>
        `<marker id="${name}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="${colors[name]}"/></marker>`,
    )
    .join("\n    ");
  /** A verdict on its branch: the pill sits on the line, the words above it. */
  const verdict = (y, name, words, color) =>
    [
      `<rect x="486" y="${y - 10}" width="84" height="20" rx="10" fill="${colors.fill}" stroke="${colors[color]}" stroke-width="1.25"/>`,
      label(528, y + 4, name, colors[color], "middle", 11, 700, mono),
      label(584, y - 8, words, colors.text, "start", 12),
    ].join("\n  ");
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="320" viewBox="0 0 1000 320" role="img" aria-labelledby="title desc">
  <title id="title">How AgentSafe sits between an agent and an API</title>
  <desc id="desc">An agent sends its request to agentsafe proxy instead of the API. The gateway captures the exact action and asks Decionis, which decides under the organization's policy. Allowed: the exact request is forwarded once, on a single-use grant. Escalated: it is held until a verified person approves that exact action, then forwarded once. Blocked: it is refused and nothing reaches the API. With Decionis deciding, every outcome leaves a signed Decision Dossier.</desc>
  <defs>
    ${markers}
  </defs>
  ${box(20, 150, 160, 64, "Agent", "your agent or workflow", colors)}
  ${arrow(
    [
      [180, 182],
      [236, 182],
    ],
    colors.line,
    "line",
  )}
  ${label(208, 172, "request", colors.muted, "middle", 11)}
  ${box(240, 142, 190, 80, "agentsafe proxy", "captures the exact action", colors, { strong: true, titleFont: mono })}
  ${box(240, 14, 190, 72, "Decionis", "decides under your policy", colors)}
  ${arrow(
    [
      [305, 142],
      [305, 90],
    ],
    colors.line,
    "line",
  )}
  ${label(297, 120, "intent", colors.muted, "end", 11)}
  ${arrow(
    [
      [365, 86],
      [365, 138],
    ],
    colors.line,
    "line",
  )}
  ${label(373, 120, "decision", colors.muted, "start", 11)}
  <polyline points="430,182 470,182" fill="none" stroke="${colors.line}" stroke-width="1.75"/>
  <polyline points="470,110 470,270" fill="none" stroke="${colors.line}" stroke-width="1.75"/>
  ${arrow(
    [
      [470, 110],
      [812, 110],
    ],
    colors.allow,
    "allow",
  )}
  ${verdict(110, "ALLOW", "forwarded once, on a single-use grant", "allow")}
  ${box(816, 78, 176, 64, "Your API", "runs only what was allowed", colors)}
  ${arrow(
    [
      [470, 190],
      [672, 190],
    ],
    colors.escalate,
    "escalate",
  )}
  ${verdict(190, "ESCALATE", "held", "escalate")}
  ${box(676, 166, 176, 48, "A verified person", "approves that exact action", colors)}
  ${arrow(
    [
      [852, 190],
      [904, 190],
      [904, 146],
    ],
    colors.escalate,
    "escalate",
  )}
  ${label(912, 176, "then once", colors.muted, "start", 11)}
  <polyline points="470,270 676,270" fill="none" stroke="${colors.block}" stroke-width="1.75"/>
  <line x1="676" y1="260" x2="676" y2="280" stroke="${colors.block}" stroke-width="2.5"/>
  ${verdict(270, "BLOCK", "refused", "block")}
  ${label(688, 274, "nothing reaches the API", colors.text, "start", 12)}
  <line x1="335" y1="222" x2="335" y2="246" stroke="${colors.line}" stroke-width="1.25" stroke-dasharray="2 3"/>
  ${label(335, 264, "With Decionis deciding, every outcome", colors.muted, "middle", 12)}
  ${label(335, 282, "leaves a signed Decision Dossier", colors.text, "middle", 12, 600)}
</svg>
`;
}

/** The portrait form: the same story top to bottom, at a phone's width. */
function renderNarrow(colors) {
  const markers = ["line", "allow", "escalate"]
    .map(
      (name) =>
        `<marker id="${name}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="${colors[name]}"/></marker>`,
    )
    .join("\n    ");
  const tall = (x, y, width, height, title, subtitle, { strong = false, titleFont = font } = {}) =>
    [
      `<rect x="${x}" y="${y}" width="${width}" height="${height}" rx="10" fill="${colors.fill}" stroke="${strong ? colors.accent : colors.stroke}" stroke-width="${strong ? 2 : 1.5}"/>`,
      `<text x="${x + width / 2}" y="${y + height / 2 - 3}" text-anchor="middle" font-family="${titleFont}" font-size="16" font-weight="600" fill="${colors.text}">${title}</text>`,
      `<text x="${x + width / 2}" y="${y + height / 2 + 16}" text-anchor="middle" font-family="${font}" font-size="13" fill="${colors.muted}">${subtitle}</text>`,
    ].join("\n  ");
  const down = (y1, y2, words) =>
    [
      arrow(
        [
          [180, y1],
          [180, y2],
        ],
        colors.line,
        "line",
      ),
      label(190, (y1 + y2) / 2 + 4, words, colors.muted, "start", 12),
    ].join("\n  ");
  /** A verdict on the spine: the pill, then its words, one line under the other. */
  const branch = (y, name, color, lines) =>
    [
      `<polyline points="40,${y} 56,${y}" fill="none" stroke="${colors[color]}" stroke-width="1.75"/>`,
      `<rect x="56" y="${y - 11}" width="88" height="22" rx="11" fill="${colors.fill}" stroke="${colors[color]}" stroke-width="1.25"/>`,
      label(100, y + 4, name, colors[color], "middle", 11, 700, mono),
      ...lines.map((line, index) => label(156, y + 4 + index * 18, line, colors.text, "start", 13)),
    ].join("\n  ");
  return `<svg xmlns="http://www.w3.org/2000/svg" width="360" height="560" viewBox="0 0 360 560" role="img" aria-labelledby="title desc">
  <title id="title">How AgentSafe sits between an agent and an API</title>
  <desc id="desc">An agent sends its request to agentsafe proxy instead of the API. The gateway captures the exact action and asks Decionis, which decides under the organization's policy. Allowed: the exact request is forwarded once, on a single-use grant. Escalated: it is held until a verified person approves that exact action, then forwarded once. Blocked: it is refused and nothing reaches the API. With Decionis deciding, every outcome leaves a signed Decision Dossier.</desc>
  <defs>
    ${markers}
  </defs>
  ${tall(20, 10, 320, 56, "Agent", "your agent or workflow")}
  ${down(66, 102, "request")}
  ${tall(20, 106, 320, 60, "agentsafe proxy", "captures the exact action", { strong: true, titleFont: mono })}
  ${down(166, 202, "intent")}
  ${tall(20, 206, 320, 56, "Decionis", "decides under your policy")}
  ${down(262, 296, "decision")}
  <polyline points="180,296 40,296 40,452" fill="none" stroke="${colors.line}" stroke-width="1.75"/>
  ${branch(324, "ALLOW", "allow", ["forwarded once, on a", "single-use grant, to your API"])}
  ${branch(380, "ESCALATE", "escalate", ["held until a verified person", "approves that exact action,", "then forwarded once"])}
  ${branch(452, "BLOCK", "block", ["refused; nothing reaches", "the API"])}
  <line x1="20" y1="500" x2="340" y2="500" stroke="${colors.stroke}" stroke-width="1.25" stroke-dasharray="2 3"/>
  ${label(180, 524, "With Decionis deciding, every outcome", colors.muted, "middle", 13)}
  ${label(180, 544, "leaves a signed Decision Dossier", colors.text, "middle", 13, 600)}
</svg>
`;
}

mkdirSync(out, { recursive: true });
for (const [name, colors] of Object.entries(themes)) {
  writeFileSync(join(out, `${name}.svg`), render(colors));
  writeFileSync(join(out, `${name}-narrow.svg`), renderNarrow(colors));
}

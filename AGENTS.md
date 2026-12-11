# AgentSafe repository

AgentSafe is the execution gateway: an agent sends its action through AgentSafe, Decionis decides **ALLOW**, **ESCALATE** or **BLOCK**, and only an allowed action runs, once, on a single-use grant. AgentSafe decides nothing itself.

## Layout

- `packages/pipeline` (`@decionis/agent-safe-pipeline`): `SafeExecutor`, `ActionRegistry`, intent capture, the Decionis gate and grant verifier.
- `packages/agentsafe` (`@decionis/agentsafe`): the `Gateway`, adapters and the CLI.
- `spec/`: versioned contracts such as `agent-safe.executors.native/1` and `agent-safe.intent/1`.
- `govern/`: `govern init`, which writes a shadow-mode CI workflow and `DECIONIS_POLICY.md`.

## Rules

- Never rename the wire verdicts ALLOW, ESCALATE and BLOCK.
- Commit with a DCO sign-off: `git commit -s`.
- Let the pre-commit hook run the whole gate (`pnpm precommit`); never bypass it.
- Use Node 22.14 or later (`.nvmrc`) and pnpm 9.15.3.
- Push branches only. The Decionis bot opens the pull request.
- Never commit keys, tokens or customer payloads.

## Naming

- The one product is **Decionis**; its modules are **Control**, **Commerce** and **Continuity** (decided 2026-12-11). Write "Decionis" for the product and "the Control module" (or Commerce, or Continuity) inside Decionis copy. Use "Decionis Control" only where a standalone title is needed.
- **Control** decides before AI agents act: ALLOW, ESCALATE or BLOCK, a single-use grant, Presence approval and a signed Decision Dossier. It replaces the retired AWS Marketplace titles "AgentSaaS" and "AgentOps"; use neither as a display name.
- **AgentSafe keeps its name.** Where copy describes its relationship to the hosted service, call it "AgentSafe, the open-source runtime for Decionis Control".
- **Commerce** is "Decionis Commerce (formerly Commerce Gate)". **Continuity** is "Decionis Continuity (formerly Duly)": do not change the Duly hackathon submission, the `decionis/duly` repository, the Duly AWS deployment or duly.decionis.com before 2027-01-22, and rename Duly display surfaces only after that date.
- Keep preserved identifiers unchanged: the npm packages `@decionis/agent-safe-pipeline` and `@decionis/agentsafe`, the `agentsafe` CLI, container images, the Helm chart, the Homebrew formula, AWS product codes and env vars (`AWS_AGENT_PRCODE`, `AWS_MARKETPLACE_PRODUCT_CODES`, `AGENTOPS_*`), `commercegate*` identifiers, registry IDs and stored keys.
- Leave dated records (`CHANGELOG.md`, decision records) as written. `TRADEMARKS.md` lists marks; adding or changing a mark there is a legal decision, not a copy edit.

## Guides for AI assistants

The Decionis guides for policy authoring, AgentSafe implementation and workflow setup are installed with `npx @decionis/mcp context install --client <claude|codex|copilot|kiro|cursor>` from the same source as the Decionis repository. Reinstall to update them; never hand-edit them.

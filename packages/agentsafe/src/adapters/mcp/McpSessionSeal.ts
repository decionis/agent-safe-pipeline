import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";

/** The prefix of a sealed session id, and the version of what it carries. */
const PREFIX = "s1.";
/** The salt every session key is derived under, so it serves this purpose alone. */
const SALT = "agent-safe.mcp-session/1";
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
/** The shortest key file accepted: 32 bytes, as `openssl rand 32` makes. */
export const MIN_SESSION_KEY_BYTES = 32;

/** What an agent session is rebuilt from: its upstream session and the revision that session speaks. */
export interface McpSessionState {
  /** The session the upstream server named on `initialize`; null when it named none. */
  readonly upstreamSession: string | null;
  /** The revision the upstream server negotiated; null when it named none. */
  readonly protocolVersion: string | null;
}

/** A sealed session's state, and when it was opened. */
export interface McpSealedSession extends McpSessionState {
  readonly issuedAt: number;
}

/**
 * Seals an agent session's state into the id the agent names it by, so any
 * process holding the same key can serve the session: the replicas of a
 * hosted gateway, behind a balancer that keeps no affinity (ADR 0013).
 *
 * The id is `s1.` and the base64url of a nonce, the AES-256-GCM ciphertext of
 * the state and its tag. The key is derived from the key file's bytes and
 * the context (the tenant and the MCP server), so an id sealed for one
 * gateway does not open on another, and the context is also the additional
 * data. The agent can neither read nor change what its id carries.
 *
 * Nothing secret is in a session's state: the upstream session id is a
 * handle the upstream server keeps, which works only with the credential
 * the gateway presents or the caller forwards. Ending a session is the
 * upstream server's: an id whose upstream session is gone is answered as the
 * upstream server answers it.
 */
export class McpSessionSeal {
  private constructor(
    private readonly key: Buffer,
    private readonly context: Buffer,
  ) {}

  /** A seal from the key file's bytes and the context it is bound to; refuses a key under 32 bytes. */
  public static fromKey(keyBytes: Buffer, context: string): McpSessionSeal {
    if (keyBytes.length < MIN_SESSION_KEY_BYTES) throw new Error("MCP_SESSION_KEY_TOO_SHORT");
    const contextBytes = Buffer.from(context);
    const key = Buffer.from(hkdfSync("sha256", keyBytes, SALT, contextBytes, 32));
    return new McpSessionSeal(key, contextBytes);
  }

  /** The id an agent names a session by, carrying its state sealed. */
  public seal(session: McpSealedSession): string {
    const nonce = randomBytes(NONCE_BYTES);
    const cipher = createCipheriv("aes-256-gcm", this.key, nonce);
    cipher.setAAD(this.context);
    const plain = Buffer.from(
      JSON.stringify({
        u: session.upstreamSession,
        v: session.protocolVersion,
        t: session.issuedAt,
      }),
    );
    const sealed = Buffer.concat([
      nonce,
      cipher.update(plain),
      cipher.final(),
      cipher.getAuthTag(),
    ]);
    return `${PREFIX}${sealed.toString("base64url")}`;
  }

  /** The state an id carries, when this seal sealed it; null for any other id. */
  public open(id: string): McpSealedSession | null {
    if (!id.startsWith(PREFIX)) return null;
    const sealed = Buffer.from(id.slice(PREFIX.length), "base64url");
    let plain: Buffer;
    try {
      // The tag's length is fixed: GCM would otherwise check a shorter one,
      // which is easier to forge. Anything too short to hold a nonce and a
      // whole tag fails here, or fails its tag.
      // Stryker disable next-line ObjectLiteral: a shorter tag only ever covers an empty state, and forging one needs the key or 2^32 tries; no test can make one.
      const decipher = createDecipheriv("aes-256-gcm", this.key, sealed.subarray(0, NONCE_BYTES), {
        authTagLength: TAG_BYTES,
      });
      decipher.setAAD(this.context);
      decipher.setAuthTag(sealed.subarray(sealed.length - TAG_BYTES));
      plain = Buffer.concat([
        decipher.update(sealed.subarray(NONCE_BYTES, sealed.length - TAG_BYTES)),
        decipher.final(),
      ]);
    } catch {
      return null;
    }
    // Authenticated: only this seal, under this context, wrote what opens.
    const { u, v, t } = JSON.parse(plain.toString("utf8")) as {
      u: string | null;
      v: string | null;
      t: number;
    };
    return { upstreamSession: u, protocolVersion: v, issuedAt: t };
  }
}

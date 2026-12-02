import type { GuardrailAssessment, GuardrailFinding } from "@decionis/agent-safe-pipeline";
import type { GuardrailContent, GuardrailProvider } from "./GuardrailProvider.js";

/**
 * Amazon Bedrock Guardrails, asked through `ApplyGuardrail`: the guardrail
 * runs on the text alone, with no model invoked.
 *
 * The AWS SDK is not a dependency of this package. It is loaded the first
 * time a guardrail is asked, from `@aws-sdk/client-bedrock-runtime` as the
 * operator installed it, and credentials come from the SDK's default chain
 * (the role of the task, pod or instance the gateway runs as). A gateway
 * configured for Bedrock without the SDK answers every check `UNAVAILABLE`,
 * which a policy refuses, rather than starting without its guardrail.
 */

/** The part of `ApplyGuardrailCommandInput` this provider sends. */
export interface ApplyGuardrailInput {
  readonly guardrailIdentifier: string;
  readonly guardrailVersion: string;
  readonly source: "INPUT" | "OUTPUT";
  readonly content: readonly { readonly text: { readonly text: string } }[];
  readonly outputScope: "FULL";
}

interface Detected {
  readonly action?: string;
  readonly detected?: boolean;
}

/** The part of `ApplyGuardrailCommandOutput` this provider reads. */
export interface ApplyGuardrailOutput {
  readonly action?: string;
  readonly assessments?: readonly {
    readonly topicPolicy?: { readonly topics?: readonly Detected[] };
    readonly contentPolicy?: {
      readonly filters?: readonly (Detected & { readonly type?: string })[];
    };
    readonly wordPolicy?: {
      readonly customWords?: readonly Detected[];
      readonly managedWordLists?: readonly Detected[];
    };
    readonly sensitiveInformationPolicy?: {
      readonly piiEntities?: readonly (Detected & { readonly type?: string })[];
      readonly regexes?: readonly Detected[];
    };
    readonly contextualGroundingPolicy?: { readonly filters?: readonly Detected[] };
    readonly automatedReasoningPolicy?: { readonly findings?: readonly unknown[] };
  }[];
}

/** What sends `ApplyGuardrail`; the AWS SDK's client unless a test supplies one. */
export interface BedrockGuardrailClient {
  applyGuardrail(input: ApplyGuardrailInput, signal: AbortSignal): Promise<ApplyGuardrailOutput>;
}

export interface BedrockGuardrailOptions {
  /** The guardrail's identifier or ARN. */
  readonly guardrailId: string;
  /** A published version number, or `DRAFT`. */
  readonly guardrailVersion: string;
  /** The region the guardrail lives in; the SDK's default when absent. */
  readonly region?: string;
  /**
   * The AWS role to assume with a token the platform projects for this
   * process, rather than the SDK's default chain. On Decionis Edge it is the
   * tenant pod's AKS workload-identity token, which the customer's role
   * trusts for that tenant's service account alone; no AWS secret is held.
   */
  readonly webIdentity?: { readonly roleArn: string; readonly tokenFile: string };
  readonly client?: BedrockGuardrailClient;
  /** How the AWS packages are loaded; a dynamic import unless a test supplies one. */
  readonly load?: (name: string) => Promise<unknown>;
}

/** The role session the guardrail's calls appear under in the customer's CloudTrail. */
export const GUARDRAIL_ROLE_SESSION = "decionis-agentsafe-guardrail";

/** A guardrail identifier or ARN, as Bedrock accepts it. */
export const GUARDRAIL_ID = /^[\w:/.-]{1,2048}$/;
/** A published guardrail version, or the working draft. */
export const GUARDRAIL_VERSION = /^(?:DRAFT|[1-9]\d{0,7})$/;

export class BedrockGuardrailProvider implements GuardrailProvider {
  public readonly id = "aws.bedrock";
  public readonly detectorVersion: string;
  private readonly options: BedrockGuardrailOptions;
  private client: Promise<BedrockGuardrailClient> | null;

  public constructor(options: BedrockGuardrailOptions) {
    if (!GUARDRAIL_ID.test(options.guardrailId)) throw new Error("GUARDRAIL_ID_INVALID");
    if (!GUARDRAIL_VERSION.test(options.guardrailVersion)) {
      throw new Error("GUARDRAIL_VERSION_INVALID");
    }
    this.options = options;
    // The configuration that judged, without an ARN's account and region.
    const name = options.guardrailId.split("/").pop() ?? options.guardrailId;
    this.detectorVersion = `${name}:${options.guardrailVersion}`.slice(0, 200);
    this.client = options.client === undefined ? null : Promise.resolve(options.client);
  }

  public async inspect(
    content: GuardrailContent,
    signal: AbortSignal,
  ): Promise<GuardrailAssessment> {
    const client = await this.sdkClient();
    const output = await client.applyGuardrail(
      {
        guardrailIdentifier: this.options.guardrailId,
        guardrailVersion: this.options.guardrailVersion,
        source: content.source,
        content: [{ text: { text: content.text } }],
        // Detections a guardrail in detect mode reports without intervening
        // are findings too; the policy decides what they mean.
        outputScope: "FULL",
      },
      signal,
    );
    return BedrockGuardrailProvider.assessment(output);
  }

  /** Bedrock's assessments in the one vocabulary every provider reports. */
  public static assessment(output: ApplyGuardrailOutput): GuardrailAssessment {
    if (output.action !== "NONE" && output.action !== "GUARDRAIL_INTERVENED") {
      throw new Error("GUARDRAIL_RESPONSE_UNRECOGNIZED");
    }
    const findings = new Set<GuardrailFinding>();
    const piiTypes = new Set<string>();
    for (const assessment of output.assessments ?? []) {
      for (const topic of assessment.topicPolicy?.topics ?? []) {
        if (hit(topic)) findings.add("DENIED_TOPIC");
      }
      for (const filter of assessment.contentPolicy?.filters ?? []) {
        if (hit(filter))
          findings.add(filter.type === "PROMPT_ATTACK" ? "PROMPT_ATTACK" : "HARMFUL_CONTENT");
      }
      for (const word of [
        ...(assessment.wordPolicy?.customWords ?? []),
        ...(assessment.wordPolicy?.managedWordLists ?? []),
      ]) {
        if (hit(word)) findings.add("DENIED_WORD");
      }
      for (const entity of assessment.sensitiveInformationPolicy?.piiEntities ?? []) {
        if (!hit(entity)) continue;
        findings.add("PII");
        if (typeof entity.type === "string") piiTypes.add(entity.type);
      }
      for (const pattern of assessment.sensitiveInformationPolicy?.regexes ?? []) {
        if (hit(pattern)) findings.add("SENSITIVE_PATTERN");
      }
      for (const filter of assessment.contextualGroundingPolicy?.filters ?? []) {
        if (hit(filter)) findings.add("UNGROUNDED");
      }
      if ((assessment.automatedReasoningPolicy?.findings?.length ?? 0) > 0) findings.add("OTHER");
    }
    const intervened = output.action === "GUARDRAIL_INTERVENED";
    // An intervention Bedrock reports without a finding this mapping names is
    // still an intervention: it is recorded as OTHER rather than as a pass.
    if (intervened && findings.size === 0) findings.add("OTHER");
    return {
      outcome: intervened ? "INTERVENED" : "PASSED",
      findings: [...findings],
      piiTypes: [...piiTypes],
    };
  }

  private async sdkClient(): Promise<BedrockGuardrailClient> {
    this.client ??= BedrockGuardrailProvider.loadSdk(this.options).catch((error: unknown) => {
      // Not cached: an SDK installed after a failed load is picked up next time.
      this.client = null;
      throw error;
    });
    return await this.client;
  }

  private static async loadSdk(options: BedrockGuardrailOptions): Promise<BedrockGuardrailClient> {
    // Specifiers the bundler cannot see: the SDK stays the operator's to install.
    const load = options.load ?? (async (name: string) => (await import(name)) as unknown);
    let sdk: {
      BedrockRuntimeClient: new (config: { region?: string; credentials?: unknown }) => {
        send(command: unknown, options: { abortSignal: AbortSignal }): Promise<unknown>;
      };
      ApplyGuardrailCommand: new (input: ApplyGuardrailInput) => unknown;
    };
    try {
      sdk = (await load("@aws-sdk/client-bedrock-runtime")) as typeof sdk;
    } catch {
      throw new Error("GUARDRAIL_SDK_MISSING");
    }
    let credentials: unknown;
    if (options.webIdentity !== undefined) {
      let providers: {
        fromTokenFile: (init: {
          roleArn: string;
          webIdentityTokenFile: string;
          roleSessionName: string;
        }) => unknown;
      };
      try {
        providers = (await load("@aws-sdk/credential-providers")) as typeof providers;
      } catch {
        throw new Error("GUARDRAIL_SDK_MISSING");
      }
      // Refreshed by the SDK as the token file is rotated under it.
      credentials = providers.fromTokenFile({
        roleArn: options.webIdentity.roleArn,
        webIdentityTokenFile: options.webIdentity.tokenFile,
        roleSessionName: GUARDRAIL_ROLE_SESSION,
      });
    }
    const client = new sdk.BedrockRuntimeClient({
      ...(options.region === undefined ? {} : { region: options.region }),
      ...(credentials === undefined ? {} : { credentials }),
    });
    return {
      applyGuardrail: async (input, signal) =>
        (await client.send(new sdk.ApplyGuardrailCommand(input), {
          abortSignal: signal,
        })) as ApplyGuardrailOutput,
    };
  }
}

/** An entry counts when Bedrock says it was detected, or acted on it. */
function hit(entry: Detected): boolean {
  if (entry.detected !== undefined) return entry.detected;
  return entry.action !== undefined && entry.action !== "NONE";
}

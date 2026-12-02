import { z } from "zod";
import { isSupportedCurrency } from "../banking/Currency.js";
import {
  CardActorSchema,
  cardAuthorizationOf,
  CardActionError,
  type CardAuthorizationRequest,
  type CardAuthorizationResult,
} from "../cards/CardPurchase.js";

/** The real-time event Stripe sends to the authorization endpoint and waits on. */
export const STRIPE_AUTHORIZATION_REQUEST = "issuing_authorization.request";
/** The ordinary event that says what became of an authorization, whoever decided it. */
export const STRIPE_AUTHORIZATION_CREATED = "issuing_authorization.created";
/** The ordinary event for a later change: an incremental request decided, a capture, a reversal. */
export const STRIPE_AUTHORIZATION_UPDATED = "issuing_authorization.updated";

export class StripeEventError extends Error {
  public constructor(public readonly code: string) {
    super(code);
    this.name = "StripeEventError";
  }
}

/**
 * The only fields read from a Stripe event. Everything else in the payload, including the
 * cardholder's name, email, phone, billing address and the card's last four digits, is never
 * copied out: the parse below builds a fresh object from these fields and drops the rest.
 */
const EnvelopeSchema = z.object({
  id: z.string().min(1).max(255),
  type: z.string().min(1).max(100),
  livemode: z.boolean(),
  data: z.object({ object: z.unknown() }),
});

const AuthorizationSchema = z.object({
  id: z.string().min(1).max(255),
  object: z.literal("issuing.authorization"),
  livemode: z.boolean(),
  approved: z.boolean(),
  amount: z.number().int().nonnegative(),
  currency: z.string(),
  card: z.union([
    z.string(),
    z.object({
      id: z.string(),
      // Only the two keys below are read from the card's metadata; the rest is never copied.
      metadata: z.record(z.string(), z.string()).nullish(),
    }),
  ]),
  merchant_data: z.object({
    category_code: z.string().nullish(),
    network_id: z.string().nullish(),
  }),
  pending_request: z.object({ amount: z.number().int(), currency: z.string() }).nullish(),
  request_history: z
    .array(
      z.object({
        amount: z.number().int(),
        currency: z.string(),
        approved: z.boolean(),
        reason: z.string().max(100),
      }),
    )
    .nullish(),
});

/** What the bridge keeps of an authorization: references, an amount, a merchant category. */
export interface StripeAuthorizationView {
  readonly eventId: string;
  readonly type: string;
  readonly livemode: boolean;
  readonly authorizationId: string;
  readonly cardId: string;
  /**
   * The card's holder as the company recorded it when issuing the card: Stripe card metadata
   * `decionis_actor_id` and `decionis_actor_type`, exactly as written. Null when neither is set.
   */
  readonly cardActor: { readonly id: string | null; readonly type: string | null } | null;
  readonly approved: boolean;
  /** The amount Stripe approved or declined, in the cardholder's currency (minor units). */
  readonly amount: number;
  readonly currency: string;
  readonly mcc: string | null;
  readonly merchantNetworkId: string | null;
  /** Present only while Stripe waits on the real-time answer. */
  readonly pending: { readonly amount: number; readonly currency: string } | null;
  /**
   * Every request Stripe decided on this authorization, oldest first: the first purchase, then
   * each incremental request. Each `amount` is that request's own amount (Stripe's
   * `pending_request.amount` at the time), not a running total.
   */
  readonly history: readonly StripeRequest[];
  /** The last decision Stripe recorded, and why: `webhook_approved`, `webhook_timeout`, ... */
  readonly lastRequest: StripeRequest | null;
}

export interface StripeRequest {
  readonly amount: number;
  readonly currency: string;
  readonly approved: boolean;
  readonly reason: string;
}

/** The two metadata keys that name a card's holder, and nothing else from the card. */
function cardActorOf(
  card: string | { readonly metadata?: Readonly<Record<string, string>> | null | undefined },
): StripeAuthorizationView["cardActor"] {
  if (typeof card === "string" || card.metadata == null) return null;
  const id = card.metadata.decionis_actor_id ?? null;
  const type = card.metadata.decionis_actor_type ?? null;
  return id === null && type === null ? null : { id, type };
}

/**
 * The hook's `actor`, when the card names its holder. Half a name, or one the hook would refuse,
 * is refused here rather than dropped: deciding a named person's card as the deployment's
 * default actor would quietly lose the limits and the self-approval check that name carries.
 */
function actorOf(view: StripeAuthorizationView): { actor?: { id: string; type: string } } {
  if (view.cardActor === null) return {};
  const { id, type } = view.cardActor;
  if (id === null || type === null) throw new StripeEventError("STRIPE_CARD_ACTOR_INCOMPLETE");
  const parsed = CardActorSchema.safeParse({ id, type });
  if (!parsed.success) throw new StripeEventError("STRIPE_CARD_ACTOR_INVALID");
  return { actor: parsed.data };
}

/** Parses an event already proven to be Stripe's. Anything but an authorization is refused. */
export function stripeAuthorizationOf(body: Buffer): StripeAuthorizationView {
  let json: unknown;
  try {
    json = JSON.parse(body.toString("utf8"));
  } catch {
    throw new StripeEventError("STRIPE_EVENT_INVALID");
  }
  const envelope = EnvelopeSchema.safeParse(json);
  if (!envelope.success) throw new StripeEventError("STRIPE_EVENT_INVALID");
  const parsed = AuthorizationSchema.safeParse(envelope.data.data.object);
  if (!parsed.success) throw new StripeEventError("STRIPE_AUTHORIZATION_INVALID");
  const authorization = parsed.data;
  const history = authorization.request_history ?? [];
  const last = history.length > 0 ? history[history.length - 1]! : null;
  return {
    eventId: envelope.data.id,
    type: envelope.data.type,
    livemode: envelope.data.livemode,
    authorizationId: authorization.id,
    cardId: typeof authorization.card === "string" ? authorization.card : authorization.card.id,
    cardActor: cardActorOf(authorization.card),
    approved: authorization.approved,
    amount: authorization.amount,
    currency: authorization.currency.toUpperCase(),
    mcc: authorization.merchant_data.category_code ?? null,
    merchantNetworkId: authorization.merchant_data.network_id ?? null,
    pending:
      authorization.pending_request == null
        ? null
        : {
            amount: authorization.pending_request.amount,
            currency: authorization.pending_request.currency.toUpperCase(),
          },
    history: history.map((entry) => ({
      amount: entry.amount,
      currency: entry.currency.toUpperCase(),
      approved: entry.approved,
      reason: entry.reason,
    })),
    lastRequest:
      last === null
        ? null
        : {
            amount: last.amount,
            currency: last.currency.toUpperCase(),
            approved: last.approved,
            reason: last.reason,
          },
  };
}

/**
 * The hook's authorization id for one request on a Stripe authorization. The first request is
 * the authorization's own id. Each incremental request is a decision of its own, under a
 * derived id: re-presenting the Stripe id for more money would otherwise be answered from the
 * first request's claim, and an increment the same size as the first would be approved again
 * with no decision at all.
 */
export function requestAuthorizationId(authorizationId: string, index: number): string {
  return index === 0 ? authorizationId : `${authorizationId}.r${String(index)}`;
}

/** What Stripe has approved on the authorization before request `index`, in minor units. */
function approvedBefore(view: StripeAuthorizationView, index: number): number {
  return view.history
    .slice(0, index)
    .reduce((total, entry) => total + (entry.approved ? entry.amount : 0), 0);
}

/**
 * The issuer hook's request for one Stripe request: the card by Stripe's card id (an opaque
 * reference, never a card number), the merchant by its network id, the category by its MCC.
 * `source` picks the request: the pending one while Stripe waits, or entry `index` of the
 * history once Stripe has decided it.
 *
 * The amount asked is what the authorization would hold if this request were approved: what
 * Stripe already approved on it, plus this request. Policy therefore decides an incremental
 * request on the whole hold, so a purchase cannot be split into increments that each clear.
 *
 * A zero amount (an account verification) moves no money and is not a purchase the hook can
 * evaluate; it is refused here, and the bridge's undecided rule answers for it.
 */
export function cardAuthorizationFromStripe(
  view: StripeAuthorizationView,
  source: "pending" | { readonly index: number },
): CardAuthorizationRequest {
  const index = source === "pending" ? view.history.length : source.index;
  const asked = source === "pending" ? view.pending : (view.history[source.index] ?? null);
  if (asked === null) throw new StripeEventError("STRIPE_AMOUNT_MISSING");
  if (asked.amount <= 0) throw new StripeEventError("STRIPE_AMOUNT_ZERO");
  if (!isSupportedCurrency(asked.currency)) {
    throw new StripeEventError("STRIPE_CURRENCY_UNSUPPORTED");
  }
  if (view.merchantNetworkId === null || view.merchantNetworkId.length === 0) {
    throw new StripeEventError("STRIPE_MERCHANT_UNIDENTIFIED");
  }
  const request = {
    authorization_id: requestAuthorizationId(view.authorizationId, index),
    card_token_ref: view.cardId,
    amount_minor: approvedBefore(view, index) + asked.amount,
    currency: asked.currency,
    merchant_id: view.merchantNetworkId,
    ...(view.mcc !== null && /^\d{4}$/.test(view.mcc) ? { mcc: view.mcc } : {}),
    ...actorOf(view),
  };
  try {
    // The hook's own schema, PAN refusal included: the bridge sends nothing it would refuse.
    return cardAuthorizationOf(request);
  } catch (error) {
    if (error instanceof CardActionError) throw new StripeEventError(`STRIPE_${error.code}`);
    throw error;
  }
}

/**
 * What Stripe did with request `index`, as the hook's result route records it: approved, the
 * authorization's whole hold once it was, the same figure the request was decided on.
 */
export function cardResultFromStripe(
  view: StripeAuthorizationView,
  index: number,
): CardAuthorizationResult {
  const entry = view.history[index];
  if (entry === undefined) throw new StripeEventError("STRIPE_REQUEST_MISSING");
  if (!entry.approved) return { status: "DECLINED" };
  const held = approvedBefore(view, index) + entry.amount;
  return held > 0 ? { status: "APPROVED", approved_amount_minor: held } : { status: "APPROVED" };
}

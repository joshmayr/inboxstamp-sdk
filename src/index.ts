import type { ClientExtension } from "@x402/core/client";
import type { Network, PaymentPayload, PaymentRequired } from "@x402/core/types";
import { ExactEvmScheme } from "@x402/evm";
import {
  appendPaymentIdentifierToExtensions,
  generatePaymentId,
  isValidPaymentId,
  PAYMENT_IDENTIFIER,
} from "@x402/extensions/payment-identifier";
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { z } from "zod";

const MAX_RESPONSE_BYTES = 256 * 1024;
const PAYMENT_SESSION_TOKEN_PATTERN = /^[A-Za-z0-9_-]{32,256}$/;
const PAYMENT_SESSION_ID_PATH_PATTERN =
  /^\/v1\/payments\/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\/release$/i;
const PAYMENT_TERMS_PATH_PATTERN =
  /^\/v1\/payments\/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\/terms-acceptance$/i;
const TRANSACTION_PATTERN = /^0x[0-9a-f]{64}$/i;
const PAYMENT_HEADER_MAX_CHARACTERS = 32 * 1024;

const emailSchema = z.string().email().max(320);
const clientSafeCentsSchema = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);

const paymentPreviewSchema = z
  .object({
    quoteId: z.string().uuid(),
    recipientName: z.string(),
    alias: emailSchema,
    sender: emailSchema,
    subject: z.string(),
    preview: z.string(),
    priceUsd: z.number().positive().finite(),
    postedStampCents: clientSafeCentsSchema.positive(),
    inboxStampFeeCents: z.literal(0),
    recipientNetCents: clientSafeCentsSchema.positive(),
    network: z.string(),
    expiresAt: z.string().datetime(),
    status: z.enum([
      "received",
      "trusted_priority",
      "payment_pending",
      "risk_rejected",
      "expired",
      "settling",
      "settled",
      "promoted",
      "notification_queued",
      "notified",
      "notification_failed",
      "opened",
      "refunded",
      "blocked",
    ]),
    paymentEndpoint: z.url(),
    terms: z.object({
      version: z.string(),
      accepted: z.boolean(),
      acceptedAt: z.string().datetime().nullable(),
      acceptanceEndpoint: z.url(),
      disclosure: z.string(),
    }),
  })
  .superRefine((preview, context) => {
    if (preview.recipientNetCents !== preview.postedStampCents) {
      context.addIssue({
        code: "custom",
        path: ["recipientNetCents"],
        message: "Direct P2P settlement must deliver the entire Stamp to the recipient.",
      });
    }
    const priceCents = preview.priceUsd * 100;
    if (
      Math.abs(priceCents - Math.round(priceCents)) > 1e-6 ||
      Math.round(priceCents) !== preview.postedStampCents
    ) {
      context.addIssue({
        code: "custom",
        path: ["priceUsd"],
        message: "Dollar price must equal the Posted Stamp cents.",
      });
    }
  });

export type PaymentPreview = z.infer<typeof paymentPreviewSchema>;

export interface EvmTypedDataSigner {
  address: `0x${string}`;
  signTypedData(message: {
    domain: Record<string, unknown>;
    types: Record<string, unknown>;
    primaryType: string;
    message: Record<string, unknown>;
  }): Promise<`0x${string}`>;
}

export interface InboxStampClientOptions {
  apiOrigin?: string;
  fetch?: typeof globalThis.fetch;
}

export interface InboxStampProtocolDiscovery {
  protocol: "inboxstamp-x402-email";
  version: "1.0";
  specification: string;
  sdk: { npm: "@inboxstamp/sdk"; source: string };
  settlement: {
    model: "direct_p2p";
    platformFeeBps: 0;
    assetStandard: "USDC";
    networks: string[];
  };
  transport: {
    email: "ordinary_smtp";
    challenge: "ordinary_email_autoresponse";
    paymentRequestHeader: "PAYMENT-REQUIRED";
    paymentAuthorizationHeader: "PAYMENT-SIGNATURE";
    paymentReceiptHeader: "PAYMENT-RESPONSE";
    forwardedMessagesRequireNewAuthorization: true;
  };
  endpoints: {
    api: string;
    exchangeChallenge: string;
    paymentPreview: string;
    quoteSigningKeys: string;
  };
}

export interface PaymentSession {
  sessionToken: string;
  expiresAt: string;
}

export interface PaymentTermsAcceptance {
  accepted: true;
  version: string;
  acceptedAt: string;
}

/**
 * A serializable exact retry capability for one signed x402 authorization.
 *
 * The payment signature is a bearer-like secret until its on-chain validity
 * window closes. Encrypt it at rest, never log it, and never send it anywhere
 * except the exact paymentEndpoint.
 */
export interface ExactPaymentAttempt {
  paymentId: string;
  paymentSignature: string;
  paymentEndpoint: string;
}

export interface PriorityPaymentReceipt {
  promoted: true;
  transaction: `0x${string}`;
  paymentIdentifier: string;
  paymentResponse: string;
}

export type InboxStampErrorOutcome = "retryable" | "pending" | "rejected" | "fatal";

export class InboxStampSdkError extends Error {
  readonly code: string;
  readonly status: number;
  readonly outcome: InboxStampErrorOutcome;
  readonly retryAfterSeconds?: number;
  readonly attempt?: ExactPaymentAttempt;

  constructor(options: {
    message: string;
    code: string;
    status: number;
    outcome: InboxStampErrorOutcome;
    retryAfterSeconds?: number;
    attempt?: ExactPaymentAttempt;
  }) {
    super(options.message);
    this.name = "InboxStampSdkError";
    this.code = options.code;
    this.status = options.status;
    this.outcome = options.outcome;
    this.retryAfterSeconds = options.retryAfterSeconds;
    this.attempt = options.attempt;
  }
}

interface ApiEnvelope {
  data?: unknown;
  error?: {
    code?: unknown;
    message?: unknown;
  };
}

function normalizedApiOrigin(value: string): URL {
  const url = new URL(value);
  const localHttp =
    url.protocol === "http:" && (url.hostname === "localhost" || url.hostname === "127.0.0.1");
  if (
    (url.protocol !== "https:" && !localHttp) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    (url.pathname !== "/" && url.pathname !== "")
  ) {
    throw new Error("apiOrigin must be an HTTPS origin without credentials, path, query, or hash.");
  }
  return new URL(url.origin);
}

function safeServerEndpoint(
  value: string,
  apiOrigin: URL,
  pathPattern: RegExp,
  label: string,
): URL {
  let endpoint: URL;
  try {
    endpoint = new URL(value);
  } catch {
    throw new InboxStampSdkError({
      message: `InboxStamp returned an invalid ${label} endpoint.`,
      code: "unsafe_endpoint",
      status: 0,
      outcome: "fatal",
    });
  }
  if (
    endpoint.origin !== apiOrigin.origin ||
    endpoint.username ||
    endpoint.password ||
    endpoint.search ||
    endpoint.hash ||
    !pathPattern.test(endpoint.pathname)
  ) {
    throw new InboxStampSdkError({
      message: `InboxStamp returned an unsafe ${label} endpoint.`,
      code: "unsafe_endpoint",
      status: 0,
      outcome: "fatal",
    });
  }
  return endpoint;
}

async function readBoundedResponseJson(response: Response): Promise<unknown> {
  const declaredLength = Number(response.headers.get("content-length"));
  if (Number.isFinite(declaredLength) && declaredLength > MAX_RESPONSE_BYTES) {
    await response.body?.cancel("response_body_too_large");
    throw new Error("response_body_too_large");
  }
  if (!response.body) return null;

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let bytes = 0;
  let text = "";
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      bytes += chunk.value.byteLength;
      if (bytes > MAX_RESPONSE_BYTES) {
        await reader.cancel("response_body_too_large");
        throw new Error("response_body_too_large");
      }
      text += decoder.decode(chunk.value, { stream: true });
    }
    text += decoder.decode();
  } finally {
    reader.releaseLock();
  }
  try {
    return text ? JSON.parse(text) : null;
  } catch {
    throw new Error("invalid_json_response");
  }
}

function apiError(
  response: Response,
  body: unknown,
  fallbackCode = "request_failed",
): InboxStampSdkError {
  const envelope = body && typeof body === "object" ? (body as ApiEnvelope) : null;
  const code = typeof envelope?.error?.code === "string" ? envelope.error.code : fallbackCode;
  const message =
    typeof envelope?.error?.message === "string"
      ? envelope.error.message
      : `InboxStamp request failed (${response.status}).`;
  return new InboxStampSdkError({
    message,
    code,
    status: response.status,
    outcome:
      response.status === 402 || response.status === 409
        ? "rejected"
        : response.status >= 500 || response.status === 429
          ? "retryable"
          : "fatal",
    retryAfterSeconds: retryAfter(response),
  });
}

function retryAfter(response: Response): number | undefined {
  const value = Number(response.headers.get("retry-after"));
  return Number.isInteger(value) && value >= 0 && value <= 300 ? value : undefined;
}

function paymentIdentifierExtension(paymentId: string): ClientExtension {
  return {
    key: PAYMENT_IDENTIFIER,
    async enrichPaymentPayload(
      paymentPayload: PaymentPayload,
      _paymentRequired: PaymentRequired,
    ): Promise<PaymentPayload> {
      return {
        ...paymentPayload,
        extensions: appendPaymentIdentifierToExtensions(
          { ...(paymentPayload.extensions ?? {}) },
          paymentId,
        ),
      };
    },
  };
}

function exactAttempt(
  paymentId: string,
  paymentEndpoint: URL,
  paymentSignature: string,
): ExactPaymentAttempt {
  assertPaymentIdentifier(paymentId);
  if (
    paymentSignature.length < 16 ||
    paymentSignature.length > PAYMENT_HEADER_MAX_CHARACTERS ||
    !isVisibleAscii(paymentSignature)
  ) {
    throw new InboxStampSdkError({
      message: "The x402 client produced an invalid payment signature.",
      code: "invalid_payment_signature",
      status: 0,
      outcome: "fatal",
    });
  }
  return {
    paymentId,
    paymentSignature,
    paymentEndpoint: paymentEndpoint.href,
  };
}

function isVisibleAscii(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code < 33 || code > 126) return false;
  }
  return true;
}

function assertPaymentIdentifier(paymentId: string): void {
  if (!isValidPaymentId(paymentId)) {
    throw new InboxStampSdkError({
      message: "The x402 payment identifier is invalid.",
      code: "invalid_payment_identifier",
      status: 0,
      outcome: "fatal",
    });
  }
}

function isHttpsEndpointForOrigin(value: unknown, origin: URL): value is string {
  if (typeof value !== "string") return false;
  try {
    const endpoint = new URL(value);
    return (
      endpoint.protocol === "https:" &&
      endpoint.origin === origin.origin &&
      !endpoint.username &&
      !endpoint.password &&
      !endpoint.hash
    );
  } catch {
    return false;
  }
}

function isProtocolDiscovery(value: unknown, origin: URL): value is InboxStampProtocolDiscovery {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Partial<InboxStampProtocolDiscovery>;
  return (
    candidate.protocol === "inboxstamp-x402-email" &&
    candidate.version === "1.0" &&
    typeof candidate.specification === "string" &&
    candidate.sdk?.npm === "@inboxstamp/sdk" &&
    typeof candidate.sdk.source === "string" &&
    candidate.settlement?.model === "direct_p2p" &&
    candidate.settlement.platformFeeBps === 0 &&
    candidate.settlement.assetStandard === "USDC" &&
    Array.isArray(candidate.settlement.networks) &&
    candidate.settlement.networks.length > 0 &&
    candidate.settlement.networks.length <= 8 &&
    candidate.settlement.networks.every(
      (network) => typeof network === "string" && network.length >= 3 && network.length <= 128,
    ) &&
    candidate.transport?.email === "ordinary_smtp" &&
    candidate.transport.challenge === "ordinary_email_autoresponse" &&
    candidate.transport.paymentRequestHeader === "PAYMENT-REQUIRED" &&
    candidate.transport.paymentAuthorizationHeader === "PAYMENT-SIGNATURE" &&
    candidate.transport.paymentReceiptHeader === "PAYMENT-RESPONSE" &&
    candidate.transport.forwardedMessagesRequireNewAuthorization === true &&
    isHttpsEndpointForOrigin(candidate.endpoints?.api, origin) &&
    isHttpsEndpointForOrigin(candidate.endpoints.exchangeChallenge, origin) &&
    isHttpsEndpointForOrigin(candidate.endpoints.paymentPreview, origin) &&
    isHttpsEndpointForOrigin(candidate.endpoints.quoteSigningKeys, origin)
  );
}

export class InboxStampClient {
  readonly apiOrigin: string;
  private readonly apiOriginUrl: URL;
  private readonly fetcher: typeof globalThis.fetch;

  constructor(options: InboxStampClientOptions = {}) {
    this.apiOriginUrl = normalizedApiOrigin(options.apiOrigin ?? "https://api.inboxstamp.com");
    this.apiOrigin = this.apiOriginUrl.origin;
    this.fetcher = options.fetch ?? globalThis.fetch;
  }

  async discover(signal?: AbortSignal): Promise<InboxStampProtocolDiscovery> {
    const { body } = await this.apiRequest("/.well-known/inboxstamp", {
      method: "GET",
      headers: { Accept: "application/json" },
      signal,
    });
    const data =
      body && typeof body === "object" && "data" in body ? (body as { data?: unknown }).data : null;
    if (!isProtocolDiscovery(data, this.apiOriginUrl)) {
      throw new InboxStampSdkError({
        message: "InboxStamp returned an invalid protocol discovery document.",
        code: "invalid_protocol_discovery",
        status: 0,
        outcome: "fatal",
      });
    }
    return data;
  }

  private async apiRequest(
    path: string,
    init: RequestInit,
  ): Promise<{ response: Response; body: unknown }> {
    let response: Response;
    try {
      response = await this.fetcher(new URL(path, this.apiOriginUrl), {
        ...init,
        credentials: "omit",
      });
    } catch {
      throw new InboxStampSdkError({
        message: "InboxStamp could not be reached.",
        code: "network_error",
        status: 0,
        outcome: "retryable",
      });
    }
    let body: unknown;
    try {
      body = await readBoundedResponseJson(response);
    } catch {
      throw new InboxStampSdkError({
        message: "InboxStamp returned an unreadable response.",
        code: "invalid_response",
        status: response.status,
        outcome: "retryable",
      });
    }
    if (!response.ok) throw apiError(response, body);
    return { response, body };
  }

  async exchangeChallenge(challengeToken: string, signal?: AbortSignal): Promise<PaymentSession> {
    if (!PAYMENT_SESSION_TOKEN_PATTERN.test(challengeToken)) {
      throw new InboxStampSdkError({
        message: "The InboxStamp challenge token is invalid.",
        code: "invalid_challenge_token",
        status: 0,
        outcome: "fatal",
      });
    }
    const { body } = await this.apiRequest("/v1/payment-sessions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ challengeToken }),
      signal,
    });
    const data =
      body && typeof body === "object" && "data" in body ? (body as { data?: unknown }).data : null;
    if (
      !data ||
      typeof data !== "object" ||
      !("sessionToken" in data) ||
      typeof data.sessionToken !== "string" ||
      !PAYMENT_SESSION_TOKEN_PATTERN.test(data.sessionToken) ||
      !("expiresAt" in data) ||
      typeof data.expiresAt !== "string" ||
      !Number.isFinite(Date.parse(data.expiresAt))
    ) {
      throw new InboxStampSdkError({
        message: "InboxStamp returned an invalid payment session.",
        code: "invalid_response",
        status: 0,
        outcome: "fatal",
      });
    }
    return {
      sessionToken: data.sessionToken,
      expiresAt: data.expiresAt,
    };
  }

  async preview(sessionToken: string, signal?: AbortSignal): Promise<PaymentPreview> {
    this.assertSessionToken(sessionToken);
    const { body } = await this.apiRequest("/v1/payments/preview", {
      method: "GET",
      headers: { Authorization: `Bearer ${sessionToken}` },
      signal,
    });
    const parsed = paymentPreviewSchema.safeParse(
      body && typeof body === "object" && "data" in body ? (body as { data?: unknown }).data : null,
    );
    if (!parsed.success) {
      throw new InboxStampSdkError({
        message: "InboxStamp returned an invalid payment preview.",
        code: "invalid_response",
        status: 0,
        outcome: "fatal",
      });
    }
    safeServerEndpoint(
      parsed.data.paymentEndpoint,
      this.apiOriginUrl,
      PAYMENT_SESSION_ID_PATH_PATTERN,
      "payment",
    );
    safeServerEndpoint(
      parsed.data.terms.acceptanceEndpoint,
      this.apiOriginUrl,
      PAYMENT_TERMS_PATH_PATTERN,
      "terms",
    );
    return parsed.data;
  }

  async acceptTerms(
    preview: PaymentPreview,
    sessionToken: string,
    signal?: AbortSignal,
  ): Promise<PaymentTermsAcceptance> {
    this.assertSessionToken(sessionToken);
    const endpoint = safeServerEndpoint(
      preview.terms.acceptanceEndpoint,
      this.apiOriginUrl,
      PAYMENT_TERMS_PATH_PATTERN,
      "terms",
    );
    const { body } = await this.apiRequest(endpoint.pathname, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${sessionToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        version: preview.terms.version,
        accepted: true,
      }),
      signal,
    });
    const data =
      body && typeof body === "object" && "data" in body ? (body as { data?: unknown }).data : null;
    if (
      !data ||
      typeof data !== "object" ||
      !("accepted" in data) ||
      data.accepted !== true ||
      !("version" in data) ||
      data.version !== preview.terms.version ||
      !("acceptedAt" in data) ||
      typeof data.acceptedAt !== "string" ||
      !Number.isFinite(Date.parse(data.acceptedAt))
    ) {
      throw new InboxStampSdkError({
        message: "InboxStamp returned invalid sender-terms evidence.",
        code: "invalid_response",
        status: 0,
        outcome: "fatal",
      });
    }
    return {
      accepted: true,
      version: data.version,
      acceptedAt: data.acceptedAt,
    };
  }

  async payForPriority(options: {
    preview: PaymentPreview;
    sessionToken: string;
    signer: EvmTypedDataSigner;
    paymentId?: string;
    signal?: AbortSignal;
  }): Promise<{ receipt: PriorityPaymentReceipt; attempt: ExactPaymentAttempt }> {
    this.assertSessionToken(options.sessionToken);
    const paymentEndpoint = safeServerEndpoint(
      options.preview.paymentEndpoint,
      this.apiOriginUrl,
      PAYMENT_SESSION_ID_PATH_PATTERN,
      "payment",
    );
    const paymentId = options.paymentId ?? generatePaymentId("stamp_");
    assertPaymentIdentifier(paymentId);
    const client = new x402Client()
      .register(options.preview.network as Network, new ExactEvmScheme(options.signer))
      .registerExtension(paymentIdentifierExtension(paymentId));

    let capturedPaymentSignature: string | null = null;
    const recordingFetch: typeof globalThis.fetch = async (input, init) => {
      const headers = new Headers(input instanceof Request ? input.headers : undefined);
      new Headers(init?.headers).forEach((value, key) => {
        headers.set(key, value);
      });
      const signature = headers.get("payment-signature") ?? headers.get("x-payment");
      if (signature) capturedPaymentSignature = signature;
      return this.fetcher(input, { ...init, headers });
    };
    const paymentFetch = wrapFetchWithPayment(recordingFetch, client);

    let response: Response;
    try {
      response = await paymentFetch(paymentEndpoint, {
        method: "GET",
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${options.sessionToken}`,
        },
        credentials: "omit",
        signal: options.signal,
      });
    } catch (error) {
      if (error instanceof InboxStampSdkError) throw error;
      if (capturedPaymentSignature) {
        const attempt = exactAttempt(paymentId, paymentEndpoint, capturedPaymentSignature);
        throw new InboxStampSdkError({
          message: "The signed payment outcome is unknown. Retry only this exact payment attempt.",
          code: "payment_outcome_unknown",
          status: 0,
          outcome: "pending",
          attempt,
        });
      }
      throw new InboxStampSdkError({
        message: "The payment request failed before a signed authorization was submitted.",
        code: "payment_not_submitted",
        status: 0,
        outcome: "retryable",
      });
    }
    if (!capturedPaymentSignature) {
      if (response.status === 429 || response.status >= 500) {
        throw new InboxStampSdkError({
          message: "InboxStamp could not start payment verification.",
          code: "payment_verification_unavailable",
          status: response.status,
          outcome: "retryable",
          retryAfterSeconds: retryAfter(response),
        });
      }
      throw new InboxStampSdkError({
        message: "The x402 client did not produce a payment signature.",
        code: "invalid_payment_signature",
        status: response.status,
        outcome: "fatal",
      });
    }
    const attempt = exactAttempt(paymentId, paymentEndpoint, capturedPaymentSignature);
    return {
      receipt: await this.paymentResponse(response, attempt),
      attempt,
    };
  }

  async retryExactPayment(
    sessionToken: string,
    attempt: ExactPaymentAttempt,
    signal?: AbortSignal,
  ): Promise<PriorityPaymentReceipt> {
    this.assertSessionToken(sessionToken);
    const paymentEndpoint = safeServerEndpoint(
      attempt.paymentEndpoint,
      this.apiOriginUrl,
      PAYMENT_SESSION_ID_PATH_PATTERN,
      "payment",
    );
    const validatedAttempt = exactAttempt(
      attempt.paymentId,
      paymentEndpoint,
      attempt.paymentSignature,
    );
    let response: Response;
    try {
      response = await this.fetcher(paymentEndpoint, {
        method: "GET",
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${sessionToken}`,
          "PAYMENT-SIGNATURE": validatedAttempt.paymentSignature,
        },
        credentials: "omit",
        signal,
      });
    } catch {
      throw new InboxStampSdkError({
        message:
          "The exact payment retry outcome is still unknown. Do not create a new authorization.",
        code: "payment_outcome_unknown",
        status: 0,
        outcome: "pending",
        attempt: validatedAttempt,
      });
    }
    return this.paymentResponse(response, validatedAttempt);
  }

  private async paymentResponse(
    response: Response,
    attempt: ExactPaymentAttempt,
  ): Promise<PriorityPaymentReceipt> {
    let body: unknown;
    try {
      body = await readBoundedResponseJson(response);
    } catch {
      throw new InboxStampSdkError({
        message:
          "The signed payment response was unreadable. Retry only this exact payment attempt.",
        code: "payment_outcome_unknown",
        status: response.status,
        outcome: "pending",
        attempt,
      });
    }
    if (response.status === 202 || response.status === 503) {
      const baseError = apiError(
        response,
        body,
        response.status === 202 ? "settlement_in_progress" : "payment_receipt_unavailable",
      );
      throw new InboxStampSdkError({
        message: baseError.message,
        code: baseError.code,
        status: response.status,
        outcome: "pending",
        retryAfterSeconds: baseError.retryAfterSeconds,
        attempt,
      });
    }
    if (!response.ok) {
      throw apiError(response, body);
    }
    if (response.status !== 200) {
      throw new InboxStampSdkError({
        message:
          "The signed payment returned an unexpected success status. Retry only this exact payment attempt.",
        code: "payment_outcome_unknown",
        status: response.status,
        outcome: "pending",
        attempt,
      });
    }
    const data =
      body && typeof body === "object" && "data" in body ? (body as { data?: unknown }).data : null;
    const paymentResponse =
      response.headers.get("payment-response") ?? response.headers.get("x-payment-response");
    if (
      !data ||
      typeof data !== "object" ||
      !("promoted" in data) ||
      data.promoted !== true ||
      !("transaction" in data) ||
      typeof data.transaction !== "string" ||
      !TRANSACTION_PATTERN.test(data.transaction) ||
      !("paymentIdentifier" in data) ||
      data.paymentIdentifier !== attempt.paymentId ||
      !paymentResponse
    ) {
      throw new InboxStampSdkError({
        message:
          "The signed payment response was incomplete. Retry only this exact payment attempt.",
        code: "payment_outcome_unknown",
        status: response.status,
        outcome: "pending",
        attempt,
      });
    }
    return {
      promoted: true,
      transaction: data.transaction as `0x${string}`,
      paymentIdentifier: data.paymentIdentifier,
      paymentResponse,
    };
  }

  private assertSessionToken(sessionToken: string): void {
    if (!PAYMENT_SESSION_TOKEN_PATTERN.test(sessionToken)) {
      throw new InboxStampSdkError({
        message: "The InboxStamp payment session is invalid.",
        code: "invalid_payment_session",
        status: 0,
        outcome: "fatal",
      });
    }
  }
}

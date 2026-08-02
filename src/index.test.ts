import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  addPaymentSignature: true,
  paymentSignature: "encoded-exact-x402-payment",
}));

vi.mock("@x402/fetch", () => ({
  x402Client: class {
    register() {
      return this;
    }

    registerExtension() {
      return this;
    }
  },
  wrapFetchWithPayment:
    (fetcher: typeof fetch) =>
    (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const headers = new Headers(init?.headers);
      if (mocks.addPaymentSignature) {
        headers.set("PAYMENT-SIGNATURE", mocks.paymentSignature);
      }
      return fetcher(input, { ...init, headers });
    },
}));

vi.mock("@x402/evm", () => ({
  ExactEvmScheme: class {},
}));

import {
  type ExactPaymentAttempt,
  InboxStampClient,
  InboxStampSdkError,
  type PaymentPreview,
} from "./index";

const apiOrigin = "https://api.inboxstamp.example";
const sessionId = "11111111-1111-4111-8111-111111111111";
const sessionToken = "s".repeat(43);

function preview(overrides: Partial<PaymentPreview> = {}): PaymentPreview {
  return {
    quoteId: "7b38dc5d-7eca-42f9-b7bd-62d381ccf4ef",
    recipientName: "Recipient",
    alias: "recipient@inboxstamp.example",
    sender: "sender@example.com",
    subject: "A proposal",
    preview: "A short safe preview.",
    priceUsd: 5,
    postedStampCents: 500,
    inboxStampFeeCents: 0,
    recipientNetCents: 500,
    network: "eip155:84532",
    expiresAt: "2026-08-01T00:00:00.000Z",
    status: "payment_pending",
    paymentEndpoint: `${apiOrigin}/v1/payments/${sessionId}/release`,
    terms: {
      version: "sender-payment-2026-07-29",
      accepted: false,
      acceptedAt: null,
      acceptanceEndpoint: `${apiOrigin}/v1/payments/${sessionId}/terms-acceptance`,
      disclosure: "Payment buys priority placement only.",
    },
    ...overrides,
  };
}

function jsonResponse(body: unknown, status = 200, headers: HeadersInit = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

describe("InboxStamp sender SDK", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    mocks.addPaymentSignature = true;
  });

  it("exchanges a challenge without putting the emailed token in a URL", async () => {
    const fetcher = vi.fn().mockResolvedValue(
      jsonResponse(
        {
          data: {
            sessionToken,
            expiresAt: "2026-07-29T12:15:00.000Z",
          },
        },
        201,
      ),
    );
    const client = new InboxStampClient({ apiOrigin, fetch: fetcher });

    await expect(client.exchangeChallenge("c".repeat(43))).resolves.toEqual({
      sessionToken,
      expiresAt: "2026-07-29T12:15:00.000Z",
    });
    const [request, init] = fetcher.mock.calls[0] ?? [];
    expect(new URL(String(request)).pathname).toBe("/v1/payment-sessions");
    expect(String(init?.body)).toContain(`"challengeToken":"${"c".repeat(43)}"`);
    expect(String(request)).not.toContain("c".repeat(43));
    expect(init?.credentials).toBe("omit");
  });

  it("rejects a cross-origin payment endpoint before a signer is invoked", async () => {
    const fetcher = vi.fn().mockResolvedValue(
      jsonResponse({
        data: preview({
          paymentEndpoint: `https://attacker.example/v1/payments/${sessionId}/release`,
        }),
      }),
    );
    const client = new InboxStampClient({ apiOrigin, fetch: fetcher });

    await expect(client.preview(sessionToken)).rejects.toMatchObject({
      code: "unsafe_endpoint",
      outcome: "fatal",
    });
  });

  it("submits versioned sender terms only to the exact API-origin endpoint", async () => {
    const fetcher = vi.fn().mockResolvedValue(
      jsonResponse({
        data: {
          accepted: true,
          version: "sender-payment-2026-07-29",
          acceptedAt: "2026-07-29T12:00:00.000Z",
        },
      }),
    );
    const client = new InboxStampClient({ apiOrigin, fetch: fetcher });

    await expect(client.acceptTerms(preview(), sessionToken)).resolves.toMatchObject({
      accepted: true,
      version: "sender-payment-2026-07-29",
    });
    const [request, init] = fetcher.mock.calls[0] ?? [];
    expect(new URL(String(request)).pathname).toBe(`/v1/payments/${sessionId}/terms-acceptance`);
    expect(init?.headers).toMatchObject({
      Authorization: `Bearer ${sessionToken}`,
    });
  });

  it("returns a receipt together with the exact signed retry capability", async () => {
    const paymentId = "stamp_agent_attempt_1";
    const fetcher = vi.fn().mockResolvedValue(
      jsonResponse(
        {
          data: {
            promoted: true,
            transaction: `0x${"7a".repeat(32)}`,
            paymentIdentifier: paymentId,
          },
        },
        200,
        { "PAYMENT-RESPONSE": "encoded-settlement-receipt" },
      ),
    );
    const client = new InboxStampClient({ apiOrigin, fetch: fetcher });

    const result = await client.payForPriority({
      preview: preview(),
      sessionToken,
      paymentId,
      signer: {
        address: "0x2222222222222222222222222222222222222222",
        signTypedData: vi.fn(),
      },
    });

    expect(result.receipt).toEqual({
      promoted: true,
      transaction: `0x${"7a".repeat(32)}`,
      paymentIdentifier: paymentId,
      paymentResponse: "encoded-settlement-receipt",
    });
    expect(result.attempt).toEqual({
      paymentId,
      paymentSignature: mocks.paymentSignature,
      paymentEndpoint: `${apiOrigin}/v1/payments/${sessionId}/release`,
    });
  });

  it("preserves the exact signature when the post-signature network outcome is unknown", async () => {
    const fetcher = vi.fn().mockRejectedValue(new Error("connection reset"));
    const client = new InboxStampClient({ apiOrigin, fetch: fetcher });

    let error: unknown;
    try {
      await client.payForPriority({
        preview: preview(),
        sessionToken,
        paymentId: "stamp_agent_attempt_2",
        signer: {
          address: "0x2222222222222222222222222222222222222222",
          signTypedData: vi.fn(),
        },
      });
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(InboxStampSdkError);
    expect(error).toMatchObject({
      code: "payment_outcome_unknown",
      outcome: "pending",
      attempt: {
        paymentId: "stamp_agent_attempt_2",
        paymentSignature: mocks.paymentSignature,
      },
    });
  });

  it("retries only the exact retained signature and honors retry guidance", async () => {
    const attempt: ExactPaymentAttempt = {
      paymentId: "stamp_agent_attempt_3",
      paymentSignature: mocks.paymentSignature,
      paymentEndpoint: `${apiOrigin}/v1/payments/${sessionId}/release`,
    };
    const fetcher = vi.fn().mockResolvedValue(
      jsonResponse(
        {
          error: {
            code: "settlement_in_progress",
            message: "The original Stamp is still being finalized.",
          },
        },
        202,
        { "Retry-After": "5" },
      ),
    );
    const client = new InboxStampClient({ apiOrigin, fetch: fetcher });

    await expect(client.retryExactPayment(sessionToken, attempt)).rejects.toMatchObject({
      code: "settlement_in_progress",
      status: 202,
      outcome: "pending",
      retryAfterSeconds: 5,
      attempt,
    });
    const [, init] = fetcher.mock.calls[0] ?? [];
    expect(new Headers(init?.headers).get("payment-signature")).toBe(mocks.paymentSignature);
  });

  it("does not claim a signed attempt when verification is unavailable before signing", async () => {
    mocks.addPaymentSignature = false;
    const fetcher = vi
      .fn()
      .mockResolvedValue(
        jsonResponse(
          { error: { code: "payment_verification_unavailable", message: "Try again." } },
          503,
          { "Retry-After": "5" },
        ),
      );
    const client = new InboxStampClient({ apiOrigin, fetch: fetcher });

    await expect(
      client.payForPriority({
        preview: preview(),
        sessionToken,
        signer: {
          address: "0x2222222222222222222222222222222222222222",
          signTypedData: vi.fn(),
        },
      }),
    ).rejects.toMatchObject({
      code: "payment_verification_unavailable",
      status: 503,
      outcome: "retryable",
      retryAfterSeconds: 5,
      attempt: undefined,
    });
  });

  it("rejects invalid caller-provided payment identifiers before payment starts", async () => {
    const fetcher = vi.fn();
    const client = new InboxStampClient({ apiOrigin, fetch: fetcher });

    await expect(
      client.payForPriority({
        preview: preview(),
        sessionToken,
        paymentId: "too-short",
        signer: {
          address: "0x2222222222222222222222222222222222222222",
          signTypedData: vi.fn(),
        },
      }),
    ).rejects.toMatchObject({
      code: "invalid_payment_identifier",
      outcome: "fatal",
    });
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("rejects insecure non-local API origins", () => {
    expect(() => new InboxStampClient({ apiOrigin: "http://api.inboxstamp.example" })).toThrow(
      "apiOrigin must be an HTTPS origin",
    );
    expect(
      () =>
        new InboxStampClient({
          apiOrigin: "https://user:pass@api.inboxstamp.example",
        }),
    ).toThrow("apiOrigin must be an HTTPS origin");
  });
});

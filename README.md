# @inboxstamp/sdk

Open, wallet-agnostic TypeScript client for the InboxStamp x402 email protocol.

## Build from source

Until the first npm release is signed and published, use the public source repository:

```sh
git clone https://github.com/joshmayr/inboxstamp-sdk.git
cd inboxstamp-sdk
npm install
npm run build
npm test
```

The generated ESM entry point and declarations are written to `dist/`. Do not
depend on the unpublished `@inboxstamp/sdk` npm name until a signed release is
listed in the npm registry.

Protocol discovery is public and client-independent:

```ts
const inboxstamp = new InboxStampClient({ apiOrigin: "https://api.inboxstamp.com" });
const protocol = await inboxstamp.discover();
```

The discovery document is also available without the SDK at
`GET /.well-known/inboxstamp`. It identifies protocol version 1.0, ordinary
SMTP transport, Base and Solana support, signing keys, exact HTTP header names,
and the direct-P2P settlement invariant (`platformFeeBps: 0`).

The SDK exchanges an emailed challenge for a short-lived bearer, validates the
recipient's posted terms, records versioned sender consent, adds a unique x402
payment identifier, and preserves the exact signed authorization for safe retries.

It never accepts a private key. Provide a signer backed by your wallet, HSM, or
agent custody policy.

The first release includes the audited EVM authorization adapter. Solana-aware
clients can use the same discovery, challenge, preview, consent, exact-retry,
and receipt contracts with an x402 SVM signer; the reference SVM adapter is
tracked separately so applications do not pretend an EVM signer can authorize
a Solana transaction.

```ts
import { InboxStampClient } from "@inboxstamp/sdk";

const inboxstamp = new InboxStampClient();
const session = await inboxstamp.exchangeChallenge(process.env.CHALLENGE_TOKEN!);
const preview = await inboxstamp.preview(session.sessionToken);

// Decide whether the recipient, price, disclosure, network, and message match
// your policy before accepting.
await inboxstamp.acceptTerms(preview, session.sessionToken);

const { receipt, attempt } = await inboxstamp.payForPriority({
  preview,
  sessionToken: session.sessionToken,
  signer,
});
```

If `InboxStampSdkError.outcome === "pending"`, persist `error.attempt` in encrypted
storage and call `retryExactPayment`. Never create a second signature while the
first outcome is unknown.

The `paymentSignature` inside `ExactPaymentAttempt` is a bearer-like transfer
authorization until it expires. Never log it or include it in telemetry.

Forwarded mail does not inherit a Stamp. A payment is bound to the original
authenticated sender, recipient, content commitment, network, asset, amount,
and expiry. A forward is a new delivery and must obtain new recipient terms.

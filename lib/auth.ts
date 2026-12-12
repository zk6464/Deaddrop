// Shared between client and server: constants and wire format for the optional
// password proof. See lib/password.ts for the client side of the protocol and
// lib/auth-server.ts for the verifier.

/** Guesses allowed per protected drop. When they are used up, the drop is destroyed. */
export const MAX_ATTEMPTS = 10;

/** How long a server challenge stays valid. It's requested after the (slow) KDF
 *  has already run, so this only has to cover one round trip. */
export const CHALLENGE_TTL_SECONDS = 120;

/** The exact bytes the recipient signs. Domain-separated and bound to one drop,
 *  so a proof can't be replayed against another drop or another protocol. */
export function claimMessage(dropId: string, challenge: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(`deaddrop/v1/claim\n${dropId}\n${challenge}`);
}

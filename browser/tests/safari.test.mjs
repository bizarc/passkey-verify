// Safari with its virtual authenticator, which completes no ceremony that a relying party may
// accept (Safari 27.2):
//
// - An authenticator that holds discoverable passkeys, or is built in, never answers.
// - A security key answers, and signs with a real ES256 key, but over wrong authenticator data. The
//   RP ID hash is the hash of the empty string, and a sign-in carries a new credential's data.
//
// The client data comes from Safari itself, and passkey-verify checks it first, so that part is
// tested here. The first two scenarios say when Safari can run scenarios.test.mjs instead.

import assert from "node:assert/strict";
import {
  accepted, authenticator, BrowserRefused, check, clientData, create, get, newUser, ORIGIN,
  OTHER_ORIGIN, post, refused, scenario,
} from "./harness.mjs";

// A relying party whose ID is empty, for the hash that the security key sends. No real one is.
const EMPTY = { rpId: "" };
const KEY = { transport: "usb", hasResidentKey: false };
const LOOSE = { uv: "discouraged", residentKey: "discouraged" };

scenario("a passkey registers and signs in",
  { safari: [/NotAllowedError: Operation timed out/, "its authenticator never answers"] },
  async () => {
    await authenticator();
    accepted(await check(await create(newUser())));
    accepted(await check(await get()));
  });

scenario("a security key registers",
  { safari: [/refused: RpIdHash/, "its authenticator sends the hash of an empty RP ID"] },
  async () => {
    await authenticator(KEY);
    accepted(await check(await create(newUser(), LOOSE)));
  });

scenario("the client data of a registration is accepted", {}, async () => {
  await authenticator(KEY);
  const made = await create(newUser(), LOOSE);
  assert.equal(clientData(made).type, "webauthn.create");
  assert.equal(clientData(made).origin, ORIGIN());
  // With the RP ID set aside, the rest of the registration passes: its key and its flags too.
  assert.equal(accepted(await check(made, EMPTY)).credential.algorithm, "Es256");
});

scenario("a registration at another origin, or for another challenge, is refused", {}, async () => {
  await authenticator(KEY);
  const user = newUser();
  refused(await check(await create(user, { ...LOOSE, page: OTHER_ORIGIN() }), EMPTY), "Origin");
  const { challenge } = await post("/begin", { kind: "create", userHandle: user });
  refused(await check(await create(user, { ...LOOSE, challenge }), EMPTY), "Challenge");
});

scenario("a sign-in at another origin, for another challenge or in a frame is refused", {},
  async () => {
    await authenticator(KEY);
    const user = newUser();
    const { credential } = accepted(await check(await create(user, LOOSE), EMPTY));
    const signIn = (where) => get({ user, allow: [credential.id], uv: "discouraged", ...where });
    refused(await check(await signIn({ page: OTHER_ORIGIN() }), EMPTY), "Origin");
    const { challenge } = await post("/begin", { kind: "get", userHandle: user });
    refused(await check(await signIn({ challenge }), EMPTY), "Challenge");

    const framedBy = OTHER_ORIGIN();
    const framed = await signIn({ framedBy });
    assert.equal(clientData(framed).crossOrigin, true);
    assert.equal(clientData(framed).topOrigin, framedBy);
    refused(await check(framed, EMPTY), "CrossOrigin");
    // Where the client data is right, the refusal is the next one: of the authenticator's data.
    const allowed = { ...EMPTY, topOrigins: [framedBy] };
    refused(await check(await signIn({ framedBy }), allowed), "AuthenticatorData");
    refused(await check(await signIn(), EMPTY), "AuthenticatorData");
  });

scenario("Safari registers nothing in a cross-origin frame", {}, async () => {
  await authenticator(KEY);
  await assert.rejects(create(newUser(), { ...LOOSE, framedBy: OTHER_ORIGIN() }), BrowserRefused);
});

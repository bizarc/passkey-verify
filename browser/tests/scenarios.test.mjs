// Real browsers, each with a virtual authenticator, against passkey-verify. What a refusal is
// made from is a real response: the browser or the authenticator is put in the wrong state, and
// no byte of a response is changed on the way.

import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import {
  accepted, APP_ORIGIN, authenticator, BrowserRefused, check, clientData, create, driver, EDDSA,
  ES256, get, newUser, OTHER_ORIGIN, post, refused, registered, RS256, scenario,
} from "./harness.mjs";

const ONLY_ES256 = [/NotAllowedError/, "its virtual authenticator makes ES256 keys only"];

// Registration and sign-in, accepted.

for (const [name, algorithm, cannot] of [
  ["Es256", ES256, {}],
  ["EdDsa", EDDSA, { firefox: ONLY_ES256 }],
  ["Rs256", RS256, { firefox: ONLY_ES256 }],
]) {
  scenario(`${name}: a registration and sign-ins are accepted`, cannot, async () => {
    await authenticator();
    const user = newUser();
    const credential = await registered(user, { algorithm });
    assert.equal(credential.algorithm, name);
    assert.equal(credential.userHandle, user);
    assert.equal(credential.userVerified, true);
    assert.equal(credential.discoverable, true);
    assert.deepEqual(credential.attestation, { kind: "none" });

    const discovered = accepted(await check(await get()));
    assert.equal(discovered.userHandle, user);
    assert.equal(discovered.userVerified, true);
    accepted(await check(await get({ user, allow: [credential.id] })));
  });
}

scenario("an algorithm the relying party does not allow is refused", {}, async () => {
  await authenticator();
  const made = await create(newUser());
  refused(await check(made, { algorithms: [EDDSA, RS256] }), "AlgorithmNotAllowed");
});

// Where the ceremony ran.

scenario("another origin with the same RP ID is refused", {}, async () => {
  await authenticator();
  const user = newUser();
  refused(await check(await create(user, { page: OTHER_ORIGIN() })), "Origin");
  // Named, since the authenticator may hold two for this RP ID now, and Firefox asks which.
  const allow = [(await registered(user)).id];
  refused(await check(await get({ allow, page: OTHER_ORIGIN() })), "Origin");
});

scenario("another RP ID is refused", {}, async () => {
  await authenticator();
  const user = newUser();
  const there = { page: APP_ORIGIN(), rpId: "app.localhost" };
  const policy = { origin: APP_ORIGIN() };
  refused(await check(await create(user, there), policy), "RpIdHash");
  // Registered where it belongs, then signed in to the relying party of another ID.
  const { id } = await registered(user, there, { ...policy, rpId: "app.localhost" });
  refused(await check(await get({ ...there, allow: [id] }), policy), "RpIdHash");
});

scenario("a sign-in in a cross-origin frame is refused, unless its top origin is allowed", {},
  async () => {
    await authenticator();
    await registered(newUser());
    const framedBy = OTHER_ORIGIN();
    const response = await get({ framedBy });
    assert.equal(clientData(response).crossOrigin, true);
    refused(await check(response), "CrossOrigin");
    accepted(await check(await get({ framedBy }), { topOrigins: [framedBy] }));
    refused(await check(await get({ framedBy }), { topOrigins: [APP_ORIGIN()] }), "CrossOrigin");
  });

scenario("a registration in a cross-origin frame is refused, unless its top origin is allowed", {},
  async () => {
    await authenticator();
    const framedBy = OTHER_ORIGIN();
    refused(await check(await create(newUser(), { framedBy })), "CrossOrigin");
    accepted(await check(await create(newUser(), { framedBy }), { topOrigins: [framedBy] }));
  });

// The challenge.

scenario("the answer to another challenge is refused", {}, async () => {
  await authenticator();
  const user = newUser();
  const { challenge } = await post("/begin", { kind: "create", userHandle: user });
  refused(await check(await create(user, { challenge })), "Challenge");
  const allow = [(await registered(user)).id];
  refused(await check(await get({ allow, challenge })), "Challenge");
});

scenario("a response sent twice is refused by the caller", {}, async () => {
  await authenticator();
  await registered(newUser());
  const response = await get();
  accepted(await check(response));
  refused(await check(response), "ChallengeAlreadyUsed", "the caller");
});

// Whose credential it is.

scenario("another user's credential is refused", {}, async () => {
  await authenticator();
  const [one, two] = [newUser(), newUser()];
  const first = await registered(one);
  const second = await registered(two);
  // Two was identified, and One's credential answers: the crate leaves this to its caller.
  refused(await check(await get({ user: two, allow: [first.id] })),
    "AnotherUsersCredential", "the caller");
  // One's response, checked against Two's stored credential.
  refused(await check(await get({ allow: [first.id] }), {}, second.id), "CredentialId");
  // One's credential, stored as Two's: the user handle that the authenticator returns is One's.
  await post("/edit", { id: first.id, userHandle: two });
  refused(await check(await get({ allow: [first.id] })), "UserHandle");
});

scenario("a signature by another key is refused", {}, async () => {
  const device = await authenticator();
  const credential = await registered(newUser());
  const [held] = await device.credentials();
  await device.forget(held.credentialId);
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pkcs8 = privateKey.export({ type: "pkcs8", format: "der" }).toString("base64url");
  await device.add({ ...held, privateKey: pkcs8, signCount: held.signCount + 1 });
  refused(await check(await get({ allow: [credential.id] })), "Signature");
});

scenario("a credential that is not discoverable signs in a user who was named", {}, async () => {
  await authenticator({ transport: "usb", hasResidentKey: false });
  const user = newUser();
  const credential = await registered(user, { residentKey: "discouraged" });
  assert.equal(credential.discoverable, false);
  accepted(await check(await get({ user, allow: [credential.id] })));
});

scenario("without a user handle, a sign-in that has to say who the user is is refused",
  { firefox: [/a user handle came/, "its virtual authenticator always returns the user handle"] },
  async () => {
    await authenticator({ transport: "usb", hasResidentKey: false });
    const { id } = await registered(newUser(), { residentKey: "discouraged" });
    const response = await get({ allow: [id] });
    assert.equal(response.response.response.userHandle ?? null, null, "a user handle came");
    refused(await check(response), "UserHandle");
  });

// User verification and presence.

scenario("without user verification: refused by default, accepted if only preferred", {},
  async () => {
    await authenticator({ hasUserVerification: false, isUserVerified: false });
    const user = newUser();
    const uv = "discouraged";
    const residentKey = "discouraged";
    const preferred = { userVerification: "preferred" };
    refused(await check(await create(user, { uv, residentKey })), "UserNotVerified");
    const credential = await registered(user, { uv, residentKey }, preferred);
    assert.equal(credential.userVerified, false);
    const allow = [credential.id];
    refused(await check(await get({ user, allow, uv })), "UserNotVerified");
    const signedIn = accepted(await check(await get({ user, allow, uv }), preferred));
    assert.equal(signedIn.userVerified, false);
  });

scenario("the browser gives no response where it cannot verify the user", {}, async () => {
  await authenticator({ isUserVerified: false });
  await assert.rejects(create(newUser()), BrowserRefused);
});

const DEVTOOLS = {
  firefox: [/unknown command/, "it has no command to break one flag or the signature"],
  safari: [/unknown command/, "it has no command to break one flag or the signature"],
};

for (const [bit, rule, what] of [
  ["isBadUP", "UserNotPresent", "without user presence"],
  ["isBadUV", "UserNotVerified", "without the verification that was asked for"],
  ["isBogusSignature", "Signature", "with a broken signature"],
]) {
  scenario(`a sign-in ${what} is refused`, DEVTOOLS, async () => {
    const device = await authenticator();
    await registered(newUser());
    await driver.devtools("WebAuthn.setResponseOverrideBits", {
      authenticatorId: device.id,
      [bit]: true,
    });
    refused(await check(await get()), rule);
  });
}

// The signature counter.

scenario("a counter goes up, and one that goes back or stays is refused", {}, async () => {
  const device = await authenticator();
  await registered(newUser());
  const first = accepted(await check(await get())).signCount;
  const [clone] = await device.credentials();
  const last = accepted(await check(await get())).signCount;
  assert.ok(last > first, `the counter went from ${first} to ${last}`);
  // A copy of the authenticator, made before the last sign-in: it gives the same count again.
  const become = async (signCount) => {
    await device.forget(clone.credentialId);
    await device.add({ ...clone, signCount });
  };
  await become(clone.signCount);
  const again = refused(await check(await get()), "CounterNotIncreased");
  assert.match(again.detail, new RegExp(`stored: ${last}, received: ${last} `));
  // An older copy: its count goes back.
  await become(0);
  refused(await check(await get()), "CounterNotIncreased");
  // The one that is ahead still signs in.
  await become(last + 50);
  accepted(await check(await get()));
});

scenario("a count of zero at registration and at sign-in is accepted",
  { chrome: [/a count of 1/, "its virtual authenticator counts from 1"] },
  async () => {
    await authenticator();
    const credential = await registered(newUser());
    assert.equal(credential.signCount, 0, `a count of ${credential.signCount}`);
    assert.equal(accepted(await check(await get())).signCount, 0);
  });

// Backup.

const NO_BACKUP = [/not backup eligible|unknown command/, "its virtual authenticator cannot set the backup flags"];

scenario("the backup flags are recorded, and the state may change", { firefox: NO_BACKUP },
  async () => {
    const device = await authenticator({ defaultBackupEligibility: true, defaultBackupState: false });
    const credential = await registered(newUser());
    assert.equal(credential.backupEligible, true, "not backup eligible");
    assert.equal(credential.backupState, false);
    await device.setBackup(credential.id, true, true);
    assert.equal(accepted(await check(await get())).backupState, true);
  });

scenario("backup eligibility that changed is refused, both ways", { firefox: NO_BACKUP },
  async () => {
    for (const before of [false, true]) {
      const device = await authenticator({ defaultBackupEligibility: before });
      const credential = await registered(newUser());
      await device.setBackup(credential.id, !before, false);
      refused(await check(await get({ allow: [credential.id] })), "BackupEligibilityChanged");
      await device.remove();
    }
  });

scenario("backed up but not backup eligible is refused", { firefox: NO_BACKUP }, async () => {
  const device = await authenticator();
  const credential = await registered(newUser());
  await device.setBackup(credential.id, false, true);
  refused(await check(await get()), "BackupFlags");
});

// Attestation.

const attested = async (format, policy, options) => {
  const made = await create(newUser(), { attestation: "direct", ...options });
  const verdict = await check(made, policy);
  if (verdict.accepted) {
    assert.equal(verdict.attestation, format, `the attestation is ${verdict.attestation}`);
  }
  return verdict;
};

scenario("self-attestation is verified",
  { chrome: [/the attestation is packed/, "its virtual authenticator attests with a certificate"] },
  async () => {
    await authenticator();
    accepted(await attested("self"));
    accepted(await attested("self", { acceptUnverifiedAttestation: false }));
  });

const SELF = [/the attestation is self/, "its virtual authenticator attests with the key itself"];

scenario("a certificate's attestation is reported as unverified, or refused by the policy",
  { firefox: SELF },
  async () => {
    await authenticator({ transport: "usb" });
    accepted(await attested("packed"));
    refused(await attested("packed", { acceptUnverifiedAttestation: false }),
      "AttestationNotVerified");
  });

scenario("a U2F security key registers and signs in, without user verification",
  { firefox: SELF },
  async () => {
    await authenticator({
      protocol: "ctap1/u2f", transport: "usb", hasResidentKey: false, hasUserVerification: false,
    });
    const uv = "discouraged";
    const preferred = { userVerification: "preferred" };
    const { credential } = accepted(
      await attested("fido-u2f", preferred, { residentKey: "discouraged", uv }));
    const allow = [credential.id];
    const user = credential.userHandle;
    refused(await check(await get({ user, allow, uv })), "UserNotVerified");
    accepted(await check(await get({ user, allow, uv }), preferred));
  });

// PRF.

const withPrf = (first) => get({ extensions: { prf: { eval: { first } } } });

scenario("PRF: support is recorded, and the output is stable and stays in the page", {},
  async () => {
    await authenticator({ extensions: ["prf"] });
    const credential = await registered(newUser(), { extensions: { prf: {} } });
    assert.equal(credential.prfEnabled, true);
    const one = await withPrf("AAAA");
    assert.match(one.prf, /^[0-9a-f]{64}$/);
    assert.equal(one.response.clientExtensionResults.prf.results, undefined);
    assert.equal((await withPrf("AAAA")).prf, one.prf);
    assert.notEqual((await withPrf("AAAB")).prf, one.prf);
  });

scenario("PRF: a sign-in that asks for the output is accepted",
  {
    // Firefox's virtual authenticator signs the authenticator data without the extension data, and
    // adds it afterwards, without bit 7 of the flags. No verifier can accept that signature.
    firefox: [/bytes follow what the flags announce/,
      "its virtual authenticator adds the PRF data after it signed, and without its flag"],
  },
  async () => {
    await authenticator({ extensions: ["prf"] });
    await registered(newUser(), { extensions: { prf: {} } });
    accepted(await check(await withPrf("AAAA")));
  });

scenario("PRF: an authenticator without it is recorded as without",
  { firefox: [/prf is on/, "its virtual authenticator always has PRF"] },
  async () => {
    await authenticator();
    const credential = await registered(newUser(), { extensions: { prf: {} } });
    assert.notEqual(credential.prfEnabled, true, "prf is on");
    accepted(await check(await get()));
  });

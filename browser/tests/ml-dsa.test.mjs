// ML-DSA credentials (RFC 9964) from a real browser, against passkey-verify built with its
// feature `ml-dsa`: build the relying party with `cargo build --features ml-dsa` first. The
// browser's virtual authenticator makes the key and signs; no byte is changed on the way.

import assert from "node:assert/strict";
import {
  accepted, authenticator, check, create, ES256, get, newUser, refused, registered, scenario,
} from "./harness.mjs";

const ONLY_ES256 = [/NotAllowedError/, "its virtual authenticator makes ES256 keys only"];
const CANNOT = { firefox: ONLY_ES256 };

const SETS = [
  ["MlDsa44", -48],
  ["MlDsa65", -49],
  ["MlDsa87", -50],
];
const ML_DSA = SETS.map(([, algorithm]) => algorithm);

for (const [name, algorithm] of SETS) {
  scenario(`${name}: a registration and sign-ins are accepted`, CANNOT, async () => {
    await authenticator();
    const user = newUser();
    const credential = await registered(user, { algorithm }, { algorithms: [algorithm] });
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

scenario("an ML-DSA key is refused by a relying party with the defaults", CANNOT, async () => {
  await authenticator();
  for (const algorithm of ML_DSA) {
    refused(await check(await create(newUser(), { algorithm })), "AlgorithmNotAllowed");
  }
});

scenario("an ML-DSA key of a parameter set that is not allowed is refused", CANNOT, async () => {
  await authenticator();
  const made = await create(newUser(), { algorithm: -49 });
  refused(await check(made, { algorithms: [ES256, -48, -50] }), "AlgorithmNotAllowed");
});

scenario("one ML-DSA credential's sign-in is refused for another's", CANNOT, async () => {
  await authenticator();
  const policy = { algorithms: ML_DSA };
  const first = await registered(newUser(), { algorithm: -49 }, policy);
  const second = await registered(newUser(), { algorithm: -49 }, policy);
  refused(await check(await get({ allow: [first.id] }), {}, second.id), "CredentialId");
  accepted(await check(await get({ allow: [first.id] })));
});

scenario("an ES256 key still registers and signs in beside ML-DSA", {}, async () => {
  await authenticator();
  const user = newUser();
  const credential = await registered(user, {}, { algorithms: [ES256, ...ML_DSA] });
  assert.equal(credential.algorithm, "Es256");
  accepted(await check(await get({ user, allow: [credential.id] })));
});

// Runs @simplewebauthn/server on every case of the differential corpus.
//
//   node run.mjs <corpus.jsonl> <results.jsonl>
//
// Each case's policy is set as close to passkey-verify's as SimpleWebAuthn allows; see
// ../README.md, "Policies".

import { readFileSync, writeFileSync } from 'node:fs';
import {
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';

const [corpusPath, outPath] = process.argv.slice(2);
if (!corpusPath || !outPath) {
  console.error('usage: node run.mjs <corpus.jsonl> <results.jsonl>');
  process.exit(2);
}

// SimpleWebAuthn logs some refusals to the console as well; the reasons are recorded below.
console.warn = () => {};
console.log = () => {};

// The algorithms passkey-verify allows: ES256, EdDSA, RS256.
const ALGORITHMS = [-7, -8, -257];

function policy(c) {
  return {
    expectedOrigin: c.origin,
    expectedRPID: c.rp_id,
    // Only set when the relying party allows framing: unset, any cross-origin ceremony that
    // names its topOrigin is refused.
    expectedTopOrigin: c.top_origins.length ? c.top_origins : undefined,
    requireUserVerification: c.user_verification === 'required',
  };
}

function reason(e) {
  return String(e?.message ?? e).split('\n')[0];
}

async function register(c, response, challenge) {
  return verifyRegistrationResponse({
    response,
    expectedChallenge: challenge,
    supportedAlgorithmIDs: ALGORITHMS,
    ...policy(c),
  });
}

async function run(c) {
  if (c.ceremony === 'registration') {
    const r = await register(c, c.response, c.challenge);
    return r.verified ? 'accept' : 'refuse: not verified';
  }
  let info;
  try {
    const r = await register(c, c.registration.response, c.registration.challenge);
    if (!r.verified) return 'refuse: the registration: not verified';
    info = r.registrationInfo;
  } catch (e) {
    return `refuse: the registration: ${reason(e)}`;
  }
  const r = await verifyAuthenticationResponse({
    response: c.response,
    expectedChallenge: c.challenge,
    credential: {
      id: info.credential.id,
      publicKey: info.credential.publicKey,
      counter: c.stored_sign_count,
    },
    ...policy(c),
  });
  return r.verified ? 'accept' : 'refuse: not verified';
}

const lines = readFileSync(corpusPath, 'utf8').split('\n').filter((l) => l);
const out = [];
for (const line of lines) {
  const c = JSON.parse(line);
  let outcome;
  try {
    outcome = await run(c);
  } catch (e) {
    outcome = `refuse: ${reason(e)}`;
  }
  out.push(JSON.stringify({ id: c.id, swa: outcome }));
}
writeFileSync(outPath, out.join('\n') + '\n');
console.error(`${lines.length} cases run by SimpleWebAuthn`);

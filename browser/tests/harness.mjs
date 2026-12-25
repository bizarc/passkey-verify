// What the scenarios stand on: the relying party (../src), one browser, and the list of what
// each browser cannot do.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { appendFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { Driver, BROWSERS } from "./webdriver.mjs";

const SERVER = fileURLToPath(new URL("../target/debug/passkey-verify-browser", import.meta.url));

/** The browser under test: `BROWSER=chrome`, `firefox` or `safari`. */
export const BROWSER = process.env.BROWSER ?? "chrome";
if (!BROWSERS[BROWSER]) throw new Error(`BROWSER is one of ${Object.keys(BROWSERS)}`);

export const b64 = (text) => Buffer.from(text).toString("base64url");
export const ES256 = -7;
export const EDDSA = -8;
export const RS256 = -257;

export let driver;
let server;
let ports;
let authenticators = [];
let users = 0;
const rows = [];

before(async () => {
  server = spawn(SERVER, { stdio: ["ignore", "pipe", "inherit"] });
  const line = await new Promise((resolve, reject) => {
    server.once("error", reject);
    createInterface(server.stdout).once("line", resolve);
  });
  ports = line.split(" ");
  driver = await Driver.start(BROWSER);
  console.log(`browser: ${driver.version}`);
});

after(async () => {
  await driver?.stop().catch(() => {});
  server?.kill();
  if (process.env.GITHUB_STEP_SUMMARY) {
    const table = rows.map((r) => `| ${r.join(" | ")} |`).join("\n");
    appendFileSync(
      process.env.GITHUB_STEP_SUMMARY,
      `### ${driver?.version ?? BROWSER}\n\n| Scenario | Result |\n|---|---|\n${table}\n\n`,
    );
  }
});

/**
 * One scenario. `cannot` names the browsers that cannot run it: `{ firefox: [pattern, reason] }`.
 * The scenario runs there all the same and has to fail with an error that matches the pattern. If
 * it passes, the browser has learned it: the test fails, and the entry is to be taken out.
 */
export function scenario(name, cannot, run) {
  test(name, { timeout: 120_000 }, async (t) => {
    const known = cannot[BROWSER];
    let error;
    try {
      await run();
    } catch (e) {
      error = e;
    } finally {
      for (const a of authenticators) await a.remove().catch(() => {});
      authenticators = [];
      if (driver.hung) {
        // The next scenario gets a browser that works.
        await driver.stop().catch(() => {});
        driver = await Driver.start(BROWSER);
      }
    }
    if (!known) {
      rows.push([name, error ? "**failed**" : "passed"]);
      if (error) throw error;
      return;
    }
    const [pattern, reason] = known;
    const expected = error && pattern.test(String(error.message));
    rows.push([name, expected ? `cannot run: ${reason}` : "**failed**"]);
    assert.ok(error, `${BROWSER} can run this now: take it out of the scenario's list`);
    if (!expected) throw error;
    t.diagnostic(`${BROWSER} cannot run this: ${reason}`);
  });
}

export async function authenticator(options) {
  const made = await driver.authenticator(options);
  authenticators.push(made);
  return made;
}

/** A user no other scenario has, by the handle that the browser is given. */
export const newUser = () => b64(`user-${++users}`);

/** The relying party's own origin, and another with the same RP ID. */
export const ORIGIN = () => `http://localhost:${ports[0]}`;
export const OTHER_ORIGIN = () => `http://localhost:${ports[1]}`;
/** An origin whose RP ID is `app.localhost`. */
export const APP_ORIGIN = () => `http://app.localhost:${ports[0]}`;

export async function post(path, body) {
  const answer = await fetch(`http://127.0.0.1:${ports[0]}${path}`, {
    method: "POST",
    body: JSON.stringify(body),
  });
  const json = await answer.json();
  assert.equal(json.harness, undefined, `the harness refused: ${json.harness}`);
  return json;
}

/** The browser refused the ceremony, so there is no response to check. */
export class BrowserRefused extends Error {
  constructor({ browserRefused, message }) {
    super(`the browser refused: ${browserRefused}: ${message}`);
    this.reason = browserRefused;
  }
}

async function inBrowser(args, { page = ORIGIN(), framedBy } = {}) {
  if (framedBy) {
    // A blank page first: a change of the fragment alone would not load the page again.
    await driver.open("about:blank");
    await driver.open(`${framedBy}/frame#${ports[0]}`);
    await driver.frame(0);
  } else {
    await driver.open(`${page}/`);
  }
  await driver.run("window.start(arguments[0])", args);
  await driver.click("#run");
  const outcome = await driver.command("POST", "/execute/async", {
    script: "const done = arguments[0]; window.outcome.then(done);",
    args: [],
  });
  if (framedBy) await driver.frame(null);
  if (outcome.browserRefused) throw new BrowserRefused(outcome);
  assert.equal(outcome.pageError ?? undefined, undefined);
  return outcome;
}

/** `navigator.credentials.create()` in the browser. Gives the response, not yet checked. */
export function create(user, { algorithm = ES256, uv = "required", residentKey = "required",
  attestation = "none", rpId = "localhost", extensions, challenge, ...where } = {}) {
  return inBrowser({
    kind: "create",
    userHandle: user,
    challenge,
    options: {
      rp: { id: rpId, name: "passkey-verify" },
      user: { id: user, name: "someone", displayName: "Someone" },
      pubKeyCredParams: [{ type: "public-key", alg: algorithm }],
      authenticatorSelection: { residentKey, userVerification: uv },
      attestation,
      timeout: 5000,
      extensions: { credProps: true, ...extensions },
    },
  }, where);
}

/**
 * `navigator.credentials.get()` in the browser. With `user`, the relying party knows who signs
 * in; without, the credential says so.
 */
export function get({ user, allow, uv = "required", rpId = "localhost", extensions, challenge,
  ...where } = {}) {
  return inBrowser({
    kind: "get",
    userHandle: user,
    challenge,
    options: {
      rpId,
      userVerification: uv,
      allowCredentials: allow?.map((id) => ({ type: "public-key", id })),
      timeout: 5000,
      ...(extensions && { extensions }),
    },
  }, where);
}

/** passkey-verify's verdict on a response, under its defaults but for what `policy` changes. */
export function check({ ceremony, response }, policy = {}, against) {
  return post("/finish", {
    ceremony,
    response,
    against,
    policy: { rpId: "localhost", origin: ORIGIN(), ...policy },
  });
}

export function accepted(verdict) {
  assert.equal(verdict.accepted, true, `refused: ${verdict.detail}`);
  return verdict;
}

export function refused(verdict, rule, by = "passkey-verify") {
  assert.deepEqual(
    { accepted: verdict.accepted, by: verdict.by, rule: verdict.rule },
    { accepted: false, by, rule },
    verdict.detail,
  );
  return verdict;
}

export async function registered(user, options, policy) {
  return accepted(await check(await create(user, options), policy)).credential;
}

/** What the browser itself says it did, and what the authenticator signed. */
export function clientData({ response }) {
  return JSON.parse(Buffer.from(response.response.clientDataJSON, "base64url"));
}

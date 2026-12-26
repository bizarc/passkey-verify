# Browser tests

Test plan 7.3. Real browsers, each with a virtual authenticator, register and sign in to a local
relying party that checks every response with passkey-verify. A new release of a browser that
changes what it sends shows up here.

This directory is its own Cargo workspace with its own `Cargo.lock`, like `../fuzz`. It brings in no
crate that passkey-verify does not already use, and no npm package.

## The parts

- `src/`: the relying party. It issues challenges, stores credentials, keeps the duties that
  passkey-verify leaves to its caller, and serves the page that calls
  `navigator.credentials.create()` and `.get()`. It listens on two loopback ports, which gives one
  RP ID two origins. It is for tests only: whoever asks chooses the policy.
- `tests/webdriver.mjs`: a small WebDriver client. It drives chromedriver, geckodriver or
  safaridriver with the virtual authenticator commands of the WebAuthn specification (§11).
- `tests/scenarios.test.mjs`: the scenarios, for Chrome and Firefox.
- `tests/ml-dsa.test.mjs`: ML-DSA keys, for Chrome and Firefox, against the relying party built
  with `cargo build --features ml-dsa`. The other tests run against the build without it.
- `tests/safari.test.mjs`: what Safari can run. Its virtual authenticator completes no ceremony that a
  relying party may accept, so this covers the client data, which Safari itself writes.

A refusal is made from a real response. The browser or its authenticator is put in the wrong state
(another origin, a cloned key with an older count, a user who was not verified), and no byte is
changed on the way.

## How to run it

It needs Node 22, the browser, and its driver on the `PATH`.

```sh
cd browser
cargo build
BROWSER=chrome node --test tests/scenarios.test.mjs
BROWSER=firefox node --test tests/scenarios.test.mjs
BROWSER=safari node --test tests/safari.test.mjs
cargo build --features ml-dsa
BROWSER=chrome node --test tests/ml-dsa.test.mjs
```

Safari needs `sudo safaridriver --enable` once. It lets programs drive the Safari of that machine.

`CHROMEDRIVER`, `GECKODRIVER`, `CHROME_BINARY` and `FIREFOX_BINARY` name programs elsewhere. A browser
takes about 20 seconds. CI runs it on each pull request and weekly, with the browsers that GitHub's
machines have (`.github/workflows/browsers.yml`).

## What a browser cannot run

Virtual authenticators differ. A scenario that is out of a browser's reach names the reason and the
error to expect. It runs there all the same, and has to fail with that error. If it passes one day,
the test fails until the entry is taken out, so the list cannot go stale.

A list of what each browser covers is in [RESULTS.md](../RESULTS.md).

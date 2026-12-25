// A WebDriver client of a few lines, so that the harness brings in no npm package. It speaks to
// chromedriver, geckodriver or safaridriver, with the virtual authenticator commands of the
// WebAuthn specification (§11, "User Agent Automation").

import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { setTimeout as sleep } from "node:timers/promises";

// A command that takes longer has hung, and the browser with it: what follows fails at once. To
// start a browser may take longer, on a busy machine.
const COMMAND_TIMEOUT = 15_000;
const START_TIMEOUT = 60_000;

export class DriverError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`.split("\n")[0]);
    this.code = code;
  }
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

/** How to start each browser: its driver, and the capabilities a session asks for. */
export const BROWSERS = {
  chrome: {
    driver: process.env.CHROMEDRIVER ?? "chromedriver",
    args: (port) => [`--port=${port}`],
    capabilities: () => ({
      browserName: "chrome",
      "goog:chromeOptions": {
        args: ["--headless=new", "--no-first-run", "--disable-gpu"],
        ...(process.env.CHROME_BINARY && { binary: process.env.CHROME_BINARY }),
      },
    }),
  },
  firefox: {
    driver: process.env.GECKODRIVER ?? "geckodriver",
    args: (port, second) => ["--port", `${port}`, "--websocket-port", `${second}`],
    capabilities: () => ({
      browserName: "firefox",
      "moz:firefoxOptions": {
        args: ["-headless"],
        // The virtual authenticator, and neither a USB key nor the passkeys of the machine.
        prefs: {
          "security.webauth.webauthn_enable_softtoken": true,
          "security.webauth.webauthn_enable_usbtoken": false,
          "security.webauthn.enable_macos_passkeys": false,
          // No question to the user about attestation, which nobody is there to answer.
          "security.webauthn.always_allow_direct_attestation": true,
        },
        ...(process.env.FIREFOX_BINARY && { binary: process.env.FIREFOX_BINARY }),
      },
    }),
  },
  safari: {
    driver: process.env.SAFARIDRIVER ?? "safaridriver",
    args: (port) => ["-p", `${port}`],
    capabilities: () => ({ browserName: "safari" }),
  },
};

export class Driver {
  static async start(name) {
    const browser = BROWSERS[name];
    const [port, second] = [await freePort(), await freePort()];
    const driver = new Driver();
    driver.base = `http://127.0.0.1:${port}`;
    driver.process = spawn(browser.driver, browser.args(port, second), {
      stdio: ["ignore", "ignore", "inherit"],
      // A process group of its own, so that a browser that hangs is ended with its driver.
      detached: true,
    });
    const failed = new Promise((_, reject) => {
      driver.process.once("error", reject);
      driver.process.once("exit", (code) => reject(new Error(`${browser.driver} exited: ${code}`)));
    });
    failed.catch(() => {});
    try {
      await Promise.race([driver.ready(), failed]);
      const session = await driver.send("POST", "/session", {
        capabilities: { alwaysMatch: browser.capabilities() },
      });
      driver.session = `/session/${session.sessionId}`;
      const { browserName, browserVersion, platformName } = session.capabilities;
      driver.version = `${browserName} ${browserVersion} on ${platformName}`;
      await driver.command("POST", "/timeouts", { script: 10_000, pageLoad: 10_000 });
    } catch (error) {
      driver.kill();
      throw error;
    }
    return driver;
  }

  async ready() {
    for (let i = 0; i < 100; i++) {
      try {
        await this.send("GET", "/status");
        return;
      } catch {
        await sleep(100);
      }
    }
    throw new Error("the driver did not start");
  }

  async send(method, path, body) {
    if (this.hung) throw new Error(`the browser hung at ${this.hung}`);
    const answer = await fetch(this.base + path, {
      method,
      body: body && JSON.stringify(body),
      headers: body && { "content-type": "application/json" },
      signal: AbortSignal.timeout(path === "/session" ? START_TIMEOUT : COMMAND_TIMEOUT),
    }).catch((error) => {
      if (error.name === "TimeoutError") this.hung = `${method} ${path}`;
      throw error;
    });
    const text = await answer.text();
    let value;
    try {
      ({ value } = JSON.parse(text));
    } catch {
      const code = [404, 405].includes(answer.status) ? "unknown command" : "not JSON";
      throw new DriverError(code, `${answer.status} ${text.slice(0, 200)}`);
    }
    if (!answer.ok) throw new DriverError(value.error, value.message);
    return value;
  }

  command(method, path, body) {
    return this.send(method, this.session + path, body);
  }

  open(url) {
    return this.command("POST", "/url", { url });
  }

  run(script, ...args) {
    return this.command("POST", "/execute/sync", { script, args });
  }

  async click(css) {
    const element = await this.command("POST", "/element", { using: "css selector", value: css });
    await this.command("POST", `/element/${Object.values(element)[0]}/click`, {});
  }

  frame(id) {
    return this.command("POST", "/frame", { id });
  }

  /** Chrome only: a command of the DevTools protocol. */
  devtools(cmd, params) {
    return this.command("POST", "/goog/cdp/execute", { cmd, params });
  }

  async stop() {
    this.hung = undefined;
    try {
      await this.send("DELETE", this.session);
    } finally {
      this.kill();
    }
  }

  kill() {
    try {
      process.kill(-this.process.pid, "SIGKILL");
    } catch {
      // It has ended already.
    }
  }

  async authenticator(options = {}) {
    const id = await this.command("POST", "/webauthn/authenticator", {
      protocol: "ctap2_1",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserConsenting: true,
      isUserVerified: true,
      ...options,
    });
    return new Authenticator(this, id);
  }
}

export class Authenticator {
  constructor(driver, id) {
    this.driver = driver;
    this.id = id;
    this.path = `/webauthn/authenticator/${id}`;
  }

  remove() {
    return this.driver.command("DELETE", this.path);
  }

  credentials() {
    return this.driver.command("GET", `${this.path}/credentials`);
  }

  add(credential) {
    return this.driver.command("POST", `${this.path}/credential`, credential);
  }

  forget(credentialId) {
    return this.driver.command("DELETE", `${this.path}/credentials/${credentialId}`);
  }

  setUserVerified(isUserVerified) {
    return this.driver.command("POST", `${this.path}/uv`, { isUserVerified });
  }

  setBackup(credentialId, backupEligibility, backupState) {
    return this.driver.command("POST", `${this.path}/credentials/${credentialId}/props`, {
      backupEligibility,
      backupState,
    });
  }
}

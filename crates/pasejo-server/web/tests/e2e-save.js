// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Saves a file through js/save.js in a real browser on the console's page,
// so under the page's content security policy, and compares the bytes on
// disk. Chrome is driven over the DevTools protocol.
// crates/pasejo-server/tests/console.rs passes the server, the browser and
// an empty directory in PASEJO_CONSOLE_E2E.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const { url, chrome, directory } = JSON.parse(process.env.PASEJO_CONSOLE_E2E);
const NAME = "pasejo-test.json";
const CONTENT = '{"format":"x", "ratio":1.0, "name":"é"}';

const browser = spawn(chrome, ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${join(directory, "profile")}`, "--no-first-run", "--disable-gpu", "about:blank"], {
  stdio: ["ignore", "ignore", "pipe"],
});

/** The DevTools address Chrome prints once it listens. */
const listening = new Promise((resolve, reject) => {
  let output = "";
  browser.on("error", reject);
  browser.on("exit", (code) => reject(new Error(`the browser ended with ${code}: ${output}`)));
  browser.stderr.on("data", (chunk) => {
    output += chunk;
    const address = /DevTools listening on (ws:\S+)/.exec(output);
    if (address) {
      resolve(address[1]);
    }
  });
});

/** A DevTools connection: `send` answers a command's result, `event` waits for one. */
async function connect(address) {
  const socket = new WebSocket(address);
  await new Promise((resolve, reject) => {
    socket.onopen = resolve;
    socket.onerror = () => reject(new Error("no DevTools connection"));
  });
  const waiting = new Map();
  const watchers = new Set();
  let last = 0;
  socket.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    if (message.id === undefined) {
      watchers.forEach((watcher) => watcher(message));
      return;
    }
    const { resolve, reject } = waiting.get(message.id);
    waiting.delete(message.id);
    message.error ? reject(new Error(message.error.message)) : resolve(message.result);
  };
  return {
    send: (method, params = {}, sessionId = undefined) =>
      new Promise((resolve, reject) => {
        last += 1;
        waiting.set(last, { resolve, reject });
        socket.send(JSON.stringify({ id: last, method, params, sessionId }));
      }),
    event: (matches) =>
      new Promise((resolve) => {
        const watcher = (message) => {
          if (matches(message)) {
            watchers.delete(watcher);
            resolve(message.params);
          }
        };
        watchers.add(watcher);
      }),
  };
}

const timeout = setTimeout(() => {
  process.stderr.write("the browser did not save the file in time\n");
  browser.kill("SIGKILL");
  process.exit(1);
}, 60_000);

try {
  const { send, event } = await connect(await listening);
  await send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: directory, eventsEnabled: true });
  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  await send("Page.enable", {}, sessionId);
  await send("Network.enable", {}, sessionId);
  const answered = event(({ method, params }) => method === "Network.responseReceived" && params.type === "Document");
  const loaded = event(({ method }) => method === "Page.loadEventFired");
  await send("Page.navigate", { url: `${url}/console/` }, sessionId);
  const { response } = await answered;
  const policy = Object.entries(response.headers).find(([name]) => name.toLowerCase() === "content-security-policy");
  assert.match(policy?.[1] ?? "", /default-src 'none'/);
  await loaded;

  const begun = event(({ method }) => method === "Browser.downloadWillBegin");
  const ended = event(({ method, params }) => method === "Browser.downloadProgress" && params.state !== "inProgress");
  const expression = `(async () => {
    const violations = [];
    document.addEventListener("securitypolicyviolation", (event) => violations.push(event.violatedDirective));
    const { saver } = await import("/console/js/save.js");
    const bytes = new TextEncoder().encode(${JSON.stringify(CONTENT)});
    saver(document, URL)(${JSON.stringify(NAME)}, [bytes.subarray(0, 5), bytes.subarray(5)]);
    await new Promise((resolve) => setTimeout(resolve, 200));
    return violations;
  })()`;
  const evaluated = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId);
  assert.equal(evaluated.exceptionDetails, undefined, JSON.stringify(evaluated.exceptionDetails));
  assert.deepEqual(evaluated.result.value, []);
  assert.equal((await begun).suggestedFilename, NAME);
  assert.equal((await ended).state, "completed");
  assert.equal(readFileSync(join(directory, NAME), "utf8"), CONTENT);
  process.stdout.write("saved a file\n");
} finally {
  clearTimeout(timeout);
  browser.removeAllListeners("exit");
  const gone = new Promise((resolve) => browser.once("exit", resolve));
  browser.kill();
  await gone;
}

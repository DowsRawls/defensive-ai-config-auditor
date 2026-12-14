// Run from the repository root with the package installed in the active Python environment.
const { chromium } = require("playwright");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const assert = require("node:assert/strict");
const { once } = require("node:events");
const { createInterface } = require("node:readline");

(async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "config-auditor-"));
  const server = spawn(
    process.env.PYTHON || "python",
    [
      "-B",
      "-m",
      "defensive_ai_config_auditor.dashboard",
      "--port",
      "0",
      "--history",
      path.join(tmp, "history.sqlite"),
    ],
    { windowsHide: true, stdio: ["ignore", "pipe", "inherit"] },
  );
  let browser;
  try {
    const lines = createInterface({ input: server.stdout });
    const [url] = await Promise.race([
      once(lines, "line"),
      once(server, "exit").then(() => {
        throw Error("Dashboard startup failed");
      }),
    ]);
    browser = await chromium.launch();
    const page = await browser.newPage({
      viewport: { width: 1440, height: 990 },
    });
    page.setDefaultTimeout(7500);
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    const shot = async (label) => {
      if (process.env.SHOTS)
        await page.screenshot({
          path: path.join(process.env.SHOTS, label + ".png"),
          fullPage: true,
        });
    };
    await page.goto(url.replace("Dashboard: ", ""));
    const click = (id) => page.locator("#" + id).click();
    const nav = async (section) => {
      await page.locator('a.nav-item[href="#' + section + '"]').click();
      await page.locator("#" + section).waitFor();
    };
    const run = async () => {
      const done = page.waitForResponse((r) => r.url().endsWith("/api/batch"));
      await click("analyze");
      assert.equal((await done).status(), 200);
      await page.waitForFunction(
        () => !document.querySelector("#export").disabled,
      );
    };
    await page.waitForSelector("#empty-sample");
    await click("sample");
    await page.check("#save");
    await run();
    assert.equal(await page.textContent("#total"), "3");
    await page.waitForSelector(".flagged");
    await shot("workspace");
    await nav("lab");
    await click("preview");
    await page.waitForSelector("#previews code");
    await click("score");
    await page.waitForSelector("#metrics table");
    await shot("lab");
    await click("proposal");
    await page.waitForSelector("#patch .plus");
    page.once("dialog", (dialog) => dialog.accept());
    await click("accept");
    await page.waitForSelector("#workspace:not([hidden])");
    assert(
      (await page.inputValue("#configuration")).includes("privileged: false"),
    );
    await click("undo");
    await page.locator(".line-link").first().click();
    await page.locator("#configuration").fill("services: {}");
    assert(await page.isDisabled("#export"));
    await run();
    for (const format of ["JSON", "SARIF", "HTML"]) {
      await page.selectOption("#format", format);
      const event = page.waitForEvent("download");
      await click("export");
      const file = await (await event).path();
      const text = fs.readFileSync(file, "utf8");
      if (format === "HTML") assert(text.startsWith("<!DOCTYPE html>"));
      else
        assert.equal(
          format === "JSON"
            ? JSON.parse(text).report_version
            : JSON.parse(text).version,
          format === "JSON" ? 2 : "2.1.0",
        );
    }
    await page.selectOption("#format", "PDF");
    await click("export");
    assert((await page.pdf()).length > 3000);
    await nav("compare");
    await click("compare-run");
    await page.waitForFunction(() =>
      document
        .querySelector("#comparison")
        .textContent.includes("privileged-container"),
    );
    await page.fill("#left", "old");
    await page.fill("#right", "new");
    await click("show-diff");
    await page.waitForSelector("#diff .plus");
    await nav("history");
    await page.locator("#history-content button").first().click();
    await page.waitForSelector("#workspace:not([hidden])");
    await nav("catalog");
    await page.selectOption("#catalog-domain", "docker");
    const toggle = page.locator('input[aria-label="privileged-container"]');
    await toggle.uncheck();
    await nav("workspace");
    await page.uncheck("#save");
    await page.setInputFiles(
      "#file-input",
      ["a", "b"].map((name) => ({
        name: name + ".yaml",
        mimeType: "text/yaml",
        buffer: Buffer.from("services: {web: {privileged: true}}"),
      })),
    );
    await page.waitForSelector("#tabs button");
    await run();
    assert.equal(await page.textContent("#total"), "4");
    await page.selectOption("#language", "de");
    assert.equal(await page.textContent("#current"), "Konfiguration prüfen");
    await click("theme");
    await page.setViewportSize({ width: 390, height: 844 });
    await shot("mobile");
    for (const key of [
      "workspace",
      "catalog",
      "history",
      "overview",
      "projects",
      "compare",
      "lab",
      "settings",
    ]) {
      await nav(key);
      assert(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth,
        ),
        key + " overflow",
      );
    }
    assert.deepEqual(errors, []);
    console.log("Browser checks passed");
  } finally {
    await browser?.close();
    if (server.exitCode === null) {
      const exited = once(server, "exit");
      server.kill();
      await exited;
    }
    if (
      path.dirname(fs.realpathSync(tmp)) === fs.realpathSync(os.tmpdir()) &&
      path.basename(tmp).startsWith("config-auditor-")
    )
      fs.rmSync(tmp, { recursive: true });
  }
})().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});

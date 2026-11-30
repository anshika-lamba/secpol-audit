import { chromium } from "playwright";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

const htmlUrl = pathToFileURL(resolve("docs/index.html")).href;
const screenshots = "/tmp";

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

async function checkNoPageErrors(page, errors, label) {
  await page.waitForTimeout(350);
  assert(errors.length === 0, label + " page errors: " + errors.join(" | "));
}

const webglBrowser = await chromium.launch({
  headless: true,
  args: ["--enable-webgl", "--ignore-gpu-blocklist", "--use-gl=angle", "--use-angle=swiftshader"],
});
try {
  const page = await webglBrowser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
  const errors = [];
  page.on("pageerror", error => errors.push(String(error)));
  await page.goto(htmlUrl, { waitUntil: "load" });
  await page.waitForFunction(() => typeof window.updateTopologyScene === "function");
  const initial = await page.evaluate(() => {
    const canvas = document.querySelector("#topology-canvas");
    const fallback = canvas?.parentElement?.querySelector(".topology-fallback");
    const gl = canvas?.getContext("webgl");
    return {
      hasCanvas: Boolean(canvas),
      hasFallback: Boolean(fallback),
      hasWebGL: Boolean(gl),
      depthEnabled: Boolean(gl && gl.isEnabled(gl.DEPTH_TEST)),
      canvasVisibility: canvas?.style.visibility,
      fallbackVisibility: fallback?.style.visibility,
    };
  });
  assert(initial.hasCanvas && initial.hasFallback, "WebGL canvas/fallback canvas missing");
  assert(initial.hasWebGL, "Chromium SwiftShader did not provide WebGL");
  assert(initial.depthEnabled, "Depth testing is not enabled in WebGL renderer");
  assert(initial.canvasVisibility === "visible", "WebGL canvas is not visible");
  assert(initial.fallbackVisibility === "hidden", "2D fallback should be hidden while WebGL is active");
  await page.screenshot({ path: screenshots + "/secpol-topology-webgl.png", fullPage: true });

  const canLose = await page.evaluate(() => {
    const canvas = document.querySelector("#topology-canvas");
    const gl = canvas.getContext("webgl");
    const ext = gl.getExtension("WEBGL_lose_context");
    if (!ext) return false;
    window.__topologyLoseContext = ext;
    ext.loseContext();
    return true;
  });
  assert(canLose, "WEBGL_lose_context extension unavailable");
  await page.waitForFunction(() => {
    const canvas = document.querySelector("#topology-canvas");
    const fallback = canvas.parentElement.querySelector(".topology-fallback");
    return canvas.style.visibility === "hidden" && fallback.style.visibility === "visible";
  }, null, { timeout: 5000 });
  await page.evaluate(() => window.__topologyLoseContext.restoreContext());
  await page.waitForFunction(() => {
    const canvas = document.querySelector("#topology-canvas");
    const fallback = canvas.parentElement.querySelector(".topology-fallback");
    return canvas.style.visibility === "visible" && fallback.style.visibility === "hidden";
  }, null, { timeout: 7000 });
  await checkNoPageErrors(page, errors, "WebGL");
  console.log("PASS: WebGL depth, loss fallback, restoration, and no page errors");
} finally {
  await webglBrowser.close();
}

const fallbackBrowser = await chromium.launch({
  headless: true,
  args: ["--disable-webgl", "--disable-3d-apis"],
});
try {
  const page = await fallbackBrowser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
  const errors = [];
  page.on("pageerror", error => errors.push(String(error)));
  await page.goto(htmlUrl, { waitUntil: "load" });
  await page.waitForFunction(() => {
    const canvas = document.querySelector("#topology-canvas");
    const fallback = canvas.parentElement.querySelector(".topology-fallback");
    return canvas.dataset.fallback === "2d" && fallback.style.visibility === "visible";
  }, null, { timeout: 5000 });
  const fallback = await page.evaluate(() => {
    const canvas = document.querySelector("#topology-canvas");
    const overlay = canvas.parentElement.querySelector(".topology-fallback");
    const ctx = overlay.getContext("2d");
    return { hasContext: Boolean(ctx), width: overlay.width, height: overlay.height };
  });
  assert(fallback.hasContext && fallback.width > 0 && fallback.height > 0, "2D fallback context/buffer unavailable");
  await page.screenshot({ path: screenshots + "/secpol-topology-fallback.png", fullPage: true });
  await checkNoPageErrors(page, errors, "2D fallback");
  console.log("PASS: separate 2D fallback renders without WebGL and no page errors");
} finally {
  await fallbackBrowser.close();
}

const workbenchBrowser = await chromium.launch({ headless: true });
try {
  const page = await workbenchBrowser.newPage({ viewport: { width: 1440, height: 1000 } });
  const errors = [];
  page.on("pageerror", error => errors.push(String(error)));
  await page.goto(pathToFileURL(resolve("docs/workbench.html")).href, { waitUntil: "load" });
  // Scenario controls live on the Overview page, not inside Blast Analysis.
  // M3 is the default scenario; inspect it first, then switch to M0 on Overview.
  await page.locator('[data-page="blast"]').click();
  const vulnerable = await page.locator("#shared-analysis-paths").innerText();
  console.log("M3 shared-analysis paths:", JSON.stringify(vulnerable));
  assert(vulnerable.includes("ivi_ui_t") && vulnerable.includes("diag_helper_t") && vulnerable.includes("can_hal_t"),
    "M3 workbench does not render all three nodes of the shared two-hop escalation path");
  assert((await page.locator("#shared-analysis-source").innerText()).includes("STATIC SNAPSHOT"),
    "M3 shared analysis is not labeled as a static snapshot");
  await page.locator('[data-page="overview"]').click();
  await page.locator('#scenario-options [data-scenario="M0_blast_clean"]').click();
  await page.locator('[data-page="blast"]').click();
  const hardened = await page.locator("#shared-analysis-paths").innerText();
  assert(hardened.includes("No static escalation paths"),
    "M0 workbench does not render the clean no-escalation state");
  await checkNoPageErrors(page, errors, "Workbench shared-analysis");
  console.log("PASS: workbench renders M3 two-hop path and M0 clean state across scenario changes");
} finally {
  await workbenchBrowser.close();
}


const blastBrowser = await chromium.launch({ headless: true });
try {
  const page = await blastBrowser.newPage({ viewport: { width: 1440, height: 1000 } });
  const errors = [];
  page.on("pageerror", error => errors.push(String(error)));
  await page.goto(pathToFileURL(resolve("docs/blast-explorer.html")).href, { waitUntil: "load" });
  await page.waitForSelector("#scenario-pills .scenario-pill");
  assert(await page.locator("#scenario-pills .scenario-pill").count() === 2,
    "Blast Explorer must expose M3 and ADAS scenario pairs");
  assert((await page.locator("#kpi-syscalls").innerText()) === "12/12",
    "M3 vulnerable view should show all 12 completed probes");
  assert((await page.locator("#kpi-reachable").innerText()) === "3",
    "M3 vulnerable view should show three reachable types from ivi_ui_t");
  await page.locator("#diff-toggle [data-mode='after']").click();
  assert((await page.locator("#kpi-reachable").innerText()) === "2",
    "M3 remediated view should reduce reachable types to two");
  assert((await page.locator("#kpi-reachable-sub").innerText()).includes("0 privileged sink(s)"),
    "M3 remediated view should have no reachable privileged sinks");
  await page.locator("#scenario-pills .scenario-pill").filter({ hasText: "ADAS" }).click();
  assert((await page.locator("#kpi-syscalls").innerText()) === "16/16",
    "ADAS vulnerable view should show all 16 completed probes");
  assert((await page.locator("#kpi-reachable").innerText()) === "4",
    "ADAS vulnerable view should show four reachable types from ivi_ui_t");
  await page.locator("#diff-toggle [data-mode='after']").click();
  assert((await page.locator("#kpi-reachable").innerText()) === "3",
    "ADAS remediated view should reduce reachable types to three");
  assert((await page.locator("#kpi-reachable-sub").innerText()).includes("0 privileged sink(s)"),
    "ADAS remediated view should have no reachable privileged sinks");
  await checkNoPageErrors(page, errors, "Blast Explorer scenario parity");
  await page.screenshot({ path: screenshots + "/secpol-blast-explorer-adas-fixed.png", fullPage: true });
  console.log("PASS: Blast Explorer switches M3/ADAS vulnerable and remediated evidence views");
} finally {
  await blastBrowser.close();
}


const mobileBlastBrowser = await chromium.launch({ headless: true });
try {
  const page = await mobileBlastBrowser.newPage({
    viewport: { width: 390, height: 844 },
    deviceScaleFactor: 1,
    isMobile: true,
    hasTouch: true,
  });
  const errors = [];
  page.on("pageerror", error => errors.push(String(error)));
  await page.goto(pathToFileURL(resolve("docs/blast-explorer.html")).href, { waitUntil: "load" });
  await page.waitForSelector("#scenario-pills .scenario-pill");

  for (const width of [390, 360]) {
    await page.setViewportSize({ width, height: 844 });
    const layout = await page.evaluate(() => ({
      viewport: window.innerWidth,
      document: document.documentElement.scrollWidth,
      body: document.body.scrollWidth,
      navLinks: [...document.querySelectorAll(".product-nav a")].map(a => {
        const r = a.getBoundingClientRect();
        return { left: r.left, right: r.right, width: r.width };
      }),
      scenarioButtons: [...document.querySelectorAll(".scenario-pill")].map(b => {
        const r = b.getBoundingClientRect();
        return { left: r.left, right: r.right, width: r.width };
      }),
    }));
    assert(layout.document <= layout.viewport && layout.body <= layout.viewport,
      `Blast Explorer has horizontal page overflow at ${width}px: ${JSON.stringify(layout)}`);
    assert(layout.navLinks.every(link => link.width > 0 && link.left >= 0 && link.right <= width + 1),
      `Product navigation escapes the mobile viewport at ${width}px`);
    assert(layout.scenarioButtons.every(button => button.width > 0 && button.left >= 0 && button.right <= width + 1),
      `Scenario controls escape the mobile viewport at ${width}px`);
  }

  assert(await page.locator("#scenario-pills .scenario-pill[aria-pressed='true']").innerText()
    .then(text => text.includes("M3")), "M3 scenario must expose its selected state to assistive technology");
  assert((await page.locator(".legend-bar").innerText()).includes("STATIC_ONLY")
    && (await page.locator(".legend-bar").innerText()).includes("SYSCALL_ONLY_UNOBSERVABLE")
    && (await page.locator(".legend-bar").innerText()).includes("OBSERVED_AND_CORRELATED"),
    "All three evidence states must remain visible in the mobile legend");
  assert((await page.locator("#rec-state").innerText()).length > 0,
    "The mobile evidence receipt must render an explicit evidence state");

  await page.locator("#diff-toggle [data-mode='after']").click();
  assert((await page.locator("#kpi-reachable").innerText()) === "2",
    "Mobile before/after control must switch to the M3 remediated report");
  await page.locator("#scenario-pills .scenario-pill").filter({ hasText: "ADAS" }).click();
  assert((await page.locator("#kpi-syscalls").innerText()) === "16/16",
    "Mobile scenario control must switch to the ADAS capture");
  assert(await page.locator("#scenario-pills .scenario-pill[aria-pressed='true']").innerText()
    .then(text => text.includes("ADAS")), "ADAS scenario selection must update aria-pressed");
  await checkNoPageErrors(page, errors, "Mobile Blast Explorer");
  await page.screenshot({ path: screenshots + "/secpol-blast-explorer-mobile.png", fullPage: true });
  console.log("PASS: Blast Explorer mobile layout at 390px/360px, evidence labels, accessible scenario state, and responsive controls");
} finally {
  await mobileBlastBrowser.close();
}

const [port, dashboardUrl, mode, providerUrl] = process.argv.slice(2);
if (!port || !dashboardUrl || !mode) {
  throw new Error("usage: dashboard_models_browser.mjs PORT URL MODE [PROVIDER_URL]");
}

const targetsUrl = `http://127.0.0.1:${port}/json/list`;
const response = await fetch(targetsUrl);
if (!response.ok) throw new Error(`DevTools target list returned HTTP ${response.status}`);
const targets = await response.json();
const target = targets.find((item) => item.type === "page");
if (!target) throw new Error("Chromium has no page target");

const socket = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((resolve, reject) => {
  socket.addEventListener("open", resolve, {once: true});
  socket.addEventListener("error", reject, {once: true});
});
let nextId = 0;
const pending = new Map();
socket.addEventListener("message", (event) => {
  const message = JSON.parse(event.data);
  if (!message.id) return;
  const request = pending.get(message.id);
  if (!request) return;
  pending.delete(message.id);
  if (message.error) request.reject(new Error(message.error.message));
  else request.resolve(message.result);
});

function command(method, params = {}) {
  const id = ++nextId;
  return new Promise((resolve, reject) => {
    pending.set(id, {resolve, reject});
    socket.send(JSON.stringify({id, method, params}));
  });
}

async function evaluate(expression) {
  const result = await command("Runtime.evaluate", {
    expression,
    awaitPromise: true,
    returnByValue: true,
    userGesture: true,
  });
  if (result.exceptionDetails) {
    throw new Error(result.result.exception?.description || result.exceptionDetails.text);
  }
  return result.result.value;
}

async function waitFor(expression, description) {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    if (await evaluate(expression)) return;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  const state = await evaluate(
    `JSON.stringify({url: location.href, status: document.querySelector('#role-assignment-status')?.textContent, ` +
      `appStatus: document.querySelector('#app-status')?.textContent, ` +
      `providerStatus: document.querySelector('#provider-status-list')?.textContent, ` +
      `providerButtonDisabled: document.querySelector('#provider-status-list button')?.disabled, ` +
      `testProviderType: typeof testProvider, ` +
      `model: document.querySelector('#assignment-model')?.value, ` +
      `models: document.querySelector('#models-json')?.textContent})`,
  );
  throw new Error(`Timed out waiting for ${description}; page state: ${state}`);
}

async function click(selector) {
  const clicked = await evaluate(
    `(() => { const node = document.querySelector(${JSON.stringify(selector)}); ` +
      `if (!node || node.disabled) return false; node.click(); return true; })()`,
  );
  if (!clicked) throw new Error(`Could not click enabled control ${selector}`);
}

async function setValue(selector, value) {
  const updated = await evaluate(
    `(() => { const node = document.querySelector(${JSON.stringify(selector)}); ` +
      `if (!node) return false; node.value = ${JSON.stringify(value)}; ` +
      `node.dispatchEvent(new Event('input', {bubbles:true})); ` +
      `node.dispatchEvent(new Event('change', {bubbles:true})); return true; })()`,
  );
  if (!updated) throw new Error(`Could not set control ${selector}`);
}

async function setChecked(selector, checked) {
  const updated = await evaluate(
    `(() => { const node = document.querySelector(${JSON.stringify(selector)}); ` +
      `if (!node) return false; node.checked = ${JSON.stringify(checked)}; ` +
      `node.dispatchEvent(new Event('change', {bubbles:true})); return true; })()`,
  );
  if (!updated) throw new Error(`Could not set checkbox ${selector}`);
}

async function setFile(selector, name, content) {
  const updated = await evaluate(
    `(() => { const input = document.querySelector(${JSON.stringify(selector)}); ` +
      `if (!input) return false; const transfer = new DataTransfer(); ` +
      `transfer.items.add(new File([${JSON.stringify(content)}], ${JSON.stringify(name)}, ` +
      `{type:'text/plain'})); input.files = transfer.files; ` +
      `input.dispatchEvent(new Event('change', {bubbles:true})); return true; })()`,
  );
  if (!updated) throw new Error(`Could not set file input ${selector}`);
}

await command("Page.enable");
await command("Runtime.enable");
await command("Page.navigate", {url: dashboardUrl});
await waitFor(
  `location.origin === new URL(${JSON.stringify(dashboardUrl)}).origin && ` +
    `location.pathname === '/' && document.readyState === 'complete'`,
  "dashboard page load",
);
if (mode === "setup") {
  await waitFor(
    "!document.querySelector('#setup-wizard').hidden",
    "first-run local setup checklist",
  );
  await click("#setup-run-smoke");
  await waitFor(
    "document.querySelector('#setup-smoke-result').textContent.includes('\"passed\": true')",
    "local setup smoke checks",
  );
  await click("#setup-ack");
  await click("#setup-complete");
  await waitFor(
    "document.querySelector('#setup-wizard').hidden",
    "saved first-run acknowledgement",
  );
} else {
  await waitFor(
    "document.querySelector('#setup-wizard').hidden",
    "previously acknowledged local setup checklist",
  );
}
await click('.nav-btn[data-page="models"]');
await waitFor("document.querySelector('#models').classList.contains('active')", "AI Models page");

if (mode === "setup") {
  if (!providerUrl) throw new Error("setup mode requires a loopback provider URL");
  await setValue("#prov-name", "loopback-fixture");
  await setValue("#prov-kind", "ollama");
  await setValue("#prov-url", providerUrl);
  await click("#add-provider");
  await waitFor(
    "Array.from(document.querySelector('#discover-provider').options).some(o => o.value === 'loopback-fixture')",
    "configured provider in discovery selector",
  );
  await waitFor(
    "document.querySelector('#app-status').textContent.includes('Provider registered.')",
    "provider setup refresh completion",
  );

  await waitFor(
    "document.querySelector('#provider-status-list').textContent.includes('Configured; connection not tested')",
    "provider health labeled as untested",
  );
  await click("#provider-status-list button");
  await waitFor(
    "document.querySelector('#provider-status-list').textContent.includes('reachable')",
    "loopback provider connection check",
  );

  await click("#discover-models");
  await waitFor(
    "document.querySelectorAll('#discovered-model-details tbody tr').length === 2",
    "discovered model capability rows",
  );
  const discovered = await evaluate(
    `Array.from(document.querySelectorAll('#discovered-model-details tbody tr')).map(row => ` +
      `Array.from(row.cells).map(cell => cell.textContent))`,
  );
  const large = discovered.find((row) => row[1] === "fixture-model:7b");
  const small = discovered.find((row) => row[1] === "small-context:3b");
  if (!large || large[2] !== "16,384" || large[3] !== "completion, tools, json" ||
      large[4] !== "Yes" || large[5] !== "Yes") {
    throw new Error(`large-model capabilities were not displayed correctly: ${JSON.stringify(large)}`);
  }
  if (!small || small[2] !== "2,048") {
    throw new Error(`small-model context window was not displayed: ${JSON.stringify(small)}`);
  }

  await setValue("#custom-provider", "loopback-fixture");
  await setValue("#custom-model-id", "operator-model-q4");
  await setValue("#custom-context", "8192");
  await click("#register-custom-model");
  await waitFor(
    "Array.from(document.querySelector('#assignment-model').options).some(o => o.value === 'loopback-fixture:operator-model-q4')",
    "registered custom local model",
  );
  await waitFor(
    "document.querySelector('#custom-model-status').textContent.includes('compatibility was not probed')",
    "custom model compatibility disclosure",
  );
  const customModel = await evaluate(
    `JSON.parse(document.querySelector('#models-json').textContent).models.find(m => m.model_id === 'operator-model-q4')`,
  );
  if (!customModel?.custom || customModel.estimated_vram_mb !== null ||
      customModel.quantization !== null || customModel.context_window !== 8192) {
    throw new Error(`custom model metadata was not kept explicit: ${JSON.stringify(customModel)}`);
  }
  const customStatus = await evaluate(
    `document.querySelector('#custom-model-status').textContent`,
  );
  if (!customStatus.includes('compatibility was not probed')) {
    throw new Error("custom model registration implied provider compatibility");
  }

  await setValue("#eng-name", "browser-fixture-engagement");
  await setValue("#eng-targets", "127.0.0.1");
  await click("#create-engagement");
  await waitFor(
    "document.querySelector('#current-engagement').selectedOptions[0]?.textContent.includes('browser-fixture-engagement')",
    "selected local test engagement",
  );
  await click('.nav-btn[data-page="activity"]');
  await waitFor(
    "document.querySelector('#activity-json').textContent.includes('create_engagement')",
    "persisted local activity audit",
  );

  await click('.nav-btn[data-page="knowledge"]');
  await waitFor(
    "document.querySelector('#knowledge').classList.contains('active')",
    "Knowledge Base dashboard page",
  );
  const knowledgeControls = await evaluate(
    `({source: Boolean(document.querySelector('#kb-analyze-source')), ` +
      `cvss: Boolean(document.querySelector('#kb-score-cvss')), ` +
      `catalogue: Boolean(document.querySelector('#kb-catalogue')), ` +
      `import: Boolean(document.querySelector('#kb-import'))})`,
  );
  if (!knowledgeControls.source || !knowledgeControls.cvss ||
      !knowledgeControls.catalogue || !knowledgeControls.import) {
    throw new Error(`Knowledge Base controls are missing: ${JSON.stringify(knowledgeControls)}`);
  }
  const reportControls = await evaluate(
    `({reportPreview: Boolean(document.querySelector('#research-report-preview-button')), ` +
      `reportImport: Boolean(document.querySelector('#research-report-import')), ` +
      `authority: Boolean(document.querySelector('#research-report-authorized')), ` +
      `identifierReview: Boolean(document.querySelector('#research-report-identifiers')), ` +
      `licenceReference: Boolean(document.querySelector('#kb-licence-url'))})`,
  );
  if (!reportControls.reportPreview || !reportControls.reportImport || !reportControls.authority ||
      !reportControls.identifierReview || !reportControls.licenceReference) {
    throw new Error(`Defensive report controls are missing: ${JSON.stringify(reportControls)}`);
  }

  await setValue("#kb-dataset", "browser-guides");
  await setValue("#kb-licence", "synthetic fixture");
  await setValue("#kb-provenance-note", "Generated locally for browser verification.");
  await setFile(
    "#kb-file",
    "guide.txt",
    "Use safe defaults and least privilege. <script>window.__kbSourceXss = true;</script>",
  );
  await click("#kb-import");
  await waitFor(
    "document.querySelector('#kb-import-result').textContent.includes('\"licence_reviewed\": false')",
    "manual document import with unverified licence status",
  );
  await waitFor(
    "document.querySelector('#kb-datasets').textContent.includes('browser-guides')",
    "imported dataset in the knowledge dashboard",
  );
  await setValue("#kb-query", "safe defaults least privilege");
  await click("#kb-search");
  await waitFor(
    "document.querySelector('#kb-results .kb-source pre')?.textContent.includes('Use safe defaults') && " +
      "document.querySelector('#kb-results script') === null",
    "visible source passage rendered as text rather than active HTML",
  );

  await setValue("#research-report-tool", "holehe");
  await setValue("#research-report-dataset", "browser-report");
  await setValue("#research-report-licence", "unverified");
  await setFile(
    "#research-report-file",
    "report.txt",
    "Synthetic contact analyst@example.test; no account lookup was performed.",
  );
  await click("#research-report-authorized");
  await click("#research-report-preview-button");
  await waitFor(
    "document.querySelector('#research-report-preview').textContent.includes('[REDACTED_EMAIL]') && " +
      "document.querySelector('#research-report-result').textContent.includes('\"persisted\": false')",
    "non-persistent sanitized report preview",
  );
  await click("#research-report-identifiers");
  await click("#research-report-import");
  await waitFor(
    "document.querySelector('#research-report-result').textContent.includes('\"redacted_email_patterns\": 1') && " +
      "document.querySelector('#research-report-result').textContent.includes('\"unredacted_report_persisted\": false')",
    "sanitized manual report import",
  );

  await click("#kb-evaluate-retrieval");
  await waitFor(
    "document.querySelector('#kb-analysis').textContent.includes('\"top1_accuracy\": 1')",
    "synthetic keyword retrieval evaluation",
  );

  await setValue("#kb-dataset", "browser-reviewed-guides");
  await setValue("#kb-licence", "synthetic browser fixture licence");
  await setValue("#kb-source", "https://publisher.example.test/security-guide");
  await setValue("#kb-licence-url", "https://publisher.example.test/licence");
  await setValue("#kb-provenance-note", "Synthetic browser fixture; no external text.");
  await setChecked("#kb-licence-reviewed", true);
  await setFile(
    "#kb-file",
    "account-protection.md",
    "Multi-factor authentication and sign-in rate limits help prevent credential stuffing.",
  );
  await click("#kb-import");
  await waitFor(
    "document.querySelector('#kb-import-result').textContent.includes('\"licence_reviewed\": true')",
    "operator-reviewed local reference import",
  );
  const localQuestions = JSON.stringify({
    dataset_names: ["browser-reviewed-guides"],
    questions: [{
      question: "What reduces credential stuffing?",
      relevant_documents: [{
        dataset: "browser-reviewed-guides",
        document: "account-protection.md",
      }],
    }],
  });
  await setFile("#kb-retrieval-manifest", "questions.json", localQuestions);
  await click("#kb-evaluate-local-retrieval");
  await waitFor(
    "document.querySelector('#kb-analysis').textContent.includes('\"top1_accuracy\": 1') && " +
      "document.querySelector('#kb-analysis').textContent.includes('\"provenance_status\": \"operator-reviewed\"')",
    "scoped local retrieval evaluation report",
  );
  await click("#kb-evaluate-local-thresholds");
  await waitFor(
    "document.querySelector('#kb-analysis').textContent.includes('Keyword relevance filter tradeoffs') && " +
      "document.querySelector('#kb-analysis').textContent.includes('Filter on') && " +
      "document.querySelector('#kb-analysis').textContent.includes('Filter off')",
    "side-by-side keyword threshold comparison",
  );

  await click('.nav-btn[data-page="agents"]');
  await waitFor(
    "document.querySelector('#capability-rows').textContent.includes('sqlmap') && " +
      "document.querySelector('#capability-rows').textContent.includes('CrossLinked')",
    "pinned source inventory",
  );
  const capabilityRowCount = await evaluate(
    "document.querySelectorAll('#capability-rows tr').length",
  );
  if (capabilityRowCount !== 16) {
    throw new Error(`Expected 16 capability records, received ${capabilityRowCount}`);
  }

  await click('.nav-btn[data-page="assets"]');
  await setFile("#artifact-file", "smoke.txt", "No executable instructions; static metadata only.");
  await click("#inspect-artifact");
  await waitFor(
    "document.querySelector('#artifact-result').textContent.includes('\"executed\": false') && " +
      "document.querySelector('#artifact-result').textContent.includes('\"persisted\": false')",
    "static artifact metadata review without persistence",
  );

  await setValue(
    '#kb-cvss-vector',
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  );
  await click('#kb-score-cvss');
  await waitFor(
    "document.querySelector('#kb-cvss-result').textContent.includes('9.8')",
    "CVSS score rendered in Knowledge Base",
  );
  const knowledgeScore = JSON.parse(
    await evaluate("document.querySelector('#kb-cvss-result').textContent"),
  );
  if (knowledgeScore.base_score !== 9.8 || knowledgeScore.base_severity !== 'Critical') {
    throw new Error(`Knowledge Base CVSS result was incorrect: ${JSON.stringify(knowledgeScore)}`);
  }

  await setValue("#assignment-role", "defensive_security");
  await setValue("#assignment-model", "loopback-fixture:fixture-model:7b");
  let limits = await evaluate(
    `({maximum: document.querySelector('#assignment-context').max, ` +
      `value: document.querySelector('#assignment-context').value})`,
  );
  if (limits.maximum !== "8192" || limits.value !== "4096") {
    throw new Error(`large-model role limits were incorrect: ${JSON.stringify(limits)}`);
  }
  await setValue("#assignment-context", "8192");
  await click("#assign-model");
  await waitFor(
    "document.querySelector('#role-assignment-status').textContent.includes('Saved assignment: loopback-fixture:fixture-model:7b')",
    "saved large-model role assignment",
  );

  await setValue("#assignment-model", "loopback-fixture:small-context:3b");
  limits = await evaluate(
    `({maximum: document.querySelector('#assignment-context').max, ` +
      `value: document.querySelector('#assignment-context').value})`,
  );
  if (limits.maximum !== "2048" || limits.value !== "2048") {
    throw new Error(`context was not clamped to the small model: ${JSON.stringify(limits)}`);
  }
  await click("#assign-model");
  await waitFor(
    "document.querySelector('#role-assignment-status').textContent.includes('Saved assignment: loopback-fixture:small-context:3b')",
    "saved small-model role assignment",
  );
  console.log(JSON.stringify({
    assignment: "loopback-fixture:small-context:3b",
    customModel: customModel.model_id,
    engagement: "browser-fixture-engagement",
    knowledge: {
      controls: knowledgeControls,
      reportControls,
      cvss_score: knowledgeScore.base_score,
      manual_import: true,
      report_import: true,
      retrieval_eval: true,
      capability_rows: capabilityRowCount,
      static_artifact_review: true,
    },
    limits,
  }));
} else if (mode === "restart-check") {
  if (!providerUrl) throw new Error("restart-check mode requires the loopback provider URL");
  await waitFor(
    "document.querySelector('#role-assignment-status').textContent.includes('Warning: saved model loopback-fixture:small-context:3b')",
    "saved-model warning after dashboard restart",
  );
  const warning = await evaluate(
    `({message: document.querySelector('#role-assignment-status').textContent, ` +
      `replacementButton: document.querySelector('#assign-model').textContent})`,
  );
  if (warning.replacementButton !== "Replace missing assignment") {
    throw new Error(`restart did not offer a model replacement: ${JSON.stringify(warning)}`);
  }
  await click("#discover-models");
  await waitFor(
    "Array.from(document.querySelector('#assignment-model').options).some(o => o.value === 'loopback-fixture:small-context:3b')",
    "rediscovered saved model after dashboard restart",
  );
  await waitFor(
    "document.querySelector('#role-assignment-status').textContent.includes('Saved assignment: loopback-fixture:small-context:3b')",
    "saved role indicator after rediscovery",
  );
  const state = await evaluate(
    `({assignment: document.querySelector('#assignment-model').value, ` +
      `context: document.querySelector('#assignment-context').value, ` +
      `maximum: document.querySelector('#assignment-context').max, ` +
      `status: document.querySelector('#role-assignment-status').textContent})`,
  );
  console.log(JSON.stringify({
    warning: warning.message,
    replacement_button: warning.replacementButton,
    ...state,
  }));
} else {
  throw new Error(`unknown mode: ${mode}`);
}

socket.close();

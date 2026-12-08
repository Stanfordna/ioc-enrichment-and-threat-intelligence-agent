const form = document.querySelector("#indicator-form");
const input = document.querySelector("#indicators");
const questionInput = document.querySelector("#question");
const statusMessage = document.querySelector("#status");
const errors = document.querySelector("#errors");
const accepted = document.querySelector("#accepted");
const lookupTotals = document.querySelector("#lookup-totals");
const buttons = form.querySelectorAll("button");
const loadSample = document.querySelector("#load-sample");
const lookupLabels = {
  matched: "Matched",
  unavailable: "Lookup unavailable",
  unsupported: "Lookup unsupported",
};

function appendItem(list, message) {
  const item = document.createElement("li");
  item.textContent = message;
  list.append(item);
}

function showLookupTotals(rows) {
  const totals = { matched: 0, no_match: 0, unavailable: 0, unsupported: 0 };
  for (const row of rows) totals[row.status] += 1;
  appendItem(lookupTotals, `With matches: ${totals.matched}`);
  appendItem(lookupTotals, `No match: ${totals.no_match}`);
  appendItem(lookupTotals, `Unavailable: ${totals.unavailable}`);
  appendItem(lookupTotals, `Unsupported: ${totals.unsupported}`);
}

function showFamilies(result) {
  statusMessage.textContent = result.status === "ok"
    ? `${result.measure}: ${result.total_records}. Named families: ${result.family_count}. Records with no family reported: ${result.unclassified_records}.`
    : result.reason;
  if (result.status === "ok") {
    for (const family of result.families) {
      appendItem(accepted, `${family.family}: ${family.records} IOC records`);
    }
  }
  const link = document.createElement("a");
  link.href = result.source_url;
  link.textContent = `${result.source} recent IOC feed documentation`;
  statusMessage.append(" Source: ", link);
}

function appendLookup(row) {
  const item = document.createElement("li");
  const details = document.createElement("details");
  const heading = document.createElement("summary");
  const outcome = row.status === "no_match"
    ? `No records found in ${row.source} as of today`
    : lookupLabels[row.status];
  heading.textContent = `${row.indicator} (${row.type}) — ${outcome}`;
  const reason = document.createElement("p");
  reason.textContent = row.reason;
  if (row.source_url) {
    const feed = document.createElement("a");
    feed.href = row.source_url;
    feed.textContent = row.source;
    reason.append(" Source: ", feed);
  }
  details.append(heading, reason);

  const records = document.createElement("ul");
  for (const match of row.matches) {
    const record = document.createElement("li");
    const source = document.createElement("a");
    source.href = match.source_url;
    source.textContent = `${row.source} record: ${match.ioc}`;
    const evidence = document.createElement("dl");
    evidence.className = "evidence";
    for (const [label, value] of [
      [row.source === "MalwareBazaar" ? "File type" : "Threat classification", match.classification],
      ...(match.feed_status ? [["Feed status", match.feed_status]] : []),
      ["Malware family", match.malware],
      ["Threat actor", match.threat_actor],
      ["Feed confidence", match.confidence == null ? null : `${match.confidence}/100`],
      ["First seen", match.first_seen],
      ["Last seen", match.last_seen],
    ]) {
      const term = document.createElement("dt");
      term.textContent = label;
      const description = document.createElement("dd");
      description.textContent = value ?? "Not reported";
      evidence.append(term, description);
    }
    record.append(source, evidence);
    records.append(record);
  }
  if (records.childElementCount) details.append(records);
  item.append(details);
  accepted.append(item);
}

loadSample.addEventListener("click", async () => {
  buttons.forEach((button) => { button.disabled = true; });
  statusMessage.textContent = "Loading sample CSV…";
  try {
    const response = await fetch("/api/sample-iocs");
    if (!response.ok) {
      statusMessage.textContent = response.status === 404
        ? "The local sample IOC CSV is missing."
        : "Could not load the sample CSV.";
      return;
    }
    input.value = await response.text();
    errors.replaceChildren();
    accepted.replaceChildren();
    lookupTotals.replaceChildren();
    statusMessage.textContent = "Sample CSV loaded.";
  } catch {
    statusMessage.textContent = "Could not reach the server to load the sample CSV.";
  } finally {
    buttons.forEach((button) => { button.disabled = false; });
  }
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const lookup = event.submitter?.value === "enrich";
  const question = event.submitter?.value === "question";
  if (question && !questionInput.value.trim()) {
    statusMessage.textContent = "Enter a question first.";
    questionInput.focus();
    return;
  }
  buttons.forEach((button) => { button.disabled = true; });
  errors.replaceChildren();
  accepted.replaceChildren();
  lookupTotals.replaceChildren();
  statusMessage.textContent = question ? "Answering the question…"
    : lookup ? "Looking up indicators in abuse.ch feeds…" : "Validating…";

  try {
    const endpoint = question ? "/api/question" : lookup ? "/api/enrich" : "/api/indicators/validate";
    const body = { csv_text: input.value };
    if (question) body.question = questionInput.value;
    const response = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const result = await response.json();
    if (!response.ok) {
      statusMessage.textContent = typeof result.detail === "string"
        ? result.detail
        : `Request failed (HTTP ${response.status}).`;
      return;
    }
    if (result.operation === "clarify") {
      statusMessage.textContent = result.message;
      return;
    }
    if (result.operation === "families") {
      showFamilies(result);
      return;
    }
    statusMessage.textContent = `Accepted: ${result.indicators.length}. Errors: ${result.errors.length}. Duplicates skipped: ${result.duplicates}.`;
    for (const error of result.errors) {
      appendItem(errors, error.line === null ? error.message : `Line ${error.line}: ${error.message}`);
    }
    if (lookup || result.operation === "indicators") {
      showLookupTotals(result.lookups);
      result.lookups.forEach(appendLookup);
    } else {
      for (const row of result.indicators) {
        appendItem(accepted, `${row.indicator} (${row.type})`);
      }
    }
  } catch {
    statusMessage.textContent = "Could not complete the request. Try again.";
  } finally {
    buttons.forEach((button) => { button.disabled = false; });
  }
});

for (const button of form.querySelectorAll("[data-question]")) {
  button.addEventListener("click", () => {
    questionInput.value = button.textContent.trim();
    questionInput.focus();
  });
}

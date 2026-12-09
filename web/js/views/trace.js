// Routes traced to a host: which routers answer on the way, taken when an
// alert fired or recovered (for rules with that option) or on request.
import { api } from "../api.js";
import { h, clear, modal, fmtDateTime, fmtRelative } from "../ui.js";

const REASONS = { alert: "alert", recovery: "recovery", manual: "on request" };

function hopTable(t) {
  if (!t.hops.length) return h("p.muted", "No router on the way answered.");
  return h("table.tbl.trace-hops",
    h("thead", h("tr", h("th", "Hop"), h("th", "Router"), h("th", { style: "text-align:right" }, "Time"))),
    h("tbody", ...t.hops.map((x) => h("tr",
      h("td.mono", String(x.ttl)),
      h("td.mono", x.addr || h("span.muted", "no answer")),
      h("td.mono", { style: "text-align:right" }, x.rtt == null ? "" : x.rtt.toFixed(1) + " ms")))));
}

function traceBlock(t, open) {
  return h("details.trace", { open },
    h("summary",
      h("span.badge" + (t.reached ? ".ok" : ".bad"), t.reached ? "reached" : "not reached"),
      h("span.trace-when", { title: fmtDateTime(t.at) }, fmtRelative(t.at)),
      h("span.badge.muted", REASONS[t.reason] || t.reason),
      t.requested_by ? h("span.muted", t.requested_by) : null),
    h("p.trace-sum", t.summary),
    t.change ? h("p.trace-change", t.change) : null,
    hopTable(t));
}

// openTraces(host): host is { id, name }.
export async function openTraces(host) {
  const list = h("div.trace-list", h("p.muted", "Loading..."));
  const err = h("p.error-text");
  const run = h("button.btn.primary", { onclick: traceNow }, "Trace now");
  const m = modal(`Route to ${host.name}`,
    "The routers that answer on the way to the host, newest trace first. A trace is compared with the last one that reached the host.",
    [list, err], [h("button.btn.ghost", { onclick: () => m.close() }, "Close"), run]);
  m.back.querySelector(".modal").classList.add("wide");

  function show(data) {
    run.hidden = !data.available;
    clear(list);
    if (!data.available) list.append(h("p.muted", "Route tracing is turned off on this instance."));
    if (!data.traces.length) { if (data.available) list.append(h("p.muted", "No route has been traced to this host yet.")); return; }
    data.traces.forEach((t, i) => list.append(traceBlock(t, i === 0)));
  }
  async function load() {
    try { show(await api.traces(host.id)); }
    catch (e) { clear(list); err.textContent = e.message; }
  }
  async function traceNow() {
    err.textContent = "";
    run.disabled = true; run.textContent = "Tracing...";
    try { await api.traceNow(host.id); await load(); }
    catch (e) { err.textContent = e.message; }
    run.disabled = false; run.textContent = "Trace now";
  }
  await load();
}

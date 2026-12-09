// Maintenance windows, the route to a host on request, and the rule option
// that traces the route when an alert fires. (Acknowledging an alert needs
// one that is firing: see the long test in alerts.spec.js.)
const { test, expect } = require("@playwright/test");
const { account, signedIn, field, settingsTab, confirm, watchConsole } = require("../helpers");

const card = (page, title) => page.locator(".card").filter({ has: page.locator("h2", { hasText: new RegExp(`^${title}$`) }) });

test.describe("maintenance and routes @e2e", () => {
  test("maintenance windows: create, edit, end now, delete; members only look", async ({ page, browser }) => {
    const errors = watchConsole(page);
    const owner = await signedIn(page, "maint");
    const folder = await (await page.request.post("/api/nodes", { data: { kind: "folder", name: "Core" } })).json();
    await page.request.post("/api/nodes", { data: { kind: "host", name: "gw", host: "192.0.2.1", parent_id: folder.id } });
    await settingsTab(page, "Notifications");
    const windows = card(page, "Maintenance windows");
    await expect(windows).toContainText("No maintenance windows");

    await windows.locator("button", { hasText: "New window" }).click();
    const modal = page.locator(".modal");
    // an end before the start is refused, and the dialog keeps what was typed
    await field(modal, "Name").fill("Core router upgrade");
    await field(modal, "Hosts").selectOption({ label: "▸ Core" });
    await field(modal, "From").fill("2030-01-02T10:00");
    await field(modal, "Until").fill("2030-01-02T09:00");
    await modal.locator("button", { hasText: "Create window" }).click();
    await expect(modal.locator(".error-text")).toHaveText("the end must be after the start");
    await expect(field(modal, "Name")).toHaveValue("Core router upgrade");
    await field(modal, "Until").fill("2030-01-02T12:00");
    await modal.locator("button", { hasText: "Create window" }).click();
    await expect(page.locator(".toast.ok", { hasText: "Window saved" }).last()).toBeVisible();
    const row = windows.locator("tbody tr", { hasText: "Core router upgrade" });
    await expect(row.locator("td").nth(1)).toHaveText("Core");
    await expect(row.locator(".badge")).toHaveText("scheduled");
    await expect(row.locator("button", { hasText: "End now" })).toHaveCount(0);

    // moved to start a minute ago: it is active and can be ended
    await row.locator("button", { hasText: "Edit" }).click();
    // (a window of years is refused: 31 days at most)
    const local = (ms) => { const d = new Date(ms), p = (n) => String(n).padStart(2, "0"); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`; };
    await field(modal, "From").fill(local(Date.now() - 120_000));
    await modal.locator("button", { hasText: "Save" }).click();
    await expect(modal.locator(".error-text")).toHaveText("a maintenance window can last 31 days at most");
    await field(modal, "Until").fill(local(Date.now() + 3_600_000));
    await modal.locator("button", { hasText: "Save" }).click();
    await expect(page.locator(".toast.ok", { hasText: "Window saved" }).last()).toBeVisible();
    await expect(row.locator(".badge")).toHaveText("active");

    // a member sees the window and cannot touch it
    const inv = await (await page.request.post("/api/invites", { data: { role: "member" } })).json();
    const mctx = await browser.newContext({ baseURL: new URL(page.url()).origin });
    const m = await mctx.newPage();
    const macc = account("maint-member");
    expect((await m.request.post("/api/auth/accept-invite", { data: { token: inv.token, email: macc.email, password: macc.password } })).ok()).toBeTruthy();
    await m.goto("/#/settings?tab=notifications");
    await expect(card(m, "Maintenance windows").locator("tbody tr")).toContainText("Core router upgrade");
    await expect(card(m, "Maintenance windows").locator("button")).toHaveCount(0);
    expect((await m.request.post("/api/notify/maintenance", { data: { name: "x", node_id: null, starts_at: 1900000000, ends_at: 1900003600 } })).status()).toBe(403);
    await mctx.close();

    await row.locator("button", { hasText: "End now" }).click();
    await confirm(page, "End now");
    await expect(row.locator(".badge")).toHaveText("ended");
    await expect(row.locator("button", { hasText: "Edit" })).toHaveCount(0);
    await row.locator("button", { hasText: "Delete" }).click();
    await confirm(page, "Delete");
    await expect(windows).toContainText("No maintenance windows");

    // every step is in the audit log
    await settingsTab(page, "Audit log");
    for (const action of ["notify.maintenance_create", "notify.maintenance_update", "notify.maintenance_delete"]) {
      await expect(page.locator("main table")).toContainText(action);
    }
    await expect(page.locator("main table")).toContainText(owner.email);
    // the refused dialogs above are the 400s the browser logs
    expect(errors.filter((e) => !/status of 400/.test(e))).toEqual([]);
  });

  test("the route to a host is traced on request", async ({ page }) => {
    await signedIn(page, "route");
    await page.request.post("/api/nodes", { data: { kind: "folder", name: "Lab" } });
    await page.request.post("/api/nodes", { data: { kind: "host", name: "loopback", host: "127.0.0.1" } });
    await page.reload();
    const route = page.locator(".toolbar button.pill", { hasText: "Route" });
    await expect(route).toBeHidden();
    // a folder has no route
    await page.locator(".tree-row", { hasText: "Lab" }).click();
    await expect(route).toBeHidden();
    await page.locator(".tree-row", { hasText: "loopback" }).click();
    await route.click();
    const modal = page.locator(".modal");
    await expect(modal.locator("h3")).toHaveText("Route to loopback");
    await expect(modal).toContainText("No route has been traced to this host yet");
    await modal.locator("button", { hasText: "Trace now" }).click();
    const trace = modal.locator("details.trace").first();
    await expect(trace.locator("summary")).toContainText("reached");
    await expect(trace.locator("summary")).toContainText("on request");
    await expect(trace.locator(".trace-sum")).toHaveText("Route: the host answers at hop 1.");
    await expect(trace.locator(".trace-hops tbody tr")).toHaveCount(1);
    await expect(trace.locator(".trace-hops tbody td").nth(1)).toHaveText("127.0.0.1");
    // at once again: the host was traced a moment ago
    await modal.locator("button", { hasText: "Trace now" }).click();
    await expect(modal.locator(".error-text")).toContainText("traced a moment ago");
    await modal.locator("button", { hasText: "Close" }).click();
    await expect(modal).toHaveCount(0);
  });

  test("a rule can ask for the route when it fires", async ({ page }) => {
    await signedIn(page, "routerule");
    await page.request.post("/api/notify/channels", { data: { name: "hook", kind: "slack", config: {}, secrets: { webhook_url: "https://example.com/hook" } } });
    await settingsTab(page, "Notifications");
    await card(page, "Alert rules").locator("button", { hasText: "New rule" }).click();
    const modal = page.locator(".modal");
    await page.getByPlaceholder("e.g. Core links: packet loss").fill("Loss with route");
    const option = modal.locator("label.field", { hasText: "Trace the route when the alert fires" }).locator("input");
    await expect(option).not.toBeChecked();
    await option.check();
    await modal.locator("button", { hasText: "Create rule" }).click();
    await expect(page.locator(".toast.ok", { hasText: "Rule saved" }).last()).toBeVisible();
    const ruleRow = card(page, "Alert rules").locator("tbody tr", { hasText: "Loss with route" });
    await expect(ruleRow).toContainText("route traced");
    expect((await (await page.request.get("/api/notify/rules")).json())[0].trace_on_alert).toBe(true);
    await ruleRow.locator("button", { hasText: "Edit" }).click();
    await expect(option).toBeChecked();
  });
});

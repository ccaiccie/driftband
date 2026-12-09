package main

// Maintenance windows, acknowledging alerts and route tracing
// (SECURITY-TESTING.md).

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func maintBody(name string, nodeID *int64, startIn, length time.Duration) map[string]any {
	start := time.Now().Add(startIn)
	return map[string]any{"name": name, "node_id": nodeID, "starts_at": start.Unix(), "ends_at": start.Add(length).Unix()}
}

// maintenance creates a window as a (an owner or admin) and returns its id.
func (e *env) maintenance(a *actor, name string, nodeID *int64, startIn, length time.Duration) int64 {
	e.t.Helper()
	r := e.must(e.req(a, "POST", "/api/notify/maintenance", maintBody(name, nodeID, startIn, length)), 200, "maintenance window")
	return int64(r.JSON["id"].(float64))
}

// setFiring puts a rule into the firing state for a host, acknowledged by
// ackedBy unless that is empty.
func (e *env) setFiring(ruleID, hostID int64, ackedBy string) {
	e.t.Helper()
	_, err := testDB.Exec(context.Background(), `
		INSERT INTO alert_state (rule_id, host_id, firing, since, last_notified, last_value, acked_at, acked_by)
		VALUES ($1, $2, true, now() - interval '10 minutes', now() - interval '10 minutes', 100,
		        CASE WHEN $3 = '' THEN NULL ELSE now() END, NULLIF($3, ''))
		ON CONFLICT (rule_id, host_id) DO UPDATE SET firing = true, flapping = false, since = EXCLUDED.since,
		  last_notified = EXCLUDED.last_notified, acked_at = EXCLUDED.acked_at, acked_by = EXCLUDED.acked_by, ack_note = NULL`,
		ruleID, hostID, ackedBy)
	if err != nil {
		e.t.Fatal(err)
	}
}

// fakeTraceroute is a stand-in for traceroute(8): it prints what the file
// next to it says, or a route of three hops that reaches the address it was
// given, and records its arguments.
func fakeTraceroute(t *testing.T) string {
	dir := t.TempDir()
	path := filepath.Join(dir, "traceroute")
	script := `#!/bin/sh
for a; do addr=$a; done
printf '%s\n' "$*" >> "$0.args"
if [ -f "$0.out" ]; then sed "s/ADDR/$addr/g" "$0.out"; exit 0; fi
echo "traceroute to $addr ($addr), 20 hops max, 60 byte packets"
echo " 1  10.0.0.1  0.044 ms"
echo " 2  198.51.100.1  1.250 ms"
echo " 3  $addr  2.500 ms"
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil { // #nosec G306 -- a test program that must be executable
		t.Fatal(err)
	}
	return path
}

func (e *env) traceOutput(lines ...string) {
	e.t.Helper()
	if lines == nil {
		_ = os.Remove(e.app.tracer.path + ".out")
		return
	}
	if err := os.WriteFile(e.app.tracer.path+".out", []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil { // #nosec G306 -- test data
		e.t.Fatal(err)
	}
}

// later moves the tracer's clock past the pause between two traces of a host.
func (e *env) later() {
	now := e.app.tracer.now()
	e.app.tracer.now = func() time.Time { return now.Add(traceCooldown + time.Second) }
}

func TestMaintenanceWindows(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("maint")
	other := e.newOrg("maint-other")
	hour := time.Hour

	bad := []map[string]any{
		maintBody("", nil, 0, hour),
		maintBody(strings.Repeat("x", 101), nil, 0, hour),
		maintBody("backwards", nil, 0, -hour),
		maintBody("no length", nil, 0, 0),
		maintBody("too long", nil, 0, 32*24*hour),
		maintBody("already over", nil, -3*hour, hour),
		maintBody("foreign scope", &other.HostID, 0, hour),
		{"name": "no times"},
		{"name": "extra", "starts_at": time.Now().Unix(), "ends_at": time.Now().Add(hour).Unix(), "org_id": other.Owner.OrgID},
	}
	for i, b := range bad {
		if r := e.req(o.Owner, "POST", "/api/notify/maintenance", b); r.Status != 400 {
			t.Errorf("bad window %d accepted: %d %s", i, r.Status, r.Body)
		}
	}
	id := e.maintenance(o.Admin, "core upgrade", &o.FolderID, -time.Minute, hour)
	e.maintenance(o.Owner, "next week", nil, 7*24*hour, hour)
	if r := e.req(o.Member, "POST", "/api/notify/maintenance", maintBody("member", nil, 0, hour)); r.Status != 403 {
		t.Errorf("a member created a window: %d", r.Status)
	}
	list := e.must(e.req(o.Member, "GET", "/api/notify/maintenance", nil), 200, "list").List
	if len(list) != 2 || list[0].(map[string]any)["state"] != "scheduled" || list[1].(map[string]any)["state"] != "active" ||
		list[1].(map[string]any)["created_by"] != o.Admin.Email || list[1].(map[string]any)["node"] != "maint folder" {
		t.Errorf("list: %v", list)
	}
	if l := e.must(e.req(other.Owner, "GET", "/api/notify/maintenance", nil), 200, "other list").List; len(l) != 0 {
		t.Errorf("another organization sees the windows: %v", l)
	}
	// the scope cannot be moved to another organization's node
	if r := e.req(o.Owner, "PATCH", pathf("/api/notify/maintenance/%d", id), maintBody("x", &other.FolderID, 0, hour)); r.Status != 400 {
		t.Errorf("window moved to a foreign node: %d", r.Status)
	}

	// what an active window covers: the folder's subtree, not the rest
	loose := e.must(e.req(o.Owner, "POST", "/api/nodes", map[string]any{"kind": "host", "name": "loose", "host": "192.0.2.9"}), 200, "loose host")
	sub := e.must(e.req(o.Owner, "POST", "/api/nodes", map[string]any{"kind": "folder", "name": "sub", "parent_id": o.FolderID}), 200, "sub")
	deep := e.must(e.req(o.Owner, "POST", "/api/nodes", map[string]any{"kind": "host", "name": "deep", "host": "192.0.2.10", "parent_id": int64(sub.JSON["id"].(float64))}), 200, "deep host")
	covered, err := e.app.maintenanceHosts(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !covered[o.HostID] || !covered[int64(deep.JSON["id"].(float64))] || covered[int64(loose.JSON["id"].(float64))] || covered[other.HostID] {
		t.Errorf("covered hosts: %v", covered)
	}
	if later, _ := e.app.maintenanceHosts(context.Background(), time.Now().Add(2*hour)); later[o.HostID] {
		t.Error("a window covers hosts after its end")
	}
	// ending it now: the hosts are judged again
	e.must(e.req(o.Admin, "PATCH", pathf("/api/notify/maintenance/%d", id),
		map[string]any{"name": "core upgrade", "node_id": o.FolderID, "starts_at": time.Now().Add(-time.Minute).Unix(), "ends_at": time.Now().Unix()}), 200, "end now")
	if now, _ := e.app.maintenanceHosts(context.Background(), time.Now().Add(time.Second)); now[o.HostID] {
		t.Error("an ended window still covers its hosts")
	}
}

// A host in a maintenance window is not judged: nothing fires, nothing is
// sent, Zabbix included; afterwards the hold time starts over.
func TestMaintenancePausesAlerts(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("maintalert")
	ctx := context.Background()
	z := newFakeZabbix(t)
	zid := e.zabbixChannel(o.Owner, z)
	slack := e.must(e.req(o.Owner, "POST", "/api/notify/channels", map[string]any{"name": "slack", "kind": "slack",
		"secrets": map[string]any{"webhook_url": e.sink.URL + "/maint-slack"}}), 200, "slack")
	body := ruleBody("loss", o.FolderID, zid)
	body["channel_ids"] = []int64{zid, int64(slack.JSON["id"].(float64))}
	body["flap_transitions"] = 0
	e.must(e.req(o.Owner, "PATCH", pathf("/api/notify/rules/%d", o.RuleID), body), 200, "rule")
	_, _ = testDB.Exec(ctx, `DELETE FROM samples WHERE host_id = $1`, o.HostID)

	// the outage: ticks 4 to 27; the window: ticks 2 to 15 (30 s apart)
	base := time.Now().Truncate(time.Second).Add(-time.Hour)
	at := func(i int) time.Time { return base.Add(time.Duration(i) * 30 * time.Second) }
	if _, err := testDB.Exec(ctx, `INSERT INTO maintenance_windows (org_id, node_id, name, starts_at, ends_at) VALUES ($1,$2,'planned',$3,$4)`,
		o.Owner.OrgID, o.HostID, at(2), at(16)); err != nil {
		t.Fatal(err)
	}
	slackHits := func() (n int, last string) {
		for _, r := range e.sink.all() {
			if r.Path == "/maint-slack" {
				n++
				last = r.Body
			}
		}
		return
	}
	for i := 0; i < 40; i++ {
		recv := 20
		if i >= 4 && i < 28 {
			recv = 0
		}
		if _, err := testDB.Exec(ctx, `INSERT INTO samples (host_id, ts, sent, recv, rtts) VALUES ($1,$2,20,$3,$4)`,
			o.HostID, at(i), recv, make([]float64, recv)); err != nil {
			t.Fatal(err)
		}
		if err := e.app.evaluateAlerts(ctx, at(i).Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		n, _ := slackHits()
		switch {
		case i == 15 && (n != 0 || len(z.all()) != 0):
			t.Fatalf("something was sent during the window: %d messages, %d Zabbix values", n, len(z.all()))
		case i == 18 && n != 0:
			t.Fatalf("fired %d ticks after the window, before the hold time of 2 minutes passed again", i-15)
		case i == 21 && n != 1:
			t.Fatalf("the outage that outlasted the window was not reported by tick %d (%d messages)", i, n)
		}
	}
	n, last := slackHits()
	if n != 2 || !strings.Contains(last, "[RESOLVED]") {
		t.Errorf("after the window: %d messages, last %s", n, last)
	}
	if calls := z.all(); len(calls) != 2 || calls[0].Value.Event != "problem" || calls[1].Value.Event != "resolved" {
		t.Errorf("Zabbix: %+v", calls)
	}
}

func TestAlertAcknowledgement(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("ack")
	other := e.newOrg("ack-other")
	ctx := context.Background()
	slack := e.must(e.req(o.Owner, "POST", "/api/notify/channels", map[string]any{"name": "slack", "kind": "slack",
		"secrets": map[string]any{"webhook_url": e.sink.URL + "/ack-slack"}}), 200, "slack")
	z := newFakeZabbix(t)
	zid := e.zabbixChannel(o.Owner, z)
	body := ruleBody("loss", o.FolderID, zid)
	body["channel_ids"] = []int64{int64(slack.JSON["id"].(float64)), zid}
	body["repeat_minutes"] = 1
	body["flap_transitions"] = 0
	e.must(e.req(o.Owner, "PATCH", pathf("/api/notify/rules/%d", o.RuleID), body), 200, "rule")
	ack := pathf("/api/notify/alerts/%d/%d/ack", o.RuleID, o.HostID)

	// nothing to acknowledge while the alert is not firing
	if r := e.req(o.Member, "POST", ack, map[string]any{}); r.Status != 404 {
		t.Errorf("acknowledged an alert that never fired: %d", r.Status)
	}
	e.setFiring(o.RuleID, o.HostID, "")
	for name, b := range map[string]map[string]any{"two lines": {"note": "a\nb"}, "too long": {"note": strings.Repeat("x", 301)}, "unknown field": {"note": "x", "by": "someone@else"}} {
		if r := e.req(o.Member, "POST", ack, b); r.Status != 400 {
			t.Errorf("%s: %d", name, r.Status)
		}
	}
	t0 := dbNow(t)
	e.must(e.req(o.Member, "POST", ack, map[string]any{"note": "checking the uplink <b>"}), 200, "ack")
	if r := e.req(o.Admin, "POST", ack, map[string]any{}); r.Status != 409 {
		t.Errorf("acknowledged twice: %d", r.Status)
	}
	if !auditHas(t, o.Member.OrgID, o.Member.Email, "alert.ack", t0) {
		t.Error("acknowledgement not audited")
	}
	ev := e.must(e.req(o.Admin, "GET", "/api/notify/events", nil), 200, "events")
	active := ev.JSON["active"].([]any)[0].(map[string]any)
	if active["acked_by"] != o.Member.Email || active["ack_note"] != "checking the uplink <b>" || active["acked_at"].(float64) == 0 {
		t.Errorf("active alert: %v", active)
	}
	// the people on the rule's channels are told once; Zabbix is not
	deadline := time.Now().Add(3 * time.Second)
	told := ""
	for told == "" && time.Now().Before(deadline) {
		for _, r := range e.sink.all() {
			if r.Path == "/ack-slack" && strings.Contains(r.Body, "[ACKNOWLEDGED]") {
				told = r.Body
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	// (the note is escaped for the channel, here as JSON of Slack's markup)
	if !strings.Contains(told, o.Member.Email) || !strings.Contains(told, `checking the uplink \u0026lt;b\u0026gt;`) {
		t.Errorf("acknowledgement notice: %q", told)
	}
	if len(z.all()) != 0 {
		t.Errorf("Zabbix was sent an acknowledgement: %+v", z.all())
	}

	// reminders stop while the alert is acknowledged
	now := time.Now()
	for i := 0; i < 4; i++ {
		if _, err := testDB.Exec(ctx, `INSERT INTO samples (host_id, ts, sent, recv, rtts) VALUES ($1,$2,20,0,'{}')`, o.HostID, now.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
		if err := e.app.evaluateAlerts(ctx, now.Add(time.Duration(i)*time.Minute+time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	reminders := func() (n int) {
		for _, r := range e.sink.all() {
			if r.Path == "/ack-slack" && strings.Contains(r.Body, "[STILL FIRING]") {
				n++
			}
		}
		return
	}
	if n := reminders(); n != 0 {
		t.Errorf("%d reminders for an acknowledged alert", n)
	}
	// taken back: reminders resume
	e.must(e.req(o.Admin, "DELETE", ack, nil), 200, "unack")
	if r := e.req(o.Admin, "DELETE", ack, nil); r.Status != 409 {
		t.Errorf("taken back twice: %d", r.Status)
	}
	if err := e.app.evaluateAlerts(ctx, now.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n := reminders(); n != 1 {
		t.Errorf("%d reminders after the acknowledgement was taken back, want 1", n)
	}

	// a recovery ends the acknowledgement: the next incident starts without one
	e.must(e.req(o.Member, "POST", ack, map[string]any{}), 200, "ack again")
	for i := 5; i < 12; i++ {
		ts := now.Add(time.Duration(i) * time.Minute)
		if _, err := testDB.Exec(ctx, `INSERT INTO samples (host_id, ts, sent, recv, rtts) VALUES ($1,$2,20,20,$3)`, o.HostID, ts, make([]float64, 20)); err != nil {
			t.Fatal(err)
		}
		if err := e.app.evaluateAlerts(ctx, ts.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	var firing bool
	var acked *time.Time
	_ = testDB.QueryRow(ctx, `SELECT firing, acked_at FROM alert_state WHERE rule_id = $1 AND host_id = $2`, o.RuleID, o.HostID).Scan(&firing, &acked)
	if firing || acked != nil {
		t.Errorf("after the recovery: firing %v, acknowledged %v", firing, acked)
	}

	// another organization cannot acknowledge, nor see the acknowledgement
	e.setFiring(o.RuleID, o.HostID, "")
	if r := e.req(other.Owner, "POST", ack, map[string]any{}); r.Status != 404 {
		t.Errorf("another organization acknowledged the alert: %d", r.Status)
	}
	if r := e.req(other.Owner, "POST", pathf("/api/notify/alerts/%d/%d/ack", other.RuleID, o.HostID), map[string]any{}); r.Status != 404 {
		t.Errorf("own rule with a foreign host: %d", r.Status)
	}
}

func TestTraceParsing(t *testing.T) {
	hops, reached := parseTrace(`traceroute to 192.0.2.7 (192.0.2.7), 20 hops max, 60 byte packets
 1  10.0.0.1  0.044 ms
 2  *
 3  198.51.100.9  1.165 ms !H
 4  192.0.2.7  2.940 ms
`)
	if !reached || len(hops) != 4 || hops[0].Addr != "10.0.0.1" || hops[1].Addr != "" || hops[1].RTT != nil || *hops[2].RTT != 1.165 || hops[3].TTL != 4 {
		t.Errorf("reached trace: %v %+v", reached, hops)
	}
	hops, reached = parseTrace("traceroute to host.example (2001:db8::7), 20 hops max\n 5  2001:db8::1  3.5 ms\n 6  *\n 7  *\n")
	if reached || len(hops) != 1 || hops[0].TTL != 5 || hops[0].Addr != "2001:db8::1" {
		t.Errorf("trace that stops, starting at hop 5: %v %+v", reached, hops)
	}
	// nothing that is not a hop line gets in
	hops, reached = parseTrace("traceroute to x (192.0.2.7)\n 1  <script>alert(1)</script>  1 ms\n999  192.0.2.7  1 ms\n 2  192.0.2.7; rm -rf /  1 ms\nhello\n")
	if reached || len(hops) != 0 {
		t.Errorf("garbage parsed: %v %+v", reached, hops)
	}
	if hops, reached := parseTrace(""); reached || hops == nil || len(hops) != 0 {
		t.Errorf("empty output: %v %v", reached, hops)
	}
	a := []traceHop{{TTL: 1, Addr: "10.0.0.1"}, {TTL: 2, Addr: "198.51.100.1"}, {TTL: 3, Addr: "192.0.2.7"}}
	b := []traceHop{{TTL: 1, Addr: "10.0.0.1"}, {TTL: 2, Addr: "203.0.113.5"}}
	if got := traceChange(a, b); got != "The path changed at hop 2: it was 198.51.100.1, now 203.0.113.5." {
		t.Errorf("change: %q", got)
	}
	if got := traceChange(a, a[:2]); got != "" {
		t.Errorf("a shorter trace on the same path is not a change: %q", got)
	}
	if got := traceChange(a, []traceHop{{TTL: 1, Addr: "10.0.0.1"}, {TTL: 2}, {TTL: 3, Addr: "192.0.2.7"}}); got != "" {
		t.Errorf("a silent hop is not a change: %q", got)
	}
	for sum, want := range map[string]string{
		traceSummary(a, true):    "Route: the host answers at hop 3.",
		traceSummary(b, false):   "Route: the last answer came from 203.0.113.5 (hop 2); nothing answers beyond it.",
		traceSummary(nil, false): "Route: no router on the way answered.",
	} {
		if sum != want {
			t.Errorf("summary %q, want %q", sum, want)
		}
	}
}

func TestTraceOnRequest(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("trace")
	other := e.newOrg("trace-other")
	path := pathf("/api/nodes/%d/trace", o.HostID)
	t0 := dbNow(t)
	r := e.must(e.req(o.Member, "POST", path, nil), 200, "trace")
	if r.JSON["reached"] != true || r.JSON["summary"] != "Route: the host answers at hop 3." || r.JSON["requested_by"] != o.Member.Email || len(r.JSON["hops"].([]any)) != 3 {
		t.Errorf("trace: %s", r.Body)
	}
	if !auditHas(t, o.Member.OrgID, o.Member.Email, "host.trace", t0) {
		t.Error("trace not audited")
	}
	// the program gets fixed options and the stored address as one argument after "--"
	args, _ := os.ReadFile(e.app.tracer.path + ".args")
	if got := strings.TrimSpace(string(args)); got != "-n -I -q 1 -w 1 -f 1 -m 20 -- 192.0.2.1" {
		t.Errorf("arguments: %q", got)
	}
	// one host is not traced again within the pause; that is not an error of the service
	if r := e.req(o.Admin, "POST", path, nil); r.Status != 429 {
		t.Errorf("second trace at once: %d", r.Status)
	}
	// a route that stops, and one that changed
	e.later()
	e.traceOutput("traceroute to ADDR (ADDR), 20 hops max", " 1  10.0.0.1  0.1 ms", " 2  203.0.113.5  9.9 ms", " 3  *", " 4  *")
	r = e.must(e.req(o.Member, "POST", path, nil), 200, "trace that stops")
	if r.JSON["reached"] != false || r.JSON["summary"] != "Route: the last answer came from 203.0.113.5 (hop 2); nothing answers beyond it." ||
		r.JSON["change"] != "The path changed at hop 2: it was 198.51.100.1, now 203.0.113.5." {
		t.Errorf("trace that stops: %s", r.Body)
	}
	list := e.must(e.req(o.Member, "GET", pathf("/api/nodes/%d/traces", o.HostID), nil), 200, "list")
	traces := list.JSON["traces"].([]any)
	if list.JSON["available"] != true || len(traces) != 2 || traces[0].(map[string]any)["reached"] != false || traces[0].(map[string]any)["change"] == "" || traces[1].(map[string]any)["reason"] != "manual" {
		t.Errorf("list: %s", list.Body)
	}
	// folders have no route; other organizations have no access
	if r := e.req(o.Member, "POST", pathf("/api/nodes/%d/trace", o.FolderID), nil); r.Status != 404 {
		t.Errorf("trace of a folder: %d", r.Status)
	}
	for _, m := range []string{"GET /api/nodes/%d/traces", "POST /api/nodes/%d/trace"} {
		verb, p, _ := strings.Cut(m, " ")
		if r := e.req(other.Owner, verb, pathf(p, o.HostID), nil); r.Status != 404 {
			t.Errorf("%s by another organization: %d", m, r.Status)
		}
	}
	// only the newest traces of a host are kept
	for i := 0; i < traceKeep+5; i++ {
		_, _ = testDB.Exec(context.Background(), `INSERT INTO host_traces (org_id, host_id, reason, reached, hops) VALUES ($1,$2,'manual',true,'[]')`, o.Owner.OrgID, o.HostID)
	}
	e.later()
	e.must(e.req(o.Member, "POST", path, nil), 200, "trace")
	var kept int
	_ = testDB.QueryRow(context.Background(), `SELECT count(*) FROM host_traces WHERE host_id = $1`, o.HostID).Scan(&kept)
	if kept != traceKeep {
		t.Errorf("%d traces kept, want %d", kept, traceKeep)
	}
	// turned off: the instance says so instead of failing
	e.app.tracer = nil
	if r := e.req(o.Member, "POST", path, nil); r.Status != 503 {
		t.Errorf("trace with tracing off: %d", r.Status)
	}
	if l := e.must(e.req(o.Member, "GET", pathf("/api/nodes/%d/traces", o.HostID), nil), 200, "list"); l.JSON["available"] != false {
		t.Errorf("list with tracing off: %s", l.Body)
	}
}

// A rule with the option on traces the route when it starts alerting: the
// alert says where the answers stop and whether the path changed.
func TestTraceOnAlert(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("tracealert")
	ctx := context.Background()
	slack := e.must(e.req(o.Owner, "POST", "/api/notify/channels", map[string]any{"name": "slack", "kind": "slack",
		"secrets": map[string]any{"webhook_url": e.sink.URL + "/trace-slack"}}), 200, "slack")
	z := newFakeZabbix(t)
	zid := e.zabbixChannel(o.Owner, z)
	body := ruleBody("loss", o.FolderID, zid)
	body["channel_ids"] = []int64{int64(slack.JSON["id"].(float64)), zid}
	body["flap_transitions"] = 0
	body["trace_on_alert"] = true
	r := e.must(e.req(o.Owner, "PATCH", pathf("/api/notify/rules/%d", o.RuleID), body), 200, "rule")
	if r.JSON["trace_on_alert"] != true {
		t.Fatalf("option not stored: %s", r.Body)
	}
	_, _ = testDB.Exec(ctx, `DELETE FROM samples WHERE host_id = $1`, o.HostID)
	// a route that reached the host, from better days
	e.must(e.req(o.Member, "POST", pathf("/api/nodes/%d/trace", o.HostID), nil), 200, "baseline")
	e.later()
	e.traceOutput("traceroute to ADDR (ADDR), 20 hops max", " 1  10.0.0.1  0.1 ms", " 2  203.0.113.5  9.9 ms", " 3  *")

	base := time.Now().Truncate(time.Second).Add(-time.Hour)
	for i := 0; i < 12; i++ {
		ts := base.Add(time.Duration(i) * 30 * time.Second)
		if _, err := testDB.Exec(ctx, `INSERT INTO samples (host_id, ts, sent, recv, rtts) VALUES ($1,$2,20,0,'{}')`, o.HostID, ts); err != nil {
			t.Fatal(err)
		}
		if err := e.app.evaluateAlerts(ctx, ts.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	alert := ""
	for _, s := range e.sink.all() {
		if s.Path == "/trace-slack" && strings.Contains(s.Body, "[ALERT]") {
			alert = s.Body
		}
	}
	if !strings.Contains(alert, "the last answer came from 203.0.113.5 (hop 2)") || !strings.Contains(alert, "The path changed at hop 2: it was 198.51.100.1, now 203.0.113.5.") {
		t.Errorf("alert without the route: %s", alert)
	}
	calls := z.all()
	if len(calls) != 1 || !strings.Contains(calls[0].Value.Route, "203.0.113.5 (hop 2)") {
		t.Errorf("Zabbix value without the route: %+v", calls)
	}
	var stored int
	_ = testDB.QueryRow(ctx, `SELECT count(*) FROM host_traces WHERE host_id = $1 AND reason = 'alert' AND NOT reached`, o.HostID).Scan(&stored)
	if stored != 1 {
		t.Errorf("%d traces stored for the alert, want 1", stored)
	}
	// without the option nothing is traced
	body["trace_on_alert"] = false
	e.must(e.req(o.Owner, "PATCH", pathf("/api/notify/rules/%d", o.RuleID), body), 200, "rule off")
	e.later()
	before := len(e.sink.all())
	for i := 12; i < 24; i++ {
		ts := base.Add(time.Duration(i) * 30 * time.Second)
		_, _ = testDB.Exec(ctx, `INSERT INTO samples (host_id, ts, sent, recv, rtts) VALUES ($1,$2,20,0,'{}')`, o.HostID, ts)
		if err := e.app.evaluateAlerts(ctx, ts.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range e.sink.all()[before:] {
		if strings.Contains(s.Body, "Route:") {
			t.Errorf("a rule without the option traced the route: %s", s.Body)
		}
	}
}

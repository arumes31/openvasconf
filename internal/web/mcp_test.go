package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"openvasconf/internal/auth"
	"openvasconf/internal/customer"
	"openvasconf/internal/gmp"
	"openvasconf/internal/store"
)

const testMCPToken = "test-mcp-token-0123456789abcdef0123456789"

type mcpTestApp struct {
	t          *testing.T
	server     *httptest.Server
	repository *store.Store
	syncer     *triggerCounter
}

func newMCPTestApp(t *testing.T, token string, allowWrite bool) *mcpTestApp {
	t.Helper()
	repository, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "openvasconf.db"), "Europe/Vienna")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.Close() })
	syncer := &triggerCounter{}
	application, err := New(Options{
		Repository: repository,
		Auth:       auth.New(repository, time.Hour),
		Greenbone: fakeGreenbone{options: gmp.Options{
			Scanners:    []gmp.Option{{ID: "scanner-1", Name: "OpenVAS Default"}},
			ScanConfigs: []gmp.Option{{ID: "config-1", Name: "Full and fast"}},
			PortLists:   []gmp.Option{{ID: "ports-1", Name: "All IANA assigned TCP"}},
		}},
		Syncer: syncer,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.SetMCPAllowWrite(context.Background(), allowWrite); err != nil {
		t.Fatal(err)
	}
	if token != "" {
		if err := repository.SetMCPTokenHash(context.Background(), mcpTokenHash(token)); err != nil {
			t.Fatal(err)
		}
	}
	server := httptest.NewServer(application.Handler())
	t.Cleanup(server.Close)
	return &mcpTestApp{t: t, server: server, repository: repository, syncer: syncer}
}

type mcpReply struct {
	Status int
	Result map[string]any `json:"result"`
	Error  *rpcError      `json:"error"`
}

// post sends one JSON-RPC message with the given extra headers.
func (a *mcpTestApp) post(headers map[string]string, message map[string]any) mcpReply {
	a.t.Helper()
	body, err := json.Marshal(message)
	if err != nil {
		a.t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, a.server.URL+"/mcp", bytes.NewReader(body))
	if err != nil {
		a.t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+testMCPToken)
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		a.t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	reply := mcpReply{Status: response.StatusCode}
	raw, _ := io.ReadAll(response.Body)
	if strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(raw, &reply); err != nil {
			a.t.Fatalf("decoding %q: %v", raw, err)
		}
	}
	return reply
}

// call runs a tool and returns its text and whether it reported an error.
func (a *mcpTestApp) call(name string, arguments map[string]any) (string, bool) {
	a.t.Helper()
	reply := a.post(nil, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": arguments},
	})
	if reply.Error != nil {
		a.t.Fatalf("%s: protocol error %+v", name, reply.Error)
	}
	content := reply.Result["content"].([]any)[0].(map[string]any)
	return content["text"].(string), reply.Result["isError"].(bool)
}

// ok runs a tool that must succeed and decodes its JSON result.
func (a *mcpTestApp) ok(name string, arguments map[string]any) map[string]any {
	a.t.Helper()
	text, failed := a.call(name, arguments)
	if failed {
		a.t.Fatalf("%s failed: %s", name, text)
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(text), &result); err != nil {
		a.t.Fatalf("%s returned %q: %v", name, text, err)
	}
	return result
}

func TestMCPDisabledWithoutToken(t *testing.T) {
	app := newMCPTestApp(t, "", true)
	reply := app.post(nil, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	if reply.Status != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", reply.Status)
	}
}

func TestMCPTransportGuards(t *testing.T) {
	app := newMCPTestApp(t, testMCPToken, false)
	ping := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}

	if response, err := http.Get(app.server.URL + "/mcp"); err != nil || response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %v, %v; want 405", response, err)
	}
	if reply := app.post(map[string]string{"Origin": "https://attacker.example"}, ping); reply.Status != http.StatusForbidden {
		t.Fatalf("foreign origin status = %d, want 403", reply.Status)
	}
	if reply := app.post(nil, ping); reply.Status != http.StatusOK || reply.Error != nil {
		t.Fatalf("ping = %+v", reply)
	}
	trailing, err := http.NewRequest(http.MethodPost, app.server.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"} {}`))
	if err != nil {
		t.Fatal(err)
	}
	trailing.Header.Set("Authorization", "Bearer "+testMCPToken)
	if response, err := http.DefaultClient.Do(trailing); err != nil || response.StatusCode != http.StatusBadRequest {
		t.Fatalf("trailing data = %v, %v; want 400", response, err)
	}
	if reply := app.post(nil, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); reply.Status != http.StatusAccepted {
		t.Fatalf("notification status = %d, want 202", reply.Status)
	}
	// Wrong tokens are rejected and then rate limited per client.
	for attempt := 1; attempt <= loginClientFailures+1; attempt++ {
		want := http.StatusUnauthorized
		if attempt > loginClientFailures {
			want = http.StatusTooManyRequests
		}
		if reply := app.post(map[string]string{"Authorization": "Bearer wrong"}, ping); reply.Status != want {
			t.Fatalf("attempt %d status = %d, want %d", attempt, reply.Status, want)
		}
	}
	if reply := app.post(nil, ping); reply.Status != http.StatusOK {
		t.Fatalf("valid token after failures status = %d, want 200", reply.Status)
	}
}

func TestMCPProtocolVersions(t *testing.T) {
	app := newMCPTestApp(t, testMCPToken, false)

	legacy := app.post(nil, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"protocolVersion": "2025-06-18"},
	})
	if legacy.Result["protocolVersion"] != "2025-06-18" {
		t.Fatalf("initialize = %+v", legacy)
	}
	if reply := app.post(nil, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "nope"}); reply.Status != http.StatusOK || reply.Error.Code != rpcMethodNotFound {
		t.Fatalf("legacy unknown method = %+v", reply)
	}

	if reply := app.post(map[string]string{"MCP-Protocol-Version": "1900-01-01"}, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}); reply.Status != http.StatusBadRequest || reply.Error.Code != rpcUnsupportedVersion {
		t.Fatalf("unsupported version = %+v", reply)
	}

	modern := func(method, headerMethod string) mcpReply {
		return app.post(
			map[string]string{"MCP-Protocol-Version": mcpModernVersion, "Mcp-Method": headerMethod},
			map[string]any{
				"jsonrpc": "2.0", "id": 1, "method": method,
				"params": map[string]any{"_meta": map[string]any{mcpProtocolMeta: mcpModernVersion}},
			},
		)
	}
	if reply := modern("server/discover", "server/discover"); reply.Result["resultType"] != "complete" || reply.Result["supportedVersions"] == nil {
		t.Fatalf("discover = %+v", reply)
	}
	if reply := modern("tools/list", "ping"); reply.Status != http.StatusBadRequest || reply.Error.Code != rpcHeaderMismatch {
		t.Fatalf("header mismatch = %+v", reply)
	}
	if reply := modern("nope", "nope"); reply.Status != http.StatusNotFound || reply.Error.Code != rpcMethodNotFound {
		t.Fatalf("modern unknown method = %+v", reply)
	}
}

func TestMCPToolDefinitions(t *testing.T) {
	seen := make(map[string]bool)
	for _, tool := range mcpTools {
		if tool.name == "" || tool.description == "" || tool.call == nil || seen[tool.name] {
			t.Errorf("tool %q is incomplete or duplicated", tool.name)
		}
		seen[tool.name] = true
		if tool.destructive && !tool.write {
			t.Errorf("tool %q is destructive but not marked write", tool.name)
		}
		for _, field := range tool.input {
			switch field.kind {
			case "string", "integer", "boolean", "object", "strings", "integers":
			default:
				t.Errorf("tool %q field %q has unknown kind %q", tool.name, field.name, field.kind)
			}
		}
	}
}

func TestMCPReadOnlyModeHidesWriteTools(t *testing.T) {
	app := newMCPTestApp(t, testMCPToken, false)
	reply := app.post(nil, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	names := make(map[string]bool)
	for _, tool := range reply.Result["tools"].([]any) {
		names[tool.(map[string]any)["name"].(string)] = true
	}
	if !names["list_customers"] || !names["preview_customer"] || names["apply_customer"] || names["delete_customer"] {
		t.Fatalf("read-only tool list = %v", names)
	}
	call := app.post(nil, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "sync_customers", "arguments": map[string]any{}},
	})
	if call.Error == nil || call.Error.Code != rpcInvalidParams || app.syncer.count.Load() != 0 {
		t.Fatalf("write tool in read-only mode = %+v", call)
	}
}

func TestMCPCustomerLifecycle(t *testing.T) {
	app := newMCPTestApp(t, testMCPToken, true)

	if text, failed := app.call("preview_customer", map[string]any{"name": "Example One"}); !failed || !strings.Contains(text, "at least one") {
		t.Fatalf("preview without networks = %q, failed=%v", text, failed)
	}
	created := app.ok("preview_customer", map[string]any{
		"name":        "Example One",
		"description": "first description",
		"tags":        []string{"alpha", "beta"},
		"networks":    []string{"10.1.0.0/24", "8.8.8.8 # resolver"},
	})
	if created["targets"].(float64) != 2 || created["preview_token"] == "" {
		t.Fatalf("preview = %v", created)
	}
	app.ok("apply_customer", map[string]any{"preview_token": created["preview_token"]})
	if app.syncer.count.Load() == 0 {
		t.Fatal("apply_customer did not trigger reconciliation")
	}

	values, err := app.repository.Customers(context.Background(), false)
	if err != nil || len(values) != 1 {
		t.Fatalf("customers = %v, %v", values, err)
	}
	customerID := values[0].ID
	if text, _ := app.call("list_customers", nil); !strings.Contains(text, customerID) {
		t.Fatalf("list_customers = %s", text)
	}

	// A partial update keeps the fields it does not mention.
	update := app.ok("preview_customer", map[string]any{"customer_id": customerID, "description": "second description"})
	app.ok("apply_customer", map[string]any{"customer_id": customerID, "preview_token": update["preview_token"]})
	updated, err := app.repository.Customer(context.Background(), customerID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Description != "second description" || len(updated.Networks) != 2 || len(updated.Tags) != 2 {
		t.Fatalf("updated customer = %+v", updated)
	}
	// The first token was made for an older revision and must not apply again.
	if text, failed := app.call("apply_customer", map[string]any{"customer_id": customerID, "preview_token": update["preview_token"]}); !failed {
		t.Fatalf("stale preview applied: %s", text)
	}

	if text, failed := app.call("delete_customer", map[string]any{"customer_id": customerID, "confirm_name": "Other"}); !failed {
		t.Fatalf("delete with wrong name succeeded: %s", text)
	}
	app.ok("delete_customer", map[string]any{"customer_id": customerID, "confirm_name": "Example One"})
	if text, failed := app.call("get_customer", map[string]any{"customer_id": customerID}); !failed {
		t.Fatalf("deleted customer still readable: %s", text)
	}

	events, err := app.repository.AuditEvents(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	audited := 0
	for _, event := range events {
		if event.Action == "mcp_call" && event.ResourceName == "delete_customer" {
			audited++
		}
	}
	if audited != 2 {
		t.Fatalf("delete_customer audit events = %d, want 2", audited)
	}
}

func TestMCPSettingsNeverExposeTokenCipher(t *testing.T) {
	app := newMCPTestApp(t, testMCPToken, true)
	if err := app.repository.UpdateHookwiseSettings(context.Background(), customer.HookwiseSettings{
		Enabled: true, Endpoint: "https://hookwise.example/w/1", TokenCipher: "secret-cipher-text",
	}); err != nil {
		t.Fatal(err)
	}
	text, failed := app.call("get_settings", nil)
	if failed || strings.Contains(text, "secret-cipher-text") || strings.Contains(text, "hookwise.example") {
		t.Fatalf("get_settings = %s (failed=%v)", text, failed)
	}

	// Omitted defaults keep their value; only the timezone changes.
	app.ok("update_settings", map[string]any{"scanner_id": "scanner-1", "scan_config_id": "config-1", "port_list_id": "ports-1"})
	app.ok("update_settings", map[string]any{"timezone": "Europe/Berlin"})
	settings, err := app.repository.Settings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if settings.Timezone != "Europe/Berlin" || settings.Scanner.ID != "scanner-1" {
		t.Fatalf("settings = %+v", settings)
	}
	if text, failed := app.call("update_settings", map[string]any{"timezone": "Nowhere/Invalid"}); !failed {
		t.Fatalf("invalid timezone accepted: %s", text)
	}
}

func TestMCPPageListsTools(t *testing.T) {
	app := newTestWebApp(t)
	login(t, app)
	response, err := app.client.Get(app.server.URL + "/mcp-server")
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, response)
	for _, want := range []string{"DISABLED", "delete_customer", "destructive", `href="/mcp-server"`} {
		if !strings.Contains(body, want) {
			t.Errorf("MCP page is missing %q", want)
		}
	}

	// A generated token is shown once, works at once, and stops working when revoked.
	body = readBody(t, postForm(t, app, "/mcp-server/token", nil))
	match := regexp.MustCompile(`<code>([0-9a-f]{64})</code>`).FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("generated token missing: %s", body)
	}
	ping := func() int {
		request, err := http.NewRequest(http.MethodPost, app.server.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+match[1])
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		return response.StatusCode
	}
	if status := ping(); status != http.StatusOK {
		t.Errorf("ping with generated token = %d, want 200", status)
	}
	// The access switch is read on every request, so it applies without a new token.
	if body := readBody(t, postForm(t, app, "/mcp-server/access", url.Values{"write": {"on"}})); !strings.Contains(body, "Make read only") {
		t.Errorf("access switch did not enable changes: %s", body)
	}
	if allow, err := app.repository.MCPAllowWrite(context.Background()); err != nil || !allow {
		t.Errorf("stored access = %v, %v", allow, err)
	}
	if body := readBody(t, postForm(t, app, "/mcp-server/access", nil)); !strings.Contains(body, "Allow read and write") {
		t.Errorf("access switch did not return to read only: %s", body)
	}
	if body := readBody(t, postForm(t, app, "/mcp-server/token/revoke", nil)); strings.Contains(body, match[1]) {
		t.Error("token is shown again after the first page")
	}
	if status := ping(); status != http.StatusNotFound {
		t.Errorf("ping after revoke = %d, want 404", status)
	}
}

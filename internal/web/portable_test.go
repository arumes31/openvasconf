package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"openvasconf/internal/customer"
)

var importPreviewTokenPattern = regexp.MustCompile(`name="preview_token" value="([^"]+)"`)

func TestConfigurationExportImportLifecycle(t *testing.T) {
	app := newTestWebApp(t)
	login(t, app)
	seed := customer.Customer{
		ID: "portable-existing", Name: "portable", SafeName: "portable",
		ConnectWiseCustomerName: "Acme Europe GmbH",
		Description:             "before import", Tags: []string{"production"},
		ScheduleWeekday: 2, ScheduleMinute: 9 * 60, Timezone: "Europe/Vienna",
		Networks: []customer.Network{{
			ID: "portable-network", CustomerID: "portable-existing", Input: "10.50.0.0/24",
			Prefix: "10.50.0.0/24", Class: "PrivateIP",
		}},
	}
	if err := app.repository.CreateCustomer(t.Context(), seed); err != nil {
		t.Fatal(err)
	}

	response, err := app.client.Get(app.server.URL + "/export")
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(response.Header.Get("Content-Disposition"), "openvasconf-export.json") {
		t.Fatalf("export response = %d, %q", response.StatusCode, response.Header.Get("Content-Disposition"))
	}
	var document customer.ExportDocument
	if err := json.NewDecoder(response.Body).Decode(&document); err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if len(document.Customers) != 1 ||
		document.Customers[0].ConnectWiseCustomerName != seed.ConnectWiseCustomerName {
		t.Fatalf("exported document = %#v", document)
	}
	document.Customers[0].Description = "updated through import"
	document.Customers = append(document.Customers, customer.ExportCustomer{
		Name: "portable-new", ConnectWiseCustomerName: "New Customer GmbH",
		Tags: []string{"new"}, Networks: []string{"7.7.7.9"},
		ScheduleWeekday: 3, ScheduleMinute: 10 * 60, Timezone: "UTC",
	})
	payload, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}

	response = postImportFile(t, app, payload)
	body := readBody(t, response)
	if response.StatusCode != http.StatusOK || !strings.Contains(body, "Apply validated import") {
		t.Fatalf("import preview status = %d: %s", response.StatusCode, body)
	}
	match := importPreviewTokenPattern.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("preview token missing: %s", body)
	}
	response = postForm(t, app, "/import/apply", mapValues(map[string]string{"preview_token": match[1]}))
	_ = readBody(t, response)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("import apply final status = %d", response.StatusCode)
	}
	values, err := app.repository.Customers(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 2 || app.syncer.count.Load() != 1 {
		t.Fatalf("customers = %d, sync triggers = %d", len(values), app.syncer.count.Load())
	}
	foundUpdated := false
	for _, value := range values {
		if value.ID == seed.ID {
			foundUpdated = value.Description == "updated through import" && value.DesiredRevision == 2
		}
	}
	if !foundUpdated {
		t.Error("existing customer was not updated by import")
	}

	// A row matched by name must not take an id another row already uses.
	clash := document
	clash.Customers = []customer.ExportCustomer{document.Customers[0], document.Customers[0]}
	clash.Customers[0].ID, clash.Customers[0].Name = "", seed.Name
	clash.Customers[1].Name = "portable-renamed"
	clashPayload, err := json.Marshal(clash)
	if err != nil {
		t.Fatal(err)
	}
	if body := readBody(t, postImportFile(t, app, clashPayload)); !strings.Contains(body, "duplicate imported customer id") {
		t.Errorf("import with a name-matched id clash was accepted: %s", body)
	}

	response = postForm(t, app, "/import/apply", mapValues(map[string]string{"preview_token": match[1]}))
	if body := readBody(t, response); !strings.Contains(body, "already used") {
		t.Errorf("replayed import confirmation was accepted: %s", body)
	}
	if err := app.repository.SoftDeleteCustomer(t.Context(), seed.ID); err != nil {
		t.Fatal(err)
	}
	response = postImportFile(t, app, payload)
	if body := readBody(t, response); !strings.Contains(body, "conflicts with a deleted customer") {
		t.Errorf("import over a deleted customer was accepted: %s", body)
	}
	document.Customers[0].ID = "bad/id"
	if err := document.Validate(); err == nil {
		t.Error("Validate() accepted a customer id with a path separator")
	}
}

func TestImportPreviewRejectsMissingAndInvalidFiles(t *testing.T) {
	app := newTestWebApp(t)
	login(t, app)

	response := postForm(t, app, "/import/preview", nil)
	if body := readBody(t, response); !strings.Contains(body, "choose an openvasconf JSON export") {
		t.Fatalf("missing-file response = %s", body)
	}
	response = postImportFile(t, app, []byte(`{"unknown":true}`))
	if body := readBody(t, response); !strings.Contains(body, "invalid import file") {
		t.Fatalf("invalid-file response = %s", body)
	}
	response = postForm(t, app, "/import/apply", mapValues(map[string]string{"preview_token": "invalid"}))
	if body := readBody(t, response); !strings.Contains(body, "import confirmation is invalid, expired, or already used") {
		t.Fatalf("invalid-token response = %s", body)
	}
}

func TestImportConfirmationIsSingleUseAndBounded(t *testing.T) {
	t.Parallel()

	server := &Server{}
	document := customer.ExportDocument{Version: customer.ExportVersion, Timezone: "UTC"}
	token, err := server.holdImport(document)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.takeImport(token); err != nil {
		t.Fatalf("takeImport(first) error = %v", err)
	}
	if _, err := server.takeImport(token); err == nil {
		t.Error("takeImport(second) accepted a used confirmation")
	}
	if _, err := server.takeImport("unknown"); err == nil {
		t.Error("takeImport(unknown) error = nil")
	}

	expired, err := server.holdImport(document)
	if err != nil {
		t.Fatal(err)
	}
	server.pendingImports[expired] = pendingImport{document: document, expiresAt: time.Now().Add(-time.Second)}
	if _, err := server.takeImport(expired); err == nil {
		t.Error("takeImport(expired) error = nil")
	}

	tokens := make([]string, 0, maxPendingImports+1)
	for range maxPendingImports + 1 {
		held, holdErr := server.holdImport(document)
		if holdErr != nil {
			t.Fatal(holdErr)
		}
		tokens = append(tokens, held)
		time.Sleep(time.Millisecond)
	}
	if len(server.pendingImports) != maxPendingImports {
		t.Fatalf("pending imports = %d, want %d", len(server.pendingImports), maxPendingImports)
	}
	if _, err := server.takeImport(tokens[0]); err == nil {
		t.Error("the oldest pending import was not dropped")
	}
	if _, err := server.takeImport(tokens[len(tokens)-1]); err != nil {
		t.Errorf("newest pending import error = %v", err)
	}
}

func TestImportAcceptsLargeExportOnlyWhenSignedIn(t *testing.T) {
	app := newTestWebApp(t)
	document := customer.ExportDocument{
		Version: customer.ExportVersion, Timezone: "UTC",
		SchedulePolicy: customer.SchedulePolicy{Weekdays: []int{1, 2, 3, 4, 5}, StartMinute: 0, EndMinute: 1439},
	}
	for index := range 2500 {
		document.Customers = append(document.Customers, customer.ExportCustomer{
			Name: fmt.Sprintf("bulk-import-%04d", index), Description: strings.Repeat("d", 200),
			Networks:        []string{fmt.Sprintf("10.%d.%d.0/24", index/256, index%256)},
			ScheduleWeekday: 1, ScheduleMinute: 60, Timezone: "UTC",
		})
	}
	payload, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) <= 1<<20 {
		t.Fatalf("payload = %d bytes, want more than 1 MiB", len(payload))
	}

	// Before login the normal 1 MiB limit applies.
	if response, getErr := app.client.Get(app.server.URL + "/login"); getErr != nil {
		t.Fatal(getErr)
	} else {
		_ = readBody(t, response)
	}
	if response := postImportFile(t, app, payload); response.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("anonymous large upload status = %d, want 413", response.StatusCode)
	}
	login(t, app)
	response := postImportFile(t, app, payload)
	body := readBody(t, response)
	match := importPreviewTokenPattern.FindStringSubmatch(body)
	if response.StatusCode != http.StatusOK || len(match) != 2 || len(match[1]) > 64 {
		t.Fatalf("large import preview status = %d, token %q", response.StatusCode, match)
	}
	response = postForm(t, app, "/import/apply", mapValues(map[string]string{"preview_token": match[1]}))
	_ = readBody(t, response)
	values, err := app.repository.Customers(t.Context(), false)
	if err != nil || len(values) != 2500 {
		t.Fatalf("customers after large import = %d, error %v", len(values), err)
	}
}

func TestImportedCustomerRejectsInvalidNetwork(t *testing.T) {
	t.Parallel()

	value := customer.ExportCustomer{
		Name: "invalid-network", Networks: []string{"not-a-network"},
		ScheduleWeekday: 1, ScheduleMinute: 60, Timezone: "UTC",
	}
	if _, err := importedCustomer(value); err == nil {
		t.Fatal("importedCustomer() error = nil")
	}
}

func postImportFile(t *testing.T, app testWebApp, payload []byte) *http.Response {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("configuration", "configuration.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("csrf_token", csrfCookie(t, app)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, app.server.URL+"/import/preview", &body)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", writer.FormDataContentType())
	response, err := app.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

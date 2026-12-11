package gmp

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestClientOptions(t *testing.T) {
	t.Parallel()

	responses := []string{
		`<get_scanners_response status="200" status_text="OK">` +
			`<scanner id="scanner-1"><name>OpenVAS Default</name></scanner></get_scanners_response>`,
		`<get_configs_response status="200" status_text="OK">` +
			`<config id="config-1"><name>Full and fast</name></config></get_configs_response>`,
		`<get_port_lists_response status="200" status_text="OK">` +
			`<port_list id="ports-1"><name>All IANA assigned TCP</name></port_list>` +
			`</get_port_lists_response>`,
	}
	client := fakeClient(t, responses, nil)

	options, err := client.Options(t.Context())
	if err != nil {
		t.Fatalf("Options() error = %v", err)
	}
	if len(options.Scanners) != 1 || options.Scanners[0].ID != "scanner-1" {
		t.Errorf("scanners = %#v", options.Scanners)
	}
	if len(options.ScanConfigs) != 1 || options.ScanConfigs[0].Name != "Full and fast" {
		t.Errorf("scan configs = %#v", options.ScanConfigs)
	}
	if len(options.PortLists) != 1 || options.PortLists[0].ID != "ports-1" {
		t.Errorf("port lists = %#v", options.PortLists)
	}
}

func TestClientCreateTargetEscapesAndJoinsHosts(t *testing.T) {
	t.Parallel()

	requests := make(chan observedRequest, 2)
	client := fakeClient(
		t,
		[]string{`<create_target_response status="201" status_text="OK, resource created" id="target-1"/>`},
		requests,
	)
	id, err := client.CreateTarget(t.Context(), Target{
		Name:       `A & B`,
		Comment:    `owned <safely>`,
		Hosts:      []string{"10.0.0.0/24", "10.0.1.0/24"},
		PortListID: "port-list",
		AliveTest:  AliveTestConsiderAlive,
	})
	if err != nil {
		t.Fatalf("CreateTarget() error = %v", err)
	}
	if id != "target-1" {
		t.Errorf("id = %q, want target-1", id)
	}
	request := <-requests
	if request.Name != "create_target" {
		t.Fatalf("request name = %q", request.Name)
	}
	for _, expected := range []string{
		"<name>A &amp; B</name>",
		"<comment>owned &lt;safely&gt;</comment>",
		"<hosts>10.0.0.0/24,10.0.1.0/24</hosts>",
		"<alive_tests>Consider Alive</alive_tests>",
		`<port_list id="port-list"></port_list>`,
	} {
		if !strings.Contains(request.XML, expected) {
			t.Errorf("request XML %q does not contain %q", request.XML, expected)
		}
	}
}

func TestClientModifyTargetIncludesExcludeHosts(t *testing.T) {
	t.Parallel()

	requests := make(chan observedRequest, 1)
	client := fakeClient(
		t,
		[]string{`<modify_target_response status="200" status_text="OK"/>`},
		requests,
	)
	if err := client.ModifyTarget(t.Context(), "target-1", Target{
		Name:       "changed",
		Comment:    "owned",
		Hosts:      []string{"10.0.0.1"},
		PortListID: "port-list",
		AliveTest:  AliveTestConsiderAlive,
	}); err != nil {
		t.Fatalf("ModifyTarget() error = %v", err)
	}
	request := <-requests
	if request.Name != "modify_target" ||
		!strings.Contains(request.XML, `<exclude_hosts></exclude_hosts>`) ||
		!strings.Contains(
			request.XML,
			`<alive_tests>Consider Alive</alive_tests>`,
		) {
		t.Errorf("modify target request = %#v", request)
	}
}

func TestClientCreateTargetOmitsAliveTestsByDefault(t *testing.T) {
	t.Parallel()

	requests := make(chan observedRequest, 1)
	client := fakeClient(
		t,
		[]string{`<create_target_response status="201" status_text="OK" id="target-1"/>`},
		requests,
	)
	if _, err := client.CreateTarget(t.Context(), Target{
		Name:       "private",
		Hosts:      []string{"10.0.0.1"},
		PortListID: "port-list",
	}); err != nil {
		t.Fatalf("CreateTarget() error = %v", err)
	}
	request := <-requests
	if strings.Contains(request.XML, "alive_tests") {
		t.Errorf("create target request unexpectedly overrides alive tests: %q", request.XML)
	}
}

func TestClientDeleteUsesTrash(t *testing.T) {
	t.Parallel()

	requests := make(chan observedRequest, 2)
	client := fakeClient(
		t,
		[]string{`<delete_task_response status="200" status_text="OK"/>`},
		requests,
	)
	if err := client.DeleteTask(t.Context(), "task-1"); err != nil {
		t.Fatalf("DeleteTask() error = %v", err)
	}
	request := <-requests
	if !strings.Contains(request.XML, `task_id="task-1"`) ||
		!strings.Contains(request.XML, `ultimate="0"`) {
		t.Errorf("delete request = %q", request.XML)
	}
}

func TestClientProtocolError(t *testing.T) {
	t.Parallel()

	client := fakeClient(
		t,
		[]string{`<get_version_response status="400" status_text="Invalid request"/>`},
		nil,
	)
	_, err := client.Ping(t.Context())
	var protocolError *ProtocolError
	if !errors.As(err, &protocolError) || protocolError.Status != "400" {
		t.Fatalf("Ping() error = %v", err)
	}
}

func TestClientRefreshesDeadlineWhileResponseStreams(t *testing.T) {
	t.Parallel()

	const idleTimeout = 150 * time.Millisecond
	responseChunks := []string{
		`<get_version_response `,
		`status="200" `,
		`status_text="OK">`,
		`<version>22.7</version>`,
		`</get_version_response>`,
	}
	dial := func(_ context.Context, _, _ string) (net.Conn, error) {
		clientSide, serverSide := net.Pipe()
		go func() {
			defer func() { _ = serverSide.Close() }()
			decoder := xml.NewDecoder(serverSide)
			for requestIndex := range 2 {
				var request struct{ XMLName xml.Name }
				if err := decoder.Decode(&request); err != nil {
					return
				}
				if requestIndex == 0 {
					_, _ = serverSide.Write([]byte(
						`<authenticate_response status="200" status_text="OK"/>`,
					))
					continue
				}
				for _, chunk := range responseChunks {
					time.Sleep(50 * time.Millisecond)
					if _, err := serverSide.Write([]byte(chunk)); err != nil {
						return
					}
				}
			}
		}()
		return clientSide, nil
	}
	client := NewWithDialer("admin", "secret", idleTimeout, dial)

	version, err := client.Ping(t.Context())
	if err != nil {
		t.Fatalf("Ping() streaming response error = %v", err)
	}
	if version != "22.7" {
		t.Errorf("Ping() version = %q, want 22.7", version)
	}
}

func TestClientIdleResponseStillTimesOut(t *testing.T) {
	t.Parallel()

	dial := func(_ context.Context, _, _ string) (net.Conn, error) {
		clientSide, serverSide := net.Pipe()
		go func() {
			defer func() { _ = serverSide.Close() }()
			var request struct{ XMLName xml.Name }
			_ = xml.NewDecoder(serverSide).Decode(&request)
			time.Sleep(250 * time.Millisecond)
		}()
		return clientSide, nil
	}
	client := NewWithDialer("admin", "secret", 50*time.Millisecond, dial)

	_, err := client.Ping(t.Context())
	if err == nil {
		t.Fatal("Ping() idle response error = nil, want timeout")
	}
	var networkError net.Error
	if !errors.As(err, &networkError) || !networkError.Timeout() {
		t.Fatalf("Ping() idle response error = %v, want network timeout", err)
	}
}

func TestClientFindResourceByOwnershipMarker(t *testing.T) {
	t.Parallel()

	requests := make(chan observedRequest, 2)
	client := fakeClient(
		t,
		[]string{`<get_tasks_response status="200" status_text="OK">` +
			`<task id="foreign"><name>foreign</name><comment>someone else</comment></task>` +
			`<task id="owned"><name>managed</name>` +
			`<comment>openvasconf:v1;customer=customer-id</comment></task>` +
			`</get_tasks_response>`},
		requests,
	)
	resourceID, found, err := client.FindResource(
		t.Context(),
		"task",
		"openvasconf:v1;customer=customer-id",
	)
	if err != nil {
		t.Fatalf("FindResource() error = %v", err)
	}
	if !found || resourceID != "owned" {
		t.Errorf("FindResource() = %q, %t; want owned, true", resourceID, found)
	}
	request := <-requests
	if request.Name != "get_tasks" ||
		!strings.Contains(request.XML, `filter="first=1 rows=500"`) {
		t.Errorf("find request = %#v", request)
	}
}

func TestClientPaginatesResourceLists(t *testing.T) {
	t.Parallel()

	var firstPage strings.Builder
	firstPage.WriteString(`<get_tasks_response status="200" status_text="OK">`)
	for index := range listPageSize {
		_, _ = fmt.Fprintf(
			&firstPage,
			`<task id="task-%d"><comment>foreign</comment></task>`,
			index,
		)
	}
	firstPage.WriteString(`</get_tasks_response>`)
	responses := []string{
		firstPage.String(),
		`<get_tasks_response status="200" status_text="OK">` +
			`<task id="owned"><comment>openvasconf:owned</comment></task>` +
			`</get_tasks_response>`,
	}
	requests := make(chan observedRequest, 2)
	client := fakeClient(t, responses, requests)

	resourceID, found, err := client.FindResource(t.Context(), "task", "openvasconf:owned")
	if err != nil {
		t.Fatalf("FindResource() error = %v", err)
	}
	if !found || resourceID != "owned" {
		t.Fatalf("FindResource() = %q, %t; want owned, true", resourceID, found)
	}
	firstRequest := <-requests
	secondRequest := <-requests
	if !strings.Contains(firstRequest.XML, `filter="first=1 rows=500"`) {
		t.Errorf("first request = %q", firstRequest.XML)
	}
	if !strings.Contains(secondRequest.XML, `filter="first=501 rows=500"`) {
		t.Errorf("second request = %q", secondRequest.XML)
	}
}

type observedRequest struct {
	Name string
	XML  string
}

func fakeClient(t *testing.T, responses []string, requests chan<- observedRequest) *Client {
	t.Helper()
	var mu sync.Mutex
	used := make([]bool, len(responses))
	// Each response is used once. A command gets the first unused response named
	// after it, so parallel calls can arrive in any order; otherwise the next one.
	respond := func(command string) string {
		mu.Lock()
		defer mu.Unlock()
		pick := slices.IndexFunc(responses, func(response string) bool {
			return strings.HasPrefix(response, "<"+command+"_response")
		})
		for index, response := range responses {
			if pick >= 0 && index < pick {
				continue
			}
			if !used[index] && (pick < 0 || strings.HasPrefix(response, "<"+command+"_response")) {
				used[index] = true
				return response
			}
		}
		t.Errorf("no unused fake response for %s", command)
		return ""
	}
	dial := func(_ context.Context, _, _ string) (net.Conn, error) {
		clientSide, serverSide := net.Pipe()
		go serveFakeGMP(t, serverSide, respond, requests)
		return clientSide, nil
	}
	return NewWithDialer("admin", "secret", time.Second, dial)
}

func serveFakeGMP(
	t *testing.T,
	connection net.Conn,
	respond func(command string) string,
	requests chan<- observedRequest,
) {
	t.Helper()
	defer func() {
		if err := connection.Close(); err != nil {
			t.Errorf("fake server close error = %v", err)
		}
	}()
	decoder := xml.NewDecoder(connection)
	for index := range 2 {
		var request struct {
			XMLName    xml.Name
			Attributes []xml.Attr `xml:",any,attr"`
			InnerXML   string     `xml:",innerxml"`
		}
		if err := decoder.Decode(&request); err != nil {
			t.Errorf("fake server decode error = %v", err)
			return
		}
		if index == 0 {
			_, _ = connection.Write([]byte(
				`<authenticate_response status="200" status_text="OK"/>`,
			))
			continue
		}
		encoded, err := xml.Marshal(request)
		if err != nil {
			t.Errorf("fake server marshal error = %v", err)
			return
		}
		if requests != nil {
			requests <- observedRequest{Name: request.XMLName.Local, XML: string(encoded)}
		}
		_, _ = connection.Write([]byte(respond(request.XMLName.Local)))
	}
}

func TestClientStopTask(t *testing.T) {
	t.Parallel()

	requests := make(chan observedRequest, 1)
	client := fakeClient(
		t,
		[]string{`<stop_task_response status="200" status_text="OK"/>`},
		requests,
	)
	if err := client.StopTask(t.Context(), "task-1"); err != nil {
		t.Fatalf("StopTask() error = %v", err)
	}
	request := <-requests
	if request.Name != "stop_task" || !strings.Contains(request.XML, `task_id="task-1"`) {
		t.Errorf("stop request = %#v", request)
	}
}

func TestClientStopTaskProtocolError(t *testing.T) {
	t.Parallel()

	client := fakeClient(
		t,
		[]string{`<stop_task_response status="404" status_text="Not found"/>`},
		nil,
	)
	err := client.StopTask(t.Context(), "missing")
	var protocolError *ProtocolError
	if !errors.As(err, &protocolError) || protocolError.Status != "404" {
		t.Fatalf("StopTask() error = %v", err)
	}
}

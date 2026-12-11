package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"openvasconf/internal/gmp"
	"openvasconf/internal/store"
)

type operationalGreenbone interface {
	Feeds(ctx context.Context) ([]gmp.Feed, error)
	Tasks(ctx context.Context) ([]gmp.TaskStatus, error)
	StartTask(ctx context.Context, taskID string) (string, error)
	StopTask(ctx context.Context, taskID string) error
	InspectResource(ctx context.Context, kind, resourceID string) (gmp.ResourceDetails, error)
}

type driftItem struct {
	Kind     string `json:"kind"`
	Class    string `json:"class,omitempty"`
	Sequence int    `json:"sequence,omitempty"`
	State    string `json:"state"`
	Detail   string `json:"detail"`
}

func (s *Server) operations(ctx context.Context) operationsView {
	started := time.Now()
	_, err := s.greenbone.Ping(ctx)
	result := operationsView{Latency: time.Since(started), CheckedAt: time.Now().UTC()}
	if err != nil {
		result.Error = "Greenbone connection failed"
		return result
	}
	operations, ok := s.greenbone.(operationalGreenbone)
	if !ok {
		result.Error = "Operational GMP methods are unavailable"
		return result
	}
	// Each query authenticates its own GMP connection, so they run in parallel.
	var feedsErr, tasksErr error
	var wait sync.WaitGroup
	wait.Go(func() { result.Feeds, feedsErr = operations.Feeds(ctx) })
	wait.Go(func() { result.Tasks, tasksErr = operations.Tasks(ctx) })
	wait.Wait()
	if feedsErr != nil {
		result.Error = "Feed status unavailable: " + feedsErr.Error()
		return result
	}
	if tasksErr != nil {
		result.Error = "Task status unavailable: " + tasksErr.Error()
		return result
	}
	for _, task := range result.Tasks {
		switch strings.ToLower(task.Status) {
		case "running", "requested", "queued", "processing":
			result.ActiveTasks = append(result.ActiveTasks, task)
		}
	}
	return result
}

func (s *Server) apiOperations(response http.ResponseWriter, request *http.Request) {
	ctx, cancel := context.WithTimeout(request.Context(), 12*time.Second)
	defer cancel()
	// Only complete answers are cached, so a failure is retried on the next load.
	result, err := s.operationsCache.get(ctx, gmpOperationsTTL, func(ctx context.Context) (operationsView, error) {
		result := s.operations(ctx)
		if result.Error != "" {
			return result, errors.New(result.Error)
		}
		return result, nil
	})
	if err != nil && result.Error == "" {
		result.Error = "Greenbone status unavailable: " + err.Error()
	}
	status := http.StatusOK
	if result.Error != "" {
		status = http.StatusServiceUnavailable
	}
	writeJSON(response, status, result)
}

func (s *Server) settingsTest(response http.ResponseWriter, request *http.Request) {
	ctx, cancel := context.WithTimeout(request.Context(), 12*time.Second)
	defer cancel()
	result := s.operations(ctx)
	if result.Error != "" {
		http.Redirect(response, request, "/settings?connection=failed", http.StatusSeeOther)
		return
	}
	http.Redirect(response, request, "/settings?connection=ok", http.StatusSeeOther)
}

func (s *Server) startScan(response http.ResponseWriter, request *http.Request) {
	task, customerID, ok := s.verifiedTask(response, request)
	if !ok {
		return
	}
	operations, castable := s.greenbone.(operationalGreenbone)
	if !castable {
		http.Error(response, "scan start is unavailable", http.StatusServiceUnavailable)
		return
	}
	if _, err := operations.StartTask(request.Context(), task.GVMID); err != nil {
		http.Error(response, "Greenbone rejected the scan start", http.StatusBadGateway)
		return
	}
	s.operationsCache.reset()
	// #nosec G710 -- customerNoticeURL always returns an encoded same-origin path.
	http.Redirect(response, request, customerNoticeURL(customerID, "scan-started"), http.StatusSeeOther)
}

func (s *Server) stopScan(response http.ResponseWriter, request *http.Request) {
	task, customerID, ok := s.verifiedTask(response, request)
	if !ok {
		return
	}
	operations, castable := s.greenbone.(operationalGreenbone)
	if !castable {
		http.Error(response, "scan stop is unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := operations.StopTask(request.Context(), task.GVMID); err != nil {
		http.Error(response, "Greenbone rejected the scan stop", http.StatusBadGateway)
		return
	}
	s.operationsCache.reset()
	// The task state on the page keeps coming from Greenbone polling; the stop
	// is only confirmed once Greenbone reports it.
	// #nosec G710 -- customerNoticeURL always returns an encoded same-origin path.
	http.Redirect(response, request, customerNoticeURL(customerID, "scan-stop-requested"), http.StatusSeeOther)
}

func customerNoticeURL(customerID, notice string) string {
	return (&url.URL{
		Path:     "/customers/" + customerID,
		RawQuery: url.Values{"notice": {notice}}.Encode(),
	}).String()
}

// verifiedTask resolves the addressed managed task and confirms that the
// remote object still carries our ownership marker before any control action.
func (s *Server) verifiedTask(
	response http.ResponseWriter,
	request *http.Request,
) (store.ManagedResource, string, bool) {
	customerID := request.PathValue("id")
	sequence, err := strconv.Atoi(request.PathValue("sequence"))
	if err != nil || request.PathValue("kind") != "task" {
		http.NotFound(response, request)
		return store.ManagedResource{}, "", false
	}
	resources, err := s.repository.ManagedResources(request.Context(), customerID)
	if err != nil {
		s.internalError(response, err)
		return store.ManagedResource{}, "", false
	}
	var task store.ManagedResource
	for _, resource := range resources {
		if resource.Kind == "task" && resource.Class == request.PathValue("class") && resource.Sequence == sequence {
			task = resource
			break
		}
	}
	if task.GVMID == "" || task.State != "applied" {
		http.Error(response, "managed task is not ready", http.StatusConflict)
		return store.ManagedResource{}, "", false
	}
	operations, castable := s.greenbone.(operationalGreenbone)
	if !castable {
		http.Error(response, "task control is unavailable", http.StatusServiceUnavailable)
		return store.ManagedResource{}, "", false
	}
	details, err := operations.InspectResource(request.Context(), "task", task.GVMID)
	if err != nil || !strings.Contains(details.Comment, task.OwnershipMarker) {
		http.Error(response, "task ownership could not be verified", http.StatusConflict)
		return store.ManagedResource{}, "", false
	}
	return task, customerID, true
}

func (s *Server) apiCustomerDrift(response http.ResponseWriter, request *http.Request) {
	customerID := request.PathValue("id")
	if _, err := s.repository.Customer(request.Context(), customerID); errors.Is(err, store.ErrNotFound) {
		writeJSON(response, http.StatusNotFound, map[string]string{"error": "customer not found"})
		return
	} else if err != nil {
		writeJSON(response, http.StatusInternalServerError, map[string]string{"error": "customer unavailable"})
		return
	}
	resources, err := s.repository.ManagedResources(request.Context(), customerID)
	if err != nil {
		writeJSON(response, http.StatusInternalServerError, map[string]string{"error": "managed state unavailable"})
		return
	}
	operations, ok := s.greenbone.(operationalGreenbone)
	if !ok {
		writeJSON(response, http.StatusServiceUnavailable, map[string]string{"error": "remote inspection unavailable"})
		return
	}
	result := s.drift(request.Context(), operations, customerID, resources)
	writeJSON(response, http.StatusOK, map[string]any{"customer_id": customerID, "resources": result.Items, "checked_at": result.CheckedAt})
}

// driftResult is one customer's drift check. Key records the local resource
// state it was made for, so a reconciliation that changes it forces a new check.
type driftResult struct {
	Key       string
	Items     []driftItem
	CheckedAt time.Time
}

func (s *Server) drift(ctx context.Context, operations operationalGreenbone, customerID string, resources []store.ManagedResource) driftResult {
	var key strings.Builder
	for _, resource := range resources {
		fmt.Fprintf(&key, "%s|%s|%d|%s|%s|%s\n", resource.Kind, resource.Class, resource.Sequence, resource.GVMID, resource.State, resource.OwnershipMarker)
	}
	s.driftMu.Lock()
	cached, found := s.driftCache[customerID]
	s.driftMu.Unlock()
	if found && cached.Key == key.String() && time.Since(cached.CheckedAt) < gmpDriftTTL {
		return cached
	}

	result := driftResult{Key: key.String(), Items: make([]driftItem, len(resources)), CheckedAt: time.Now().UTC()}
	limit := make(chan struct{}, driftInspections)
	var wait sync.WaitGroup
	for index, resource := range resources {
		wait.Go(func() {
			limit <- struct{}{}
			defer func() { <-limit }()
			result.Items[index] = inspectDrift(ctx, operations, resource)
		})
	}
	wait.Wait()
	if slices.ContainsFunc(result.Items, func(item driftItem) bool { return item.State == "unknown" }) {
		return result // a failed inspection is retried on the next load
	}
	s.driftMu.Lock()
	if s.driftCache == nil {
		s.driftCache = make(map[string]driftResult)
	}
	s.driftCache[customerID] = result
	s.driftMu.Unlock()
	return result
}

func inspectDrift(ctx context.Context, operations operationalGreenbone, resource store.ManagedResource) driftItem {
	item := driftItem{Kind: resource.Kind, Class: resource.Class, Sequence: resource.Sequence, State: "in-sync", Detail: "desired, applied, and remote ownership agree"}
	if resource.GVMID == "" {
		item.State, item.Detail = "missing", "no Greenbone object is recorded"
		return item
	}
	details, err := operations.InspectResource(ctx, resource.Kind, resource.GVMID)
	switch {
	case errors.Is(err, gmp.ErrNotFound):
		item.State, item.Detail = "missing", "Greenbone object no longer exists"
	case err != nil:
		item.State, item.Detail = "unknown", "remote inspection failed"
	case !strings.Contains(details.Comment, resource.OwnershipMarker):
		item.State, item.Detail = "ownership-mismatch", "remote ownership marker differs"
	case resource.State != "applied":
		item.State, item.Detail = "pending", fmt.Sprintf("local applied state is %s", resource.State)
	}
	return item
}

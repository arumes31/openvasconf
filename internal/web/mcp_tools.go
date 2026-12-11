package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"path"
	"strings"
	"time"

	"openvasconf/internal/customer"
	"openvasconf/internal/networkplan"
	"openvasconf/internal/store"
)

type mcpCallFunc = func(ctx context.Context, s *Server, args mcpArgs) (any, error)

// mcpTool is one MCP tool. Tools marked write are offered only when changes
// are allowed on the MCP page, and each of their calls is audited.
type mcpTool struct {
	name        string
	description string
	input       []mcpField
	write       bool
	destructive bool
	call        mcpCallFunc
}

// mcpField is one tool argument. kind is a JSON Schema type, or "strings" /
// "integers" for an array of that type.
type mcpField struct {
	name        string
	kind        string
	description string
	required    bool
}

func req(name, kind, description string) mcpField {
	return mcpField{name: name, kind: kind, description: description, required: true}
}

func opt(name, kind, description string) mcpField {
	return mcpField{name: name, kind: kind, description: description}
}

func (t mcpTool) schema() map[string]any {
	properties := make(map[string]any, len(t.input))
	required := make([]string, 0, len(t.input))
	for _, field := range t.input {
		property := map[string]any{"type": field.kind, "description": field.description}
		switch field.kind {
		case "strings":
			property["type"], property["items"] = "array", map[string]any{"type": "string"}
		case "integers":
			property["type"], property["items"] = "array", map[string]any{"type": "integer"}
		}
		properties[field.name] = property
		if field.required {
			required = append(required, field.name)
		}
	}
	schema := map[string]any{"type": "object", "properties": properties}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

var (
	customerIDField = req("customer_id", "string", "Customer ID from list_customers.")
	findingIdentity = []mcpField{
		customerIDField,
		req("task_id", "string", "Greenbone task ID of the finding (task_id in list_findings)."),
		req("fingerprint", "string", "Stable finding fingerprint."),
	}
	taskIdentity = []mcpField{
		customerIDField,
		req("class", "string", "Task class from get_customer resources: PrivateIP or WAN."),
		req("sequence", "integer", "Task sequence number from get_customer resources."),
	}
	customerFields = []mcpField{
		opt("customer_id", "string", "Existing customer to change. Omit to create a customer. Omitted fields keep their current value."),
		opt("name", "string", "Customer name, 1-100 characters. Required for a new customer."),
		opt("networks", "strings", "Complete IPv4 scope: addresses, CIDRs, or start-end ranges, each with an optional trailing # comment. Replaces the current list. Required for a new customer."),
		opt("description", "string", "Description, at most 500 characters."),
		opt("tags", "strings", "Up to 10 tags."),
		opt("connectwise_customer_name", "string", "Exact ConnectWise customer name used for ticket routing."),
		opt("schedule_weekday", "integer", "Weekly scan weekday, 1 (Monday) to 7 (Sunday). Give it together with schedule_time."),
		opt("schedule_time", "string", "Weekly scan time as HH:MM in the customer timezone."),
		opt("scanner_id", "string", "Scanner override ID from list_options; empty string uses the global default."),
		opt("scan_config_id", "string", "Scan configuration override ID from list_options."),
		opt("port_list_id", "string", "Port list override ID from list_options."),
	}
)

// mcpCustomer loads an active customer.
func (s *Server) mcpCustomer(ctx context.Context, customerID string) (customer.Customer, error) {
	value, err := s.repository.Customer(ctx, customerID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && value.DeletedAt != nil) {
		return customer.Customer{}, errors.New("customer not found")
	}
	return value, err
}

func first[T any](items []T, limit int) []T {
	return items[:min(len(items), limit)]
}

var mcpTools = []mcpTool{
	// Read-only tools.
	{
		name:        "get_status",
		description: "Database and Greenbone availability, Greenbone version, and the per-component system health summary.",
		call: func(ctx context.Context, s *Server, _ mcpArgs) (any, error) {
			return map[string]any{"status": s.status(ctx), "health": s.health(ctx)}, nil
		},
	},
	{
		name:        "list_customers",
		description: "List active customers with reconciliation state, schedule, and network count.",
		input: []mcpField{
			opt("search", "string", "Filter by name, description, or tag."),
			opt("status", "string", "Filter by reconciliation state: pending, syncing, applied, or error."),
		},
		call: func(ctx context.Context, s *Server, args mcpArgs) (any, error) {
			values, err := s.repository.ListCustomers(ctx, store.CustomerQuery{
				Search: args.text("search"), Status: args.text("status"), Limit: 500,
			})
			if err != nil {
				return nil, err
			}
			rows := make([]map[string]any, 0, len(values))
			for _, value := range values {
				rows = append(rows, map[string]any{
					"id":                        value.ID,
					"name":                      value.Name,
					"tags":                      value.Tags,
					"connectwise_customer_name": value.ConnectWiseCustomerName,
					"status":                    value.ReconciliationStatus,
					"error":                     value.LastReconciliationError,
					"schedule":                  formFromCustomer(value).Schedule,
					"networks":                  len(value.Networks),
				})
			}
			return rows, nil
		},
	},
	{
		name:        "get_customer",
		description: "One customer in full: networks, schedule, policy overrides, reconciliation progress, and the managed Greenbone resources (schedule, targets, tasks).",
		input:       []mcpField{customerIDField},
		call: func(ctx context.Context, s *Server, args mcpArgs) (any, error) {
			value, err := s.mcpCustomer(ctx, args.text("customer_id"))
			if err != nil {
				return nil, err
			}
			resources, err := s.repository.ManagedResources(ctx, value.ID)
			if err != nil {
				return nil, err
			}
			return map[string]any{"customer": value, "resources": resources}, nil
		},
	},
	{
		name:        "get_customer_history",
		description: "The 20 most recent reconciliation runs of a customer with their operations and errors.",
		input:       []mcpField{customerIDField},
		call: func(ctx context.Context, s *Server, args mcpArgs) (any, error) {
			return s.repository.ReconcileRuns(ctx, args.text("customer_id"), 20)
		},
	},
	{
		name:        "get_customer_drift",
		description: "Compare a customer's local resource mappings with what exists in Greenbone and whether the ownership markers still match.",
		input:       []mcpField{customerIDField},
		call:        via((*Server).apiCustomerDrift, "id=customer_id"),
	},
	{
		name:        "preview_network_plan",
		description: "Dry-run the IPv4 planner: normalize a scope into private and WAN targets and report diagnostics. Changes nothing.",
		input: []mcpField{
			req("customer_name", "string", "Name used to derive the Greenbone object names."),
			req("networks", "strings", "IPv4 addresses, CIDRs, or start-end ranges."),
		},
		call: func(_ context.Context, _ *Server, args mcpArgs) (any, error) {
			return networkplan.Analyze(networkplan.Input{
				CustomerName: args.text("customer_name"),
				Networks:     args.list("networks"),
			})
		},
	},
	{
		name:        "list_options",
		description: "Scanners, scan configurations, and port lists available in Greenbone, with the IDs used for overrides and settings.",
		call: func(ctx context.Context, s *Server, _ mcpArgs) (any, error) {
			return s.options(ctx)
		},
	},
	{
		name:        "list_operations",
		description: "Live Greenbone state: GMP latency, feed versions, all tasks, and the currently active scans.",
		call:        via((*Server).apiOperations),
	},
	{
		name:        "list_reports",
		description: "Imported scan report snapshots, newest first, with severity counts and import state.",
		input:       []mcpField{opt("customer_id", "string", "Limit to one customer.")},
		call: func(ctx context.Context, s *Server, args mcpArgs) (any, error) {
			return s.repository.ListReportSnapshots(ctx, args.text("customer_id"), 200)
		},
	},
	{
		name:        "get_report",
		description: "One report snapshot with its findings in full detail (evidence, CVEs, remediation), lifecycle against the previous scan, annotations, and SLA state.",
		input: []mcpField{
			req("report_id", "integer", "Snapshot ID from list_reports."),
			opt("severity", "string", "high, medium, low, log, or false_positive."),
			opt("host", "string", "Host substring."),
			opt("port", "string", "Port substring."),
			opt("lifecycle", "string", "new or recurring."),
			opt("disposition", "string", "active, false_positive, or accepted_risk."),
			opt("remediation", "string", "open, in_progress, resolved, or wont_fix."),
			opt("offset", "integer", "Findings to skip (default 0)."),
			opt("limit", "integer", "Findings to return, 1-200 (default 50)."),
		},
		call: page((*Server).reportDetail, func(data *pageData, args mcpArgs) any {
			total := len(data.FindingRows)
			start := min(max(args.number("offset", 0), 0), total)
			return map[string]any{
				"report":             data.Report,
				"previous_report_id": data.PreviousReportID,
				"total_findings":     total,
				"findings":           first(data.FindingRows[start:], min(max(args.number("limit", 50), 1), 200)),
			}
		}, "id=report_id"),
	},
	{
		name:        "compare_reports",
		description: "Compare two snapshots of the same task: new and resolved findings (first 100 each) and counts.",
		input: []mcpField{
			req("report_id", "integer", "The later snapshot."),
			opt("before_report_id", "integer", "The earlier snapshot; defaults to the previous snapshot of the same task."),
		},
		call: func(ctx context.Context, s *Server, args mcpArgs) (any, error) {
			query := mcpArgs{"b": args["report_id"], "a": args["before_report_id"]}
			return page((*Server).reportCompare, func(data *pageData, _ mcpArgs) any {
				return map[string]any{
					"before":          data.Compare.Before,
					"after":           data.Compare.After,
					"new_count":       len(data.Compare.New),
					"recurring_count": len(data.Compare.Recurring),
					"resolved_count":  len(data.Compare.Resolved),
					"new":             first(data.Compare.New, 100),
					"resolved":        first(data.Compare.Resolved, 100),
				}
			})(ctx, s, query)
		},
	},
	{
		name:        "list_findings",
		description: "Current exposure: one row per finding in the latest successful scan of every task, 100 per page, sorted by severity, plus overall metrics.",
		input: []mcpField{
			opt("customer_id", "string", "Limit to one customer."),
			opt("connectwise_customer_name", "string", "Limit to one ConnectWise customer name."),
			opt("task", "string", "Task name substring."),
			opt("severity", "string", "critical, high, medium, or low."),
			opt("host", "string", "Host substring."),
			opt("scope", "string", "suppressed shows resolved and wont-fix findings instead of active ones."),
			opt("ticket", "string", "Ticket state: blocked, queued_open, open, queued_close, closed, or failed."),
			opt("lifecycle", "string", "new or recurring."),
			opt("page", "integer", "Page number, starting at 1."),
		},
		call: func(ctx context.Context, s *Server, args mcpArgs) (any, error) {
			filter := store.FindingQuery{
				CustomerID:              args.text("customer_id"),
				ConnectWiseCustomerName: args.text("connectwise_customer_name"),
				Task:                    args.text("task"),
				Severity:                args.text("severity"),
				Host:                    args.text("host"),
				Scope:                   args.text("scope"),
				Ticket:                  args.text("ticket"),
				Lifecycle:               args.text("lifecycle"),
				Page:                    max(args.number("page", 1), 1),
				PageSize:                100,
			}
			rows, total, err := s.repository.CurrentFindings(ctx, filter)
			if err != nil {
				return nil, err
			}
			metrics, err := s.repository.CurrentFindingMetrics(ctx)
			if err != nil {
				return nil, err
			}
			findings := make([]currentFindingExportRow, 0, len(rows))
			for _, row := range rows {
				findings = append(findings, currentFindingJSON(row))
			}
			return map[string]any{"total": total, "page": filter.Page, "metrics": metrics, "findings": findings}, nil
		},
	},
	{
		name:        "list_scan_alerts",
		description: "Unacknowledged failed-scan alerts.",
		call: func(ctx context.Context, s *Server, _ mcpArgs) (any, error) {
			return s.repository.OpenScanAlerts(ctx, 100)
		},
	},
	{
		name:        "list_audit_events",
		description: "The 100 most recent audit events, including changes made through MCP.",
		call: func(ctx context.Context, s *Server, _ mcpArgs) (any, error) {
			return s.repository.AuditEvents(ctx, 100)
		},
	},
	{
		name:        "get_settings",
		description: "Global defaults (scanner, scan configuration, port list, timezone, schedule policy, SLA), the update policy, and ticket-delivery statistics. The Hookwise endpoint and token are never included.",
		call: func(ctx context.Context, s *Server, _ mcpArgs) (any, error) {
			settings, err := s.repository.Settings(ctx)
			if err != nil {
				return nil, err
			}
			settings.Hookwise.TokenCipher, settings.Hookwise.Endpoint = "", ""
			policy, err := s.repository.UpdatePolicy(ctx)
			if err != nil {
				return nil, err
			}
			result := map[string]any{"settings": settings, "update_policy": policy}
			if s.hookwise != nil {
				result["ticket_stats"], _ = s.hookwise.Stats(ctx)
			}
			return result, nil
		},
	},
	{
		name:        "get_updates_status",
		description: "Updater helper state: image and feed status, the active or last operation, and whether stack automation is paused.",
		call:        via((*Server).apiUpdatesStatus),
	},
	{
		name:        "export_configuration",
		description: "The portable JSON document with global settings and all active customers, as accepted by preview_import.",
		call: func(ctx context.Context, s *Server, _ mcpArgs) (any, error) {
			settings, err := s.repository.Settings(ctx)
			if err != nil {
				return nil, err
			}
			values, err := s.repository.Customers(ctx, false)
			if err != nil {
				return nil, err
			}
			return customer.NewExportDocument(settings, values, time.Now()), nil
		},
	},
	{
		name:        "test_greenbone_connection",
		description: "Check that the GMP connection, feed query, and task query succeed.",
		call:        via((*Server).settingsTest),
	},
	{
		name:        "preview_customer",
		description: "Validate a new customer or a change to an existing one and return the planned Greenbone changes with a preview_token. Nothing is saved until apply_customer is called with that token within 15 minutes.",
		input:       customerFields,
		call: func(ctx context.Context, s *Server, args mcpArgs) (any, error) {
			handler := (*Server).customerPreviewNew
			if customerID := args.text("customer_id"); customerID != "" {
				existing, err := s.mcpCustomer(ctx, customerID)
				if err != nil {
					return nil, err
				}
				// Preview against this same loaded customer, so the token's revision
				// matches the fields merged below and a concurrent change is rejected
				// by apply_customer.
				handler = func(s *Server, response http.ResponseWriter, request *http.Request) {
					s.customerPreview(response, request, &existing)
				}
				// The form replaces every field, so omitted ones keep their value.
				form := formFromCustomer(existing)
				for key, current := range map[string]string{
					"name": form.Name, "description": form.Description, "tags": form.Tags,
					"networks": form.Networks, "connectwise_customer_name": form.ConnectWiseCustomerName,
					"scanner_id": form.ScannerID, "scan_config_id": form.ScanConfigID, "port_list_id": form.PortListID,
				} {
					if _, given := args[key]; !given {
						args[key] = current
					}
				}
			}
			for key, separator := range map[string]string{"networks": "\n", "tags": ", "} {
				if _, isList := args[key].([]any); isList {
					args[key] = strings.Join(args.list(key), separator)
				}
			}
			return page(handler, func(data *pageData, _ mcpArgs) any {
				return map[string]any{
					"preview_token":    data.PreviewToken,
					"changes":          data.Preview,
					"schedule":         data.Form.Schedule,
					"targets":          len(data.Analysis.Plan.Targets),
					"unique_addresses": data.Analysis.UniqueAddresses,
					"diagnostics":      data.Analysis.Diagnostics,
				}
			}, "id=customer_id")(ctx, s, args)
		},
	},
	{
		name:        "preview_import",
		description: "Validate a portable configuration document and return the number of customers it would create and update with a preview_token for apply_import.",
		input:       []mcpField{req("document", "object", "Document in the export_configuration format (version 1).")},
		call: func(ctx context.Context, s *Server, args mcpArgs) (any, error) {
			document, err := json.Marshal(args["document"])
			if err != nil {
				return nil, err
			}
			var body bytes.Buffer
			form := multipart.NewWriter(&body)
			file, err := form.CreateFormFile("configuration", "import.json")
			if err != nil {
				return nil, err
			}
			_, _ = file.Write(document)
			if err := form.Close(); err != nil {
				return nil, err
			}
			request, err := mcpRequest(ctx, mcpArgs{})
			if err != nil {
				return nil, err
			}
			request.Header.Set("Content-Type", form.FormDataContentType())
			request.Body = io.NopCloser(&body)
			result, err := s.mcpRun((*Server).importPreview, request)
			if err != nil {
				return nil, err
			}
			data, ok := result.(*pageData)
			if !ok {
				return nil, errors.New("unexpected handler response")
			}
			return map[string]any{"preview_token": data.PreviewToken, "import": data.Import}, nil
		},
	},

	// Tools that change state.
	{
		name:        "sync_customers",
		description: "Queue reconciliation with Greenbone for the given customers, or for all customers when none are given.",
		input:       []mcpField{opt("customer_ids", "strings", "Customers to reconcile; omit for all.")},
		write:       true,
		call: func(_ context.Context, s *Server, args mcpArgs) (any, error) {
			if ids := args.list("customer_ids"); len(ids) > 0 {
				s.triggerCustomers(ids)
				return noticeText("bulk-sync-requested"), nil
			}
			s.syncer.Trigger()
			return noticeText("sync-requested"), nil
		},
	},
	{
		name:        "refresh_reports",
		description: "Ask the report synchronizer to discover and import completed Greenbone reports now.",
		write:       true,
		call:        via((*Server).reportsRefresh),
	},
	{
		name:        "apply_customer",
		description: "Save the customer change described by a preview_token from preview_customer and queue reconciliation. Creates, modifies, or trashes Greenbone targets and tasks.",
		input: []mcpField{
			req("preview_token", "string", "Token returned by preview_customer."),
			opt("customer_id", "string", "The existing customer the preview was made for; omit when creating."),
		},
		write:       true,
		destructive: true,
		call: func(ctx context.Context, s *Server, args mcpArgs) (any, error) {
			if args.text("customer_id") != "" {
				return via((*Server).customerUpdate, "id=customer_id")(ctx, s, args)
			}
			return via((*Server).customerCreate)(ctx, s, args)
		},
	},
	{
		name:        "clone_customer",
		description: "Create a copy of a customer with its networks and policy overrides, a new random schedule, and its own Greenbone objects. Returns the new customer ID.",
		input:       []mcpField{customerIDField},
		write:       true,
		call: func(ctx context.Context, s *Server, args mcpArgs) (any, error) {
			result, err := via((*Server).customerClone, "id=customer_id")(ctx, s, args)
			if err != nil {
				return nil, err
			}
			notice, _ := result.(mcpNotice)
			return map[string]any{"customer_id": path.Base(notice.Path)}, nil
		},
	},
	{
		name:        "delete_customer",
		description: "Delete a customer. Its Greenbone tasks, targets, and schedule move to the Greenbone trash on the next reconciliation. There is no restore action for the local customer.",
		input: []mcpField{
			customerIDField,
			req("confirm_name", "string", "The customer's exact name, to confirm the right customer is deleted."),
		},
		write:       true,
		destructive: true,
		call: func(ctx context.Context, s *Server, args mcpArgs) (any, error) {
			value, err := s.mcpCustomer(ctx, args.text("customer_id"))
			if err != nil {
				return nil, err
			}
			if value.Name != args.text("confirm_name") {
				return nil, errors.New("confirm_name does not match the customer name")
			}
			return via((*Server).customerDelete, "id=customer_id")(ctx, s, args)
		},
	},
	{
		name:        "randomize_schedule",
		description: "Give a customer a new random weekly scan slot inside the global schedule policy.",
		input:       []mcpField{customerIDField},
		write:       true,
		call:        via((*Server).customerRandomize, "id=customer_id"),
	},
	{
		name:        "start_scan",
		description: "Start an unscheduled scan of one managed task now. The scanner sends traffic to the customer's networks.",
		input:       taskIdentity,
		write:       true,
		call:        taskControl((*Server).startScan),
	},
	{
		name:        "stop_scan",
		description: "Request that a running scan of one managed task stops.",
		input:       taskIdentity,
		write:       true,
		call:        taskControl((*Server).stopScan),
	},
	{
		name:        "annotate_finding",
		description: "Classify a finding of a report as active, false positive, or accepted risk and record remediation owner, state, and due date. The annotation applies to later scans of the same task.",
		input: []mcpField{
			req("report_id", "integer", "Snapshot ID that contains the finding."),
			req("fingerprint", "string", "Finding fingerprint."),
			req("disposition", "string", "active, false_positive, or accepted_risk."),
			req("remediation_state", "string", "open, in_progress, resolved, or wont_fix."),
			opt("justification", "string", "Required for false_positive and accepted_risk."),
			opt("remediation_owner", "string", "Person or team responsible."),
			opt("due_date", "string", "Remediation due date, YYYY-MM-DD."),
			opt("expires_at", "string", "Accepted-risk expiry, YYYY-MM-DD."),
		},
		write: true,
		call:  via((*Server).reportAnnotate, "id=report_id"),
	},
	{
		name:        "set_finding_state",
		description: "Mark a current finding resolved or wont_fix (hides it and closes its ticket) or open (reopens it).",
		input: append(findingIdentity[:len(findingIdentity):len(findingIdentity)],
			req("state", "string", "open, resolved, or wont_fix."),
			opt("reason", "string", "Required for resolved and wont_fix."),
		),
		write: true,
		call:  via((*Server).findingStateUpdate),
	},
	{
		name:        "acknowledge_scan_alert",
		description: "Acknowledge a failed-scan alert from list_scan_alerts.",
		input:       []mcpField{req("id", "integer", "Alert ID.")},
		write:       true,
		call:        via((*Server).scanAlertAcknowledge, "id"),
	},
	{
		name:        "retry_ticket",
		description: "Queue an immediate retry of the failed ticket delivery of one finding.",
		input:       findingIdentity,
		write:       true,
		call:        via((*Server).findingTicketRetry),
	},
	{
		name:        "retry_failed_tickets",
		description: "Make every failed ticket webhook event eligible for immediate retry.",
		write:       true,
		call:        via((*Server).hookwiseRetry),
	},
	{
		name:        "force_recreate_ticket",
		description: "Send a fresh open event for a finding whose ticket is open. Creates a duplicate ticket if the original one exists, so use it only after confirming the original was never created.",
		input:       findingIdentity,
		write:       true,
		destructive: true,
		call:        via((*Server).findingTicketRecreate),
	},
	{
		name:        "test_hookwise_connection",
		description: "Send the non-ticketing connection test event to the configured Hookwise endpoint.",
		write:       true,
		call:        via((*Server).hookwiseSettingsTest),
	},
	{
		name:        "update_settings",
		description: "Change global defaults. Omitted scanner, scan configuration, port list, and timezone keep their value. Triggers reconciliation of all customers.",
		input: []mcpField{
			opt("scanner_id", "string", "Scanner ID from list_options."),
			opt("scan_config_id", "string", "Scan configuration ID from list_options."),
			opt("port_list_id", "string", "Port list ID from list_options."),
			opt("timezone", "string", "IANA timezone for new customers."),
			opt("schedule_weekdays", "integers", "Allowed scan weekdays, 1 (Monday) to 7 (Sunday). Give it together with schedule_start and schedule_end."),
			opt("schedule_start", "string", "Start of the allowed window, HH:MM."),
			opt("schedule_end", "string", "End of the allowed window, HH:MM, same day."),
			opt("sla_critical_days", "integer", "Remediation SLA in days; give all four SLA values together."),
			opt("sla_high_days", "integer", "Remediation SLA in days."),
			opt("sla_medium_days", "integer", "Remediation SLA in days."),
			opt("sla_low_days", "integer", "Remediation SLA in days."),
		},
		write:       true,
		destructive: true,
		call: func(ctx context.Context, s *Server, args mcpArgs) (any, error) {
			if weekdays, given := args["schedule_weekdays"]; given {
				args["schedule_weekday"] = weekdays
				delete(args, "schedule_weekdays")
			}
			return via((*Server).settingsUpdate)(ctx, s, args)
		},
	},
	{
		name:        "update_ticket_settings",
		description: "Configure ticket delivery to Hookwise: enable or disable it and set the webhook endpoint and bearer token. The stored token is kept when token is omitted and the endpoint host is unchanged.",
		input: []mcpField{
			req("enabled", "boolean", "Deliver ticket events."),
			req("endpoint", "string", "HTTPS webhook URL; empty clears it."),
			opt("token", "string", "New bearer token; omit to keep the stored one."),
		},
		write:       true,
		destructive: true,
		call:        via((*Server).hookwiseSettingsUpdate),
	},
	{
		name:        "apply_import",
		description: "Apply the import described by a preview_token from preview_import: replaces the global defaults and creates or updates the customers in the document. Customers missing from the document are kept.",
		input:       []mcpField{req("preview_token", "string", "Token returned by preview_import.")},
		write:       true,
		destructive: true,
		call:        via((*Server).importApply),
	},
	{
		name:        "check_updates",
		description: "Ask the updater helper to check for new Greenbone images and feed data.",
		write:       true,
		call:        via((*Server).updatesCheck),
	},
	{
		name:        "refresh_feed",
		description: "Start a Greenbone feed refresh now.",
		write:       true,
		call:        via((*Server).updatesFeed),
	},
	{
		name:        "upgrade_stack",
		description: "Start a Greenbone service upgrade now: backs up the database, recreates the Greenbone containers, and rolls back if verification fails. Scanning is interrupted.",
		write:       true,
		destructive: true,
		call:        via((*Server).updatesStack),
	},
	{
		name:        "acknowledge_update",
		description: "Resume automatic stack upgrades after a rollback or recovery failure was reviewed.",
		write:       true,
		call:        via((*Server).updatesAcknowledge),
	},
	{
		name:        "set_update_policy",
		description: "Replace the feed and stack maintenance policy. Every field is required; read the current values with get_settings.",
		input: []mcpField{
			req("feed_enabled", "boolean", "Refresh feeds daily."),
			req("feed_time", "string", "Daily feed refresh time, HH:MM."),
			req("stack_enabled", "boolean", "Upgrade Greenbone services automatically."),
			req("stack_weekday", "integer", "Maintenance weekday, 1 (Monday) to 7 (Sunday)."),
			req("stack_time", "string", "Maintenance window start, HH:MM."),
			req("stack_window_minutes", "integer", "Maintenance window length in minutes."),
			req("update_timezone", "string", "IANA timezone of the update schedule."),
			req("backup_retention", "integer", "Database checkpoints to keep."),
			req("verification_timeout_minutes", "integer", "Minutes to wait for Greenbone to verify after an upgrade."),
		},
		write: true,
		call:  via((*Server).updatesSettings),
	},
}

// taskControl exposes the start/stop scan handlers, which address a task by
// customer, class, and sequence and verify its ownership marker first.
func taskControl(handler mcpHandler) mcpCallFunc {
	return func(ctx context.Context, s *Server, args mcpArgs) (any, error) {
		args["kind"] = "task"
		return via(handler, "id=customer_id", "kind", "class", "sequence")(ctx, s, args)
	}
}

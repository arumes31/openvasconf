package store

import (
	"context"
	"fmt"
	"time"

	"openvasconf/internal/customer"
)

// MCPTokenHash returns the hex SHA-256 of the MCP bearer token; empty means disabled.
func (s *Store) MCPTokenHash(ctx context.Context) (string, error) {
	var hash string
	if err := s.db.QueryRowContext(ctx, "SELECT mcp_token_hash FROM settings WHERE singleton = 1").Scan(&hash); err != nil {
		return "", fmt.Errorf("loading mcp token hash: %w", err)
	}
	return hash, nil
}

// SetMCPTokenHash replaces the MCP token hash; empty disables the endpoint.
func (s *Store) SetMCPTokenHash(ctx context.Context, hash string) error {
	if _, err := s.db.ExecContext(ctx, "UPDATE settings SET mcp_token_hash = ? WHERE singleton = 1", hash); err != nil {
		return fmt.Errorf("storing mcp token hash: %w", err)
	}
	return nil
}

// MCPAllowWrite reports whether the MCP endpoint offers the tools that change state.
func (s *Store) MCPAllowWrite(ctx context.Context) (bool, error) {
	var allow bool
	if err := s.db.QueryRowContext(ctx, "SELECT mcp_allow_write FROM settings WHERE singleton = 1").Scan(&allow); err != nil {
		return false, fmt.Errorf("loading mcp access: %w", err)
	}
	return allow, nil
}

// SetMCPAllowWrite switches the MCP endpoint between read-only and read-write.
func (s *Store) SetMCPAllowWrite(ctx context.Context, allow bool) error {
	if _, err := s.db.ExecContext(ctx, "UPDATE settings SET mcp_allow_write = ? WHERE singleton = 1", allow); err != nil {
		return fmt.Errorf("storing mcp access: %w", err)
	}
	return nil
}

func (s *Store) Settings(ctx context.Context) (customer.Settings, error) {
	var settings customer.Settings
	var weekdaysText string
	var updatedAt string
	err := s.db.QueryRowContext(ctx, `
		SELECT installation_id,
		       default_scanner_id, default_scanner_name,
		       default_scan_config_id, default_scan_config_name,
		       default_port_list_id, default_port_list_name,
		       timezone, schedule_weekdays, schedule_start_minute,
		       schedule_end_minute,
		       sla_critical_days, sla_high_days, sla_medium_days, sla_low_days,
		       hookwise_enabled, hookwise_endpoint, hookwise_token_cipher,
		       updated_at
		FROM settings WHERE singleton = 1`).Scan(
		&settings.InstallationID,
		&settings.Scanner.ID,
		&settings.Scanner.Name,
		&settings.ScanConfig.ID,
		&settings.ScanConfig.Name,
		&settings.PortList.ID,
		&settings.PortList.Name,
		&settings.Timezone,
		&weekdaysText,
		&settings.SchedulePolicy.StartMinute,
		&settings.SchedulePolicy.EndMinute,
		&settings.SLA.CriticalDays,
		&settings.SLA.HighDays,
		&settings.SLA.MediumDays,
		&settings.SLA.LowDays,
		&settings.Hookwise.Enabled,
		&settings.Hookwise.Endpoint,
		&settings.Hookwise.TokenCipher,
		&updatedAt,
	)
	if err != nil {
		return customer.Settings{}, fmt.Errorf("querying settings: %w", err)
	}
	settings.SchedulePolicy.Weekdays, err = customer.ParseWeekdays(weekdaysText)
	if err != nil {
		return customer.Settings{}, fmt.Errorf("parsing stored schedule weekdays: %w", err)
	}
	settings.UpdatedAt, err = parseTime(updatedAt)
	if err != nil {
		return customer.Settings{}, err
	}
	settings.Hookwise.TokenConfigured = settings.Hookwise.TokenCipher != ""
	return settings, nil
}

// UpdateHookwiseSettings persists the integration configuration without
// disturbing Greenbone inheritance or customer reconciliation state.
func (s *Store) UpdateHookwiseSettings(
	ctx context.Context,
	settings customer.HookwiseSettings,
) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE settings SET hookwise_enabled = ?, hookwise_endpoint = ?,
		       hookwise_token_cipher = ?, updated_at = ?
		WHERE singleton = 1`,
		settings.Enabled,
		settings.Endpoint,
		settings.TokenCipher,
		nowText(),
	)
	if err != nil {
		return fmt.Errorf("updating hookwise settings: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("checking hookwise settings update: %w", err)
	}
	if rows != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateSettings(ctx context.Context, settings customer.Settings) error {
	if _, err := time.LoadLocation(settings.Timezone); err != nil {
		return fmt.Errorf("updating settings: invalid timezone %q: %w", settings.Timezone, err)
	}
	if err := customer.ValidateSchedulePolicy(settings.SchedulePolicy); err != nil {
		return fmt.Errorf("updating settings: %w", err)
	}
	if err := customer.ValidateSLAPolicy(settings.SLA); err != nil {
		return fmt.Errorf("updating settings: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("beginning settings update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	result, err := tx.ExecContext(ctx, `
		UPDATE settings SET
			default_scanner_id = ?, default_scanner_name = ?,
			default_scan_config_id = ?, default_scan_config_name = ?,
			default_port_list_id = ?, default_port_list_name = ?,
			timezone = ?, schedule_weekdays = ?, schedule_start_minute = ?,
			schedule_end_minute = ?,
			sla_critical_days = ?, sla_high_days = ?, sla_medium_days = ?,
			sla_low_days = ?, updated_at = ?
		WHERE singleton = 1`,
		settings.Scanner.ID,
		settings.Scanner.Name,
		settings.ScanConfig.ID,
		settings.ScanConfig.Name,
		settings.PortList.ID,
		settings.PortList.Name,
		settings.Timezone,
		customer.FormatWeekdays(settings.SchedulePolicy.Weekdays),
		settings.SchedulePolicy.StartMinute,
		settings.SchedulePolicy.EndMinute,
		settings.SLA.CriticalDays,
		settings.SLA.HighDays,
		settings.SLA.MediumDays,
		settings.SLA.LowDays,
		nowText(),
	)
	if err != nil {
		return fmt.Errorf("updating settings: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("checking settings update: %w", err)
	}
	if rows != 1 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE customers SET desired_revision = desired_revision + 1,
		       reconciliation_status = 'pending', last_reconciliation_error = '', updated_at = ?
		WHERE deleted_at IS NULL`, nowText()); err != nil {
		return fmt.Errorf("marking customers pending after settings update: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing settings update: %w", err)
	}
	return nil
}

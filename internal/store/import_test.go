package store

import (
	"fmt"
	"testing"

	"openvasconf/internal/customer"
	"openvasconf/internal/networkplan"
)

func TestStoreApplyImportCreatesAndUpdatesCustomers(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	database := openTestStore(t)
	settings, err := database.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	settings.Timezone = "UTC"
	settings.Scanner.ID = "scanner-imported"
	settings.SchedulePolicy = customer.SchedulePolicy{Weekdays: []int{1, 3, 5}, StartMinute: 60, EndMinute: 120}
	value := testCustomer(t, "imported", []string{"10.40.0.0/24"})
	value.ConnectWiseCustomerName = "Acme Europe GmbH"
	value.Description = "created by import"
	value.Tags = []string{"imported", "production"}
	if err := database.ApplyImport(ctx, settings, []customer.Customer{value}); err != nil {
		t.Fatalf("ApplyImport(create) error = %v", err)
	}

	created, err := database.Customer(ctx, value.ID)
	if err != nil {
		t.Fatal(err)
	}
	if created.ConnectWiseCustomerName != value.ConnectWiseCustomerName ||
		len(created.Networks) != 1 || created.DesiredRevision != 1 {
		t.Errorf("created customer = %#v", created)
	}
	var legacyCID string
	if err := database.db.QueryRowContext(
		ctx, "SELECT cid FROM customers WHERE id = ?", value.ID,
	).Scan(&legacyCID); err != nil {
		t.Fatal(err)
	}
	if legacyCID != "" {
		t.Errorf("new customer legacy cid = %q, want empty", legacyCID)
	}
	gotSettings, err := database.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if gotSettings.Timezone != "UTC" || len(gotSettings.SchedulePolicy.Weekdays) != 3 ||
		gotSettings.Scanner.ID != "scanner-imported" {
		t.Errorf("settings after import = %#v", gotSettings)
	}

	value.Name = "imported-updated"
	value.SafeName = networkplan.SafeName(value.Name)
	value.Networks = testCustomer(t, "temporary", []string{"7.7.7.8"}).Networks
	for index := range value.Networks {
		value.Networks[index].CustomerID = value.ID
	}
	if _, err := database.db.ExecContext(
		ctx, "UPDATE customers SET cid = ? WHERE id = ?", "legacy-cid", value.ID,
	); err != nil {
		t.Fatal(err)
	}
	if err := database.ApplyImport(ctx, settings, []customer.Customer{value}); err != nil {
		t.Fatalf("ApplyImport(update) error = %v", err)
	}
	updated, err := database.Customer(ctx, value.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Name != value.Name || updated.Networks[0].Prefix != "7.7.7.8/32" || updated.DesiredRevision != 2 {
		t.Errorf("updated customer = %#v", updated)
	}
	if err := database.db.QueryRowContext(
		ctx, "SELECT cid FROM customers WHERE id = ?", value.ID,
	).Scan(&legacyCID); err != nil {
		t.Fatal(err)
	}
	if legacyCID != "legacy-cid" {
		t.Errorf("updated customer legacy cid = %q, want %q", legacyCID, "legacy-cid")
	}
}

func TestStoreApplyImportRollsBackInvalidInput(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	database := openTestStore(t)
	settings, err := database.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	invalidPolicy := settings
	invalidPolicy.SchedulePolicy.Weekdays = nil
	if err := database.ApplyImport(ctx, invalidPolicy, nil); err == nil {
		t.Fatal("ApplyImport(invalid policy) error = nil")
	}

	settings.Timezone = "UTC"
	value := testCustomer(t, "invalid-import", []string{"6.6.6.0/24"})
	value.ConnectWiseCustomerName = " invalid customer name"
	if err := database.ApplyImport(ctx, settings, []customer.Customer{value}); err == nil {
		t.Fatal("ApplyImport(invalid ConnectWise customer name) error = nil")
	}
	if _, err := database.Customer(ctx, value.ID); err == nil {
		t.Fatal("invalid customer was committed")
	}
	gotSettings, err := database.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if gotSettings.Timezone == "UTC" {
		t.Error("settings update was not rolled back")
	}
}

func TestCustomersReturnsEveryRow(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	database := openTestStore(t)
	for index := range 205 {
		value := testCustomer(t, fmt.Sprintf("bulk-%03d", index), []string{"10.60.0.1"})
		if err := database.CreateCustomer(ctx, value); err != nil {
			t.Fatal(err)
		}
	}
	values, err := database.Customers(ctx, false)
	if err != nil || len(values) != 205 {
		t.Fatalf("Customers() = %d rows, error %v; want 205", len(values), err)
	}
}

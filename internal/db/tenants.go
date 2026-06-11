package db

import (
	"database/sql"
	"fmt"
	"time"
)

// CreateTenant adds a new organization
func (d *DB) CreateTenant(name, domain, plan, odpcNumber string) (*Tenant, error) {
	query := `
		INSERT INTO tenants (name, domain, plan, odpc_number, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`

	now := time.Now()
	result, err := d.Exec(query, name, domain, plan, odpcNumber, now, now)
	if err != nil {
		return nil, fmt.Errorf("failed to create tenant: %w", err)
	}

	id, err := result.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("failed to get tenant ID: %w", err)
	}

	return &Tenant{
		ID:         id,
		Name:       name,
		Domain:     domain,
		Plan:       plan,
		ODPCNumber: odpcNumber,
		CreatedAt:  now,
		UpdatedAt:  now,
	}, nil
}

// GetTenantByDomain retrieves a tenant by their domain
func (d *DB) GetTenantByDomain(domain string) (*Tenant, error) {
	query := `SELECT id, name, domain, plan, odpc_number, created_at, updated_at FROM tenants WHERE domain = ?`

	var tenant Tenant
	err := d.QueryRow(query, domain).Scan(
		&tenant.ID,
		&tenant.Name,
		&tenant.Domain,
		&tenant.Plan,
		&tenant.ODPCNumber,
		&tenant.CreatedAt,
		&tenant.UpdatedAt,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get tenant: %w", err)
	}

	return &tenant, nil
}

// GetTenantByID retrieves a tenant by ID
func (d *DB) GetTenantByID(id int64) (*Tenant, error) {
	query := `SELECT id, name, domain, plan, odpc_number, created_at, updated_at FROM tenants WHERE id = ?`

	var tenant Tenant
	err := d.QueryRow(query, id).Scan(
		&tenant.ID,
		&tenant.Name,
		&tenant.Domain,
		&tenant.Plan,
		&tenant.ODPCNumber,
		&tenant.CreatedAt,
		&tenant.UpdatedAt,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get tenant: %w", err)
	}

	return &tenant, nil
}

// UpdateTenantPlan changes a tenant's subscription plan
func (d *DB) UpdateTenantPlan(id int64, newPlan string) error {
	query := `UPDATE tenants SET plan = ?, updated_at = ? WHERE id = ?`

	result, err := d.Exec(query, newPlan, time.Now(), id)
	if err != nil {
		return fmt.Errorf("failed to update plan: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		return fmt.Errorf("tenant with id %d not found", id)
	}

	return nil
}

// GetTenantScansCount returns number of scans a tenant has run (for billing)
func (d *DB) GetTenantScansCount(tenantID int64, since time.Time) (int, error) {
	query := `SELECT COUNT(*) FROM scans WHERE tenant_id = ? AND created_at > ?`

	var count int
	err := d.QueryRow(query, tenantID, since).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count scans: %w", err)
	}

	return count, nil
}

package db

import (
	"fmt"
)

// CreateFinding adds a vulnerability finding to a scan
func (d *DB) CreateFinding(scanID int64, title, description, severity, category, remediation, evidence string, cveID, odpcSection *string) (*Finding, error) {
	query := `
		INSERT INTO findings (scan_id, title, description, severity, category, cve_id, odpc_section, remediation, evidence)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`

	result, err := d.Exec(query, scanID, title, description, severity, category, cveID, odpcSection, remediation, evidence)
	if err != nil {
		return nil, fmt.Errorf("failed to create finding: %w", err)
	}

	id, err := result.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("failed to get finding ID: %w", err)
	}

	return &Finding{
		ID:          id,
		ScanID:      scanID,
		Title:       title,
		Description: description,
		Severity:    severity,
		Category:    category,
		CVEID:       cveID,
		ODPCSection: odpcSection,
		Remediation: remediation,
		Evidence:    evidence,
	}, nil
}

// GetFindingsByScanID retrieves all findings for a specific scan
func (d *DB) GetFindingsByScanID(scanID int64) ([]*Finding, error) {
	query := `
		SELECT id, scan_id, title, description, severity, category, cve_id, odpc_section, remediation, evidence, created_at
		FROM findings WHERE scan_id = ? ORDER BY 
			CASE severity
				WHEN 'critical' THEN 1
				WHEN 'high' THEN 2
				WHEN 'medium' THEN 3
				WHEN 'low' THEN 4
				ELSE 5
			END
	`

	rows, err := d.Query(query, scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to get findings: %w", err)
	}
	defer rows.Close()

	var findings []*Finding
	for rows.Next() {
		var finding Finding
		err := rows.Scan(
			&finding.ID,
			&finding.ScanID,
			&finding.Title,
			&finding.Description,
			&finding.Severity,
			&finding.Category,
			&finding.CVEID,
			&finding.ODPCSection,
			&finding.Remediation,
			&finding.Evidence,
			&finding.CreatedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan finding: %w", err)
		}
		findings = append(findings, &finding)
	}

	return findings, nil
}

// GetFindingsBySeverity returns findings of a specific severity level
func (d *DB) GetFindingsBySeverity(scanID int64, severity string) ([]*Finding, error) {
	query := `
		SELECT id, scan_id, title, description, severity, category, cve_id, odpc_section, remediation, evidence, created_at
		FROM findings WHERE scan_id = ? AND severity = ?
	`

	rows, err := d.Query(query, scanID, severity)
	if err != nil {
		return nil, fmt.Errorf("failed to get findings by severity: %w", err)
	}
	defer rows.Close()

	var findings []*Finding
	for rows.Next() {
		var finding Finding
		err := rows.Scan(
			&finding.ID,
			&finding.ScanID,
			&finding.Title,
			&finding.Description,
			&finding.Severity,
			&finding.Category,
			&finding.CVEID,
			&finding.ODPCSection,
			&finding.Remediation,
			&finding.Evidence,
			&finding.CreatedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan finding: %w", err)
		}
		findings = append(findings, &finding)
	}

	return findings, nil
}

// GetComplianceFindings returns only ODPC compliance-related findings
func (d *DB) GetComplianceFindings(scanID int64) ([]*Finding, error) {
	query := `
		SELECT id, scan_id, title, description, severity, category, cve_id, odpc_section, remediation, evidence, created_at
		FROM findings WHERE scan_id = ? AND category = 'odpc_compliance'
	`

	rows, err := d.Query(query, scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to get compliance findings: %w", err)
	}
	defer rows.Close()

	var findings []*Finding
	for rows.Next() {
		var finding Finding
		err := rows.Scan(
			&finding.ID,
			&finding.ScanID,
			&finding.Title,
			&finding.Description,
			&finding.Severity,
			&finding.Category,
			&finding.CVEID,
			&finding.ODPCSection,
			&finding.Remediation,
			&finding.Evidence,
			&finding.CreatedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan finding: %w", err)
		}
		findings = append(findings, &finding)
	}

	return findings, nil
}

// GetFindingsSummary returns counts by severity for a scan
func (d *DB) GetFindingsSummary(scanID int64) (map[string]int, error) {
	query := `
		SELECT severity, COUNT(*) as count
		FROM findings
		WHERE scan_id = ?
		GROUP BY severity
	`

	rows, err := d.Query(query, scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to get summary: %w", err)
	}
	defer rows.Close()

	summary := make(map[string]int)
	for rows.Next() {
		var severity string
		var count int
		if err := rows.Scan(&severity, &count); err != nil {
			return nil, fmt.Errorf("failed to scan summary: %w", err)
		}
		summary[severity] = count
	}

	return summary, nil
}

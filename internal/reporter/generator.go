// Package reporter generates compliance and vulnerability reports
package reporter

import (
	"bytes"         // For buffering output
	"encoding/json" // For JSON reports
	"fmt"           // For formatting
	"html/template" // For HTML templates
	"strings"       // For string operations
	"time"          // For timestamps

	"ke-scan/internal/db" // Database types
)

// Report represents a complete security report
type Report struct {
	ScanID          int64                  `json:"scan_id"`
	TargetURL       string                 `json:"target_url"`
	ScanDate        time.Time              `json:"scan_date"`
	Summary         ReportSummary          `json:"summary"`
	Vulnerabilities []*db.Finding          `json:"vulnerabilities"`
	Compliance      []*db.Finding          `json:"compliance"`
	Recommendations []string               `json:"recommendations"`
	Metadata        map[string]interface{} `json:"metadata"`
}

// ReportSummary provides high-level statistics
type ReportSummary struct {
	TotalFindings   int      `json:"total_findings"`
	CriticalCount   int      `json:"critical_count"`
	HighCount       int      `json:"high_count"`
	MediumCount     int      `json:"medium_count"`
	LowCount        int      `json:"low_count"`
	InfoCount       int      `json:"info_count"`
	ComplianceScore float64  `json:"compliance_score"` // 0-100
	RiskLevel       string   `json:"risk_level"`       // Low, Medium, High, Critical
	TopRisks        []string `json:"top_risks"`
}

// Generator creates reports in various formats
type Generator struct {
	templates *template.Template // HTML templates for reports
}

// NewGenerator creates a new report generator
func NewGenerator() *Generator {
	return &Generator{}
}

// GenerateFromScan creates a report from scan findings
func (g *Generator) GenerateFromScan(scan *db.Scan, findings []*db.Finding) (*Report, error) {
	// Separate vulnerabilities from compliance findings
	var vulns, compliance []*db.Finding
	for _, f := range findings {
		if f.Category == "odpc_compliance" {
			compliance = append(compliance, f)
		} else {
			vulns = append(vulns, f)
		}
	}

	// Calculate summary statistics
	summary := g.calculateSummary(vulns, compliance)

	// Generate recommendations based on findings
	recommendations := g.generateRecommendations(findings)

	return &Report{
		ScanID:          scan.ID,
		TargetURL:       scan.TargetURL,
		ScanDate:        time.Now(),
		Summary:         summary,
		Vulnerabilities: vulns,
		Compliance:      compliance,
		Recommendations: recommendations,
		Metadata: map[string]interface{}{
			"generator": "KE-SCAN",
			"version":   "1.0.0",
		},
	}, nil
}

// calculateSummary computes statistics from findings
func (g *Generator) calculateSummary(vulns, compliance []*db.Finding) ReportSummary {
	summary := ReportSummary{}

	// Count all findings
	allFindings := append(vulns, compliance...)
	summary.TotalFindings = len(allFindings)

	// Count by severity
	for _, f := range allFindings {
		switch f.Severity {
		case "critical":
			summary.CriticalCount++
		case "high":
			summary.HighCount++
		case "medium":
			summary.MediumCount++
		case "low":
			summary.LowCount++
		default:
			summary.InfoCount++
		}
	}

	// Calculate compliance score (percentage of passed compliance checks)
	// Since ConvertComplianceResultsToFindings only adds non-passed results,
	// we need the total check count to compute the score.
	// The compliance findings represent failures only. We default to an
	// assumed total of 6 ODPC checks. In production, pass the total count.
	if len(compliance) > 0 {
		// We track the total number of compliance checks separately.
		// Compliance findings represent FAILURES only.
		// The total ODPC check count is stored in the scan metadata.
		// For now we assume 6 ODPC checks and compute score as:
		// score = (total_checks - failures) / total_checks * 100
		totalChecks := 6 // 6 ODPC checks are registered in odpc.go
		failedCount := len(compliance)
		passed := totalChecks - failedCount
		if passed < 0 {
			passed = 0
		}
		summary.ComplianceScore = float64(passed) / float64(totalChecks) * 100
	} else {
		// No compliance findings means all checks passed
		summary.ComplianceScore = 100.0
	}

	// Determine risk level
	if summary.CriticalCount > 0 {
		summary.RiskLevel = "Critical"
	} else if summary.HighCount > 0 {
		summary.RiskLevel = "High"
	} else if summary.MediumCount > 0 {
		summary.RiskLevel = "Medium"
	} else {
		summary.RiskLevel = "Low"
	}

	// Top risks (simplified)
	summary.TopRisks = []string{
		fmt.Sprintf("%d critical vulnerabilities found", summary.CriticalCount),
		fmt.Sprintf("%d high severity issues found", summary.HighCount),
	}

	return summary
}

// generateRecommendations creates action items from findings
func (g *Generator) generateRecommendations(findings []*db.Finding) []string {
	recommendations := make([]string, 0)
	seen := make(map[string]bool)

	for _, f := range findings {
		if f.Severity == "critical" || f.Severity == "high" {
			// Extract a short recommendation from remediation
			short := strings.Split(f.Remediation, ".")[0]
			if len(short) > 100 {
				short = short[:100] + "..."
			}

			if !seen[short] {
				recommendations = append(recommendations, short)
				seen[short] = true
			}
		}
	}

	// Limit to top 10 recommendations
	if len(recommendations) > 10 {
		recommendations = recommendations[:10]
	}

	return recommendations
}

// ToHTML converts a report to HTML format
func (g *Generator) ToHTML(report *Report) (string, error) {
	// Parse HTML template (you'll create this file)
	tmpl, err := template.ParseFiles("templates/report.html")
	if err != nil {
		// Fallback to basic HTML
		return g.toBasicHTML(report), nil
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, report); err != nil {
		return "", fmt.Errorf("failed to execute template: %w", err)
	}

	return buf.String(), nil
}

// toBasicHTML creates a simple HTML report as fallback
func (g *Generator) toBasicHTML(report *Report) string {
	var html strings.Builder

	html.WriteString(`<!DOCTYPE html><html><head><title>KE-SCAN Report</title>`)
	html.WriteString(`<style>body{font-family:monospace;margin:40px;background:#0A0F0F;color:#E8EAED}</style>`)
	html.WriteString(`</head><body>`)
	html.WriteString(fmt.Sprintf("<h1>Security Scan Report for %s</h1>", report.TargetURL))
	html.WriteString(fmt.Sprintf("<p>Scan Date: %s</p>", report.ScanDate.Format(time.RFC3339)))
	html.WriteString(fmt.Sprintf("<h2>Summary</h2>"))
	html.WriteString(fmt.Sprintf("<p>Risk Level: <strong>%s</strong></p>", report.Summary.RiskLevel))
	html.WriteString(fmt.Sprintf("<p>Critical: %d | High: %d | Medium: %d | Low: %d</p>",
		report.Summary.CriticalCount, report.Summary.HighCount,
		report.Summary.MediumCount, report.Summary.LowCount))

	html.WriteString("<h2>Recommendations</h2><ul>")
	for _, rec := range report.Recommendations {
		html.WriteString(fmt.Sprintf("<li>%s</li>", rec))
	}
	html.WriteString("</ul>")

	html.WriteString("</body></html>")
	return html.String()
}

// ToJSON converts a report to JSON format
func (g *Generator) ToJSON(report *Report) ([]byte, error) {
	return json.MarshalIndent(report, "", "  ")
}

// ToMarkdown converts a report to Markdown format (for READMEs, documentation)
func (g *Generator) ToMarkdown(report *Report) string {
	var md strings.Builder

	md.WriteString(fmt.Sprintf("# Security Scan Report: %s\n\n", report.TargetURL))
	md.WriteString(fmt.Sprintf("**Scan Date:** %s\n\n", report.ScanDate.Format(time.RFC3339)))
	md.WriteString(fmt.Sprintf("**Risk Level:** %s\n\n", report.Summary.RiskLevel))

	md.WriteString("## Summary\n\n")
	md.WriteString(fmt.Sprintf("| Severity | Count |\n"))
	md.WriteString(fmt.Sprintf("|----------|-------|\n"))
	md.WriteString(fmt.Sprintf("| Critical | %d |\n", report.Summary.CriticalCount))
	md.WriteString(fmt.Sprintf("| High     | %d |\n", report.Summary.HighCount))
	md.WriteString(fmt.Sprintf("| Medium   | %d |\n", report.Summary.MediumCount))
	md.WriteString(fmt.Sprintf("| Low      | %d |\n\n", report.Summary.LowCount))

	md.WriteString("## Recommendations\n\n")
	for i, rec := range report.Recommendations {
		md.WriteString(fmt.Sprintf("%d. %s\n", i+1, rec))
	}

	return md.String()
}

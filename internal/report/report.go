package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/zaidrain06/pglockvet/internal/analyzer"
)

// Render formats findings in text, json, or SARIF 2.1.0 format.
func Render(w io.Writer, format string, findings []analyzer.Finding) error {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "text":
		return renderText(w, findings)
	case "json":
		return renderJSON(w, findings)
	case "sarif":
		return renderSARIF(w, findings)
	case "github":
		return renderGitHub(w, findings)
	default:
		return fmt.Errorf("unsupported format %q (expected text|json|sarif|github)", format)
	}
}

func renderGitHub(w io.Writer, findings []analyzer.Finding) error {
	if len(findings) == 0 {
		_, err := fmt.Fprintln(w, "✓ pglockvet: 0 findings detected.")
		return err
	}
	for _, f := range findings {
		cmd := "notice"
		switch f.Severity {
		case analyzer.SeverityCritical, analyzer.SeverityHigh:
			cmd = "error"
		case analyzer.SeverityMedium:
			cmd = "warning"
		}

		cleanFile := strings.TrimPrefix(strings.ReplaceAll(f.File, "\\", "/"), "./")
		msg := f.Message + " Remediation: " + f.Remediation
		if f.CatalogNote != "" {
			msg += " (" + f.CatalogNote + ")"
		}
		msg = strings.ReplaceAll(msg, "%", "%25")
		msg = strings.ReplaceAll(msg, "\r", "%0D")
		msg = strings.ReplaceAll(msg, "\n", "%0A")

		if cleanFile != "" {
			if f.Line > 0 {
				if _, err := fmt.Fprintf(w, "::%s file=%s,line=%d,title=pglockvet %s [%s]::%s\n", cmd, cleanFile, f.Line, f.RuleID, f.Severity, msg); err != nil {
					return err
				}
			} else {
				if _, err := fmt.Fprintf(w, "::%s file=%s,title=pglockvet %s [%s]::%s\n", cmd, cleanFile, f.RuleID, f.Severity, msg); err != nil {
					return err
				}
			}
		} else {
			if _, err := fmt.Fprintf(w, "::%s title=pglockvet %s [%s] (%s)::%s\n", cmd, f.RuleID, f.Severity, f.Table, msg); err != nil {
				return err
			}
		}
	}
	return nil
}

func renderText(w io.Writer, findings []analyzer.Finding) error {
	if len(findings) == 0 {
		_, err := fmt.Fprintln(w, "✓ pglockvet: 0 findings detected.")
		return err
	}
	for _, f := range findings {
		loc := f.Table
		if f.File != "" {
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.File, f.Line)
			} else {
				loc = f.File
			}
		}
		lockPart := ""
		if f.LockMode != "" {
			lockPart = fmt.Sprintf(" [%s]", f.LockMode)
		}
		if _, err := fmt.Fprintf(w, "[%s] %s%s — %s\n", f.Severity, f.RuleID, lockPart, loc); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "  Problem: %s\n", f.Message); err != nil {
			return err
		}
		if f.CatalogNote != "" {
			if _, err := fmt.Fprintf(w, "  Catalog: %s\n", f.CatalogNote); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(w, "  Fix:     %s\n\n", f.Remediation); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(w, "Summary: %d finding(s).\n", len(findings))
	return err
}

func renderJSON(w io.Writer, findings []analyzer.Finding) error {
	if findings == nil {
		findings = []analyzer.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"count":    len(findings),
		"findings": findings,
	})
}

type sarifDoc struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	ShortDescription sarifMessage `json:"shortDescription"`
	HelpURI          string       `json:"helpUri,omitempty"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func renderSARIF(w io.Writer, findings []analyzer.Finding) error {
	rulesMap := make(map[string]sarifRule)
	results := make([]sarifResult, 0, len(findings))
	for _, f := range findings {
		if _, ok := rulesMap[f.RuleID]; !ok {
			rulesMap[f.RuleID] = sarifRule{
				ID: f.RuleID,
				ShortDescription: sarifMessage{
					Text: f.Message,
				},
				HelpURI: "https://github.com/zaidrain06/pglockvet#rule-matrix",
			}
		}
		lvl := "warning"
		switch f.Severity {
		case analyzer.SeverityCritical, analyzer.SeverityHigh:
			lvl = "error"
		case analyzer.SeverityInfo, analyzer.SeverityLow:
			lvl = "note"
		}
		msg := f.Message + " Remediation: " + f.Remediation
		if f.CatalogNote != "" {
			msg += " (" + f.CatalogNote + ")"
		}
		res := sarifResult{
			RuleID:  f.RuleID,
			Level:   lvl,
			Message: sarifMessage{Text: msg},
		}
		uri := strings.TrimPrefix(strings.ReplaceAll(f.File, "\\", "/"), "./")
		if uri == "" {
			uri = "pg_catalog/" + strings.ReplaceAll(f.Table, ".", "/")
		}
		var reg *sarifRegion
		if f.Line > 0 {
			reg = &sarifRegion{StartLine: f.Line}
		}
		res.Locations = []sarifLocation{{
			PhysicalLocation: sarifPhysicalLocation{
				ArtifactLocation: sarifArtifact{URI: uri},
				Region:           reg,
			},
		}}
		results = append(results, res)
	}

	rules := make([]sarifRule, 0, len(rulesMap))
	for _, r := range rulesMap {
		rules = append(rules, r)
	}

	doc := sarifDoc{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "pglockvet",
					InformationURI: "https://github.com/zaidrain06/pglockvet",
					Version:        "0.2.0",
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

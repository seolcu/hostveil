package triage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ExportCASEUCO serializes a triage bundle's chain-of-custody manifest,
// collected artifacts, MITRE ATT&CK indicators, and correlated attack chains
// into a CASE 1.3 / UCO 1.3 JSON-LD document.
func ExportCASEUCO(dir string) ([]byte, error) {
	res, m, err := Analyze(dir)
	if err != nil {
		return nil, err
	}
	seal, _ := hashFile(filepath.Join(dir, "manifest.json"))
	bundleID := "kb:bundle-" + shortHash(seal+m.Host+m.StartedUTC.Format(time.RFC3339))

	var sig *Signature
	if raw, err := os.ReadFile(filepath.Join(dir, SignatureFile)); err == nil { //nolint:gosec // bundle directory chosen by caller
		var parsed Signature
		if json.Unmarshal(raw, &parsed) == nil {
			sig = &parsed
		}
	}

	graph := make([]map[string]any, 0, len(m.Artifacts)+len(res.Indicators)+len(res.Chains)+6)

	// Investigator / Operator identity.
	opID := "kb:identity-" + shortHash("op:"+m.Operator)
	graph = append(graph, map[string]any{
		"@id":           opID,
		"@type":         "uco-identity:Person",
		"uco-core:name": m.Operator,
	})

	// Host device under examination.
	devID := "kb:device-" + shortHash("host:"+m.Host)
	devNode := map[string]any{
		"@id":           devID,
		"@type":         "uco-observable:Device",
		"uco-core:name": m.Host,
	}
	if m.Kernel != "" {
		devNode["uco-core:description"] = m.Kernel
	}
	graph = append(graph, devNode)

	// Tool descriptor.
	toolID := "kb:tool-" + shortHash("hostveil:"+m.Version)
	toolNode := map[string]any{
		"@id":              toolID,
		"@type":            "uco-tool:Tool",
		"uco-core:name":    m.Tool,
		"uco-tool:version": m.Version,
	}
	if m.BinarySHA256 != "" {
		toolNode["uco-core:hasFacet"] = []map[string]any{{
			"@type": "uco-observable:ContentDataFacet",
			"uco-observable:hash": []map[string]any{{
				"@type":                "uco-types:Hash",
				"uco-types:hashMethod": "SHA256",
				"uco-types:hashValue":  m.BinarySHA256,
			}},
		}}
	}
	graph = append(graph, toolNode)

	// Collected artifacts as UCO Observable File objects.
	artifactIDs := make([]map[string]string, 0, len(m.Artifacts))
	for _, a := range m.Artifacts {
		if a.SHA256 == "" {
			continue
		}
		aid := "kb:artifact-" + shortHash(a.Path+":"+a.SHA256)
		artifactIDs = append(artifactIDs, map[string]string{"@id": aid})
		facets := []map[string]any{
			{
				"@type":                      "uco-observable:FileFacet",
				"uco-observable:fileName":    filepath.Base(a.Path),
				"uco-observable:filePath":    a.Path,
				"uco-observable:sizeInBytes": a.Size,
			},
			{
				"@type": "uco-observable:ContentDataFacet",
				"uco-observable:hash": []map[string]any{{
					"@type":                "uco-types:Hash",
					"uco-types:hashMethod": "SHA256",
					"uco-types:hashValue":  a.SHA256,
				}},
			},
		}
		node := map[string]any{
			"@id":               aid,
			"@type":             "uco-observable:File",
			"uco-core:name":     a.Name,
			"uco-core:tag":      []string{fmt.Sprintf("phase:%d", a.Phase), "kind:" + a.Kind},
			"uco-core:hasFacet": facets,
		}
		if a.Source != "" {
			node["uco-core:description"] = a.Source
		}
		graph = append(graph, node)
	}

	// InvestigativeAction (collection).
	actionID := "kb:action-collect-" + shortHash(bundleID)
	graph = append(graph, map[string]any{
		"@id":                   actionID,
		"@type":                 "case-investigation:InvestigativeAction",
		"uco-core:name":         "Live volatile-order triage collection",
		"uco-action:startTime":  m.StartedUTC.Format(time.RFC3339),
		"uco-action:endTime":    m.FinishedUTC.Format(time.RFC3339),
		"uco-action:performer":  map[string]string{"@id": opID},
		"uco-action:instrument": map[string]string{"@id": toolID},
		"uco-action:object":     []map[string]string{{"@id": devID}},
		"uco-action:result":     artifactIDs,
	})

	// ProvenanceRecord (chain of custody).
	provID := "kb:provenance-" + shortHash(bundleID)
	provDesc := fmt.Sprintf("manifest.json SHA-256=%s", seal)
	if sig != nil {
		provDesc += fmt.Sprintf("; ed25519_key_fingerprint=%s; signed_utc=%s", sig.KeyFingerprint, sig.SignedUTC.Format(time.RFC3339))
	}
	graph = append(graph, map[string]any{
		"@id":                              provID,
		"@type":                            "case-investigation:ProvenanceRecord",
		"uco-core:name":                    "Hostveil Triage Bundle Chain of Custody",
		"uco-core:description":             provDesc,
		"case-investigation:exhibitNumber": bundleID,
		"case-investigation:object":        artifactIDs,
	})

	// Indicators mapped to MITRE ATT&CK.
	for i, in := range res.Indicators {
		indID := fmt.Sprintf("kb:indicator-%d-%s", i+1, shortHash(in.ID+in.Detail))
		tags := []string{"verdict:" + string(in.Verdict), "rule:" + in.ID}
		for _, t := range in.MITRE {
			tags = append(tags, "mitre-attack:"+t)
		}
		evList := make([]string, 0, len(in.Evidence))
		for _, e := range in.Evidence {
			if e.Artifact != "" && e.Line > 0 {
				evList = append(evList, fmt.Sprintf("%s:%d", e.Artifact, e.Line))
			} else if e.Artifact != "" {
				evList = append(evList, e.Artifact)
			}
		}
		graph = append(graph, map[string]any{
			"@id":                    indID,
			"@type":                  "uco-core:UcoObject",
			"uco-core:name":          in.Title,
			"uco-core:description":   in.Detail,
			"uco-core:tag":           tags,
			"uco-core:objectMarking": evList,
		})
	}

	// Correlated attack chains.
	for i, ch := range res.Chains {
		chID := fmt.Sprintf("kb:attack-chain-%d-%s", i+1, shortHash(ch.EntityType+":"+ch.Entity))
		tags := []string{"verdict:" + string(ch.MaxVerdict), "entity-type:" + ch.EntityType}
		for _, t := range ch.MITRE {
			tags = append(tags, "mitre-attack:"+t)
		}
		graph = append(graph, map[string]any{
			"@id":                  chID,
			"@type":                "uco-core:Grouping",
			"uco-core:name":        fmt.Sprintf("Attack chain (%s: %s)", ch.EntityType, ch.Entity),
			"uco-core:description": ch.Summary,
			"uco-core:tag":         tags,
			"uco-core:context":     strings.Join(ch.Indicators, ","),
		})
	}

	doc := map[string]any{
		"@context": map[string]string{
			"case-investigation": "https://ontology.caseontology.org/case/investigation/",
			"uco-action":         "https://ontology.unifiedcyberontology.org/uco/action/",
			"uco-core":           "https://ontology.unifiedcyberontology.org/uco/core/",
			"uco-identity":       "https://ontology.unifiedcyberontology.org/uco/identity/",
			"uco-observable":     "https://ontology.unifiedcyberontology.org/uco/observable/",
			"uco-tool":           "https://ontology.unifiedcyberontology.org/uco/tool/",
			"uco-types":          "https://ontology.unifiedcyberontology.org/uco/types/",
			"kb":                 "http://example.org/kb/",
		},
		"@graph": graph,
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

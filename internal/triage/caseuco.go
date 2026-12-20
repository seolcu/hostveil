package triage

import (
	"crypto/sha256"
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
	bundleID := caseID("bundle", seal+m.Host+m.StartedUTC.Format(time.RFC3339))

	var sig *Signature
	if raw, err := os.ReadFile(filepath.Join(dir, SignatureFile)); err == nil { //nolint:gosec // bundle directory chosen by caller
		var parsed Signature
		if json.Unmarshal(raw, &parsed) == nil {
			sig = &parsed
		}
	}

	graph := make([]map[string]any, 0, len(m.Artifacts)+len(res.Indicators)+len(res.Chains)+6)

	// Investigator / Operator identity.
	opID := caseID("identity", m.Operator)
	graph = append(graph, map[string]any{
		"@id":           opID,
		"@type":         "uco-identity:Person",
		"uco-core:name": m.Operator,
	})

	// Host device under examination.
	devID := caseID("device", m.Host)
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
	toolID := caseID("tool", m.Version)
	toolNode := map[string]any{
		"@id":              toolID,
		"@type":            "uco-tool:Tool",
		"uco-core:name":    m.Tool,
		"uco-tool:version": m.Version,
	}
	if m.BinarySHA256 != "" {
		toolNode["uco-core:description"] = "Executable SHA-256 " + m.BinarySHA256
	}
	graph = append(graph, toolNode)

	// Collected artifacts as UCO Observable File objects.
	artifactIDs := make([]map[string]string, 0, len(m.Artifacts))
	for _, a := range m.Artifacts {
		if a.SHA256 == "" {
			continue
		}
		aid := caseID("artifact", bundleID+a.Path)
		artifactIDs = append(artifactIDs, map[string]string{"@id": aid})
		facets := []map[string]any{
			{
				"@id":                        caseID("file-facet", aid),
				"@type":                      "uco-observable:FileFacet",
				"uco-observable:fileName":    filepath.Base(a.Path),
				"uco-observable:filePath":    a.Path,
				"uco-observable:sizeInBytes": a.Size,
			},
			caseHash(aid, a.SHA256),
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
	actionID := caseID("action", bundleID)
	graph = append(graph, map[string]any{
		"@id":                   actionID,
		"@type":                 "case-investigation:InvestigativeAction",
		"uco-core:name":         "Live volatile-order triage collection",
		"uco-action:startTime":  caseTime(m.StartedUTC),
		"uco-action:endTime":    caseTime(m.FinishedUTC),
		"uco-action:performer":  map[string]string{"@id": opID},
		"uco-action:instrument": map[string]string{"@id": toolID},
		"uco-action:object":     []map[string]string{{"@id": devID}},
		"uco-action:result":     artifactIDs,
	})

	// ProvenanceRecord (chain of custody).
	provID := caseID("provenance", bundleID)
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
		"uco-core:object":                  artifactIDs,
	})

	// Indicators mapped to MITRE ATT&CK.
	indicatorIDs := map[string][]map[string]string{}
	for i, in := range res.Indicators {
		indID := caseID("indicator", fmt.Sprint(bundleID, i, in.ID))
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
		desc := []string{in.Detail}
		if len(evList) > 0 {
			desc = append(desc, "Evidence: "+strings.Join(evList, ", "))
		}
		graph = append(graph, map[string]any{
			"@id":                  indID,
			"@type":                "uco-core:UcoObject",
			"uco-core:name":        in.Title,
			"uco-core:description": desc,
			"uco-core:tag":         tags,
		})
		indicatorIDs[in.ID] = append(indicatorIDs[in.ID], map[string]string{"@id": indID})
	}

	// Correlated attack chains.
	for _, ch := range res.Chains {
		chID := caseID("attack-chain", bundleID+ch.EntityType+":"+ch.Entity)
		tags := []string{"verdict:" + string(ch.MaxVerdict), "entity-type:" + ch.EntityType}
		for _, t := range ch.MITRE {
			tags = append(tags, "mitre-attack:"+t)
		}
		members := []map[string]string{}
		for _, id := range ch.Indicators {
			members = append(members, indicatorIDs[id]...)
		}
		graph = append(graph, map[string]any{
			"@id":                  chID,
			"@type":                "uco-core:Grouping",
			"uco-core:name":        fmt.Sprintf("Attack chain (%s: %s)", ch.EntityType, ch.Entity),
			"uco-core:description": ch.Summary,
			"uco-core:tag":         tags,
			"uco-core:context":     []string{"attack-chain"},
			"uco-core:object":      members,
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
			"uco-vocabulary":     "https://ontology.unifiedcyberontology.org/uco/vocabulary/",
			"xsd":                "http://www.w3.org/2001/XMLSchema#",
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

// caseID derives a node's identifier from what it describes, so exporting a
// bundle twice names everything the same. UCO asks for identifiers that end
// in a UUID; this is a version 5 one over SHA-256.
func caseID(kind, s string) string {
	h := sha256.Sum256([]byte(kind + "\x00" + s))
	h[6] = h[6]&0x0f | 0x50
	h[8] = h[8]&0x3f | 0x80
	return fmt.Sprintf("kb:%s-%x-%x-%x-%x-%x", kind, h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

func typed(datatype, value string) map[string]string {
	return map[string]string{"@type": "xsd:" + datatype, "@value": value}
}

func caseTime(t time.Time) map[string]string {
	return typed("dateTime", t.UTC().Format(time.RFC3339))
}

// caseHash is a ContentDataFacet holding one SHA-256. owner names the node it
// belongs to, which its identifiers derive from.
func caseHash(owner, sum string) map[string]any {
	return map[string]any{
		"@id":   caseID("content-facet", owner),
		"@type": "uco-observable:ContentDataFacet",
		"uco-observable:hash": []map[string]any{{
			"@id":                  caseID("hash", owner),
			"@type":                "uco-types:Hash",
			"uco-types:hashMethod": map[string]string{"@type": "uco-vocabulary:HashNameVocab", "@value": "SHA256"},
			"uco-types:hashValue":  typed("hexBinary", sum),
		}},
	}
}

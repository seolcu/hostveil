package web

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestPreviewCarriesBenefitAlongsideWarning(t *testing.T) {
	s, _ := testServer(t)
	rec := serve(s, authed(s, localRequest(http.MethodGet, "/api/preview?id=compose.ds018&service=cache", nil)))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	var preview struct {
		Actions []struct {
			Benefit string `json:"benefit"`
			Warning string `json:"warning"`
		} `json:"actions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	if len(preview.Actions) == 0 {
		t.Fatal("no actions in the preview")
	}
	if preview.Actions[0].Benefit == "" {
		t.Error("action 0 carries no benefit; every registered fix must state one")
	}
}

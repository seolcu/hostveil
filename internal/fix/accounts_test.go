package fix

import (
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

// One weak setting is enough for the finding, and an Auto fix must not relax the
// stricter one beside it.
func TestLoginDefaultsKeepStricterValues(t *testing.T) {
	for _, tc := range []struct{ name, id, in, want string }{
		{"shorter expiry", "accounts.password-aging",
			"PASS_MAX_DAYS\t90\nPASS_MIN_DAYS\t0\n", "PASS_MAX_DAYS\t90\nPASS_MIN_DAYS 1\n"},
		{"longer minimum", "accounts.password-aging",
			"PASS_MAX_DAYS 99999\nPASS_MIN_DAYS 7\n", "PASS_MAX_DAYS 365\nPASS_MIN_DAYS 7\n"},
		{"more rounds", "accounts.password-rounds",
			"SHA_CRYPT_MIN_ROUNDS 1000\nSHA_CRYPT_MAX_ROUNDS 500000\n",
			"SHA_CRYPT_MIN_ROUNDS 5000\nSHA_CRYPT_MAX_ROUNDS 500000\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := model.NewFinding(tc.id, "t", model.SeverityLow, model.SourceAccounts,
				model.RemediationAuto, model.WithEvidence("config", "/etc/login.defs"))
			fx, ok, err := Default().Build(f)
			if !ok || err != nil {
				t.Fatalf("Build: %v, %v", ok, err)
			}
			out, err := fx.Actions[0].Transform([]byte(tc.in))
			if err != nil {
				t.Fatal(err)
			}
			if string(out) != tc.want {
				t.Errorf("got:\n%s\nwant:\n%s", out, tc.want)
			}
		})
	}
}

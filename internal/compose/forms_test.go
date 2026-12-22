package compose

import "testing"

// The rules read the normalized value, so a form that parsed as empty would make
// a compose file full of hardcoded passwords audit clean.

func serviceFrom(t *testing.T, body string) Service {
	t.Helper()
	p, err := Parse("docker-compose.yml", []byte("services:\n  app:\n    image: x\n"+body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	s, ok := p.Services["app"]
	if !ok {
		t.Fatal("the service did not parse at all")
	}
	return s
}

func TestEnvironmentAcceptsBothComposeForms(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want map[string]string
	}{
		{
			name: "map form",
			body: "    environment:\n      POSTGRES_PASSWORD: hunter2\n      POSTGRES_USER: app\n",
			want: map[string]string{"POSTGRES_PASSWORD": "hunter2", "POSTGRES_USER": "app"},
		},
		{
			name: "list form",
			body: "    environment:\n      - POSTGRES_PASSWORD=hunter2\n      - POSTGRES_USER=app\n",
			want: map[string]string{"POSTGRES_PASSWORD": "hunter2", "POSTGRES_USER": "app"},
		},
		{
			// `- NAME` passes the variable through from the host. It must come back
			// empty, or the secret rule would report a value nobody hardcoded.
			name: "list form, pass-through with no value",
			body: "    environment:\n      - POSTGRES_PASSWORD\n",
			want: map[string]string{"POSTGRES_PASSWORD": ""},
		},
		{
			// Only the first = separates.
			name: "list form, value containing =",
			body: "    environment:\n      - DATABASE_URL=postgres://u:p@h/db?sslmode=require\n",
			want: map[string]string{"DATABASE_URL": "postgres://u:p@h/db?sslmode=require"},
		},
		{
			// YAML types the unquoted scalars; the audit wants strings.
			name: "map form with non-string scalars",
			body: "    environment:\n      PORT: 3306\n      DEBUG: true\n      EMPTY:\n",
			want: map[string]string{"PORT": "3306", "DEBUG": "true", "EMPTY": ""},
		},
		{
			name: "absent",
			body: "",
			want: map[string]string{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := serviceFrom(t, tc.body).Environment
			if len(got) != len(tc.want) {
				t.Fatalf("environment = %v, want %v", got, tc.want)
			}
			for k, v := range tc.want {
				if got[k] != v {
					t.Errorf("environment[%q] = %q, want %q", k, got[k], v)
				}
			}
		})
	}
}

func TestEnvFileAcceptsAScalarOrAList(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       []string
	}{
		{"scalar", "    env_file: .env\n", []string{".env"}},
		{"list", "    env_file:\n      - .env\n      - .env.prod\n", []string{".env", ".env.prod"}},
		{"inline list", "    env_file: [.env, .env.prod]\n", []string{".env", ".env.prod"}},
		{"long form", "    env_file:\n      - path: .env\n        required: false\n", []string{".env"}},
		{"absent", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := serviceFrom(t, tc.body).EnvFile
			if len(got) != len(tc.want) {
				t.Fatalf("env_file = %v, want %v", got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Errorf("env_file[%d] = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

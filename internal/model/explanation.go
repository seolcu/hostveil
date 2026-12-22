package model

// Explanation is the plain-language explanation of a finding. Plain is always
// populated; AI only when the user opted in and a provider was reachable.
type Explanation struct {
	Plain   string `json:"plain"`
	AI      string `json:"ai,omitempty"`
	AIError string `json:"ai_error,omitempty"`
}

// Advice is an Explanation for a whole set of findings: Plain lists every
// active fixable finding's benefit and side effect, and AI is a verdict across
// all of them.
type Advice struct {
	Plain   string `json:"plain"`
	AI      string `json:"ai,omitempty"`
	AIError string `json:"ai_error,omitempty"`
}

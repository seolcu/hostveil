package check

import "strings"

// Coverage records what a checker did and did not manage to examine. Use
// Covered for each success and Missed for each blind spot. Err then reports every
// gap at once, where returning at the first one would hide the rest.
type Coverage struct {
	covered int
	total   int
	reasons []string
}

// Covered records n units the checker successfully examined.
func (c *Coverage) Covered(n int) {
	c.covered += n
	c.total += n
}

// Missed records n units the checker could not examine and the reason shown in
// every UI. n is zero for a gap that cannot be counted. The reason is empty when
// another entry already states the cause; the units still lower the fraction.
func (c *Coverage) Missed(n int, reason string) {
	c.total += n
	if reason != "" {
		c.reasons = append(c.reasons, reason)
	}
}

// Err returns nil when no reason was recorded, and otherwise a *PartialError
// joining every reason with "; " in recording order. Units missed with an empty
// reason do not degrade the domain by themselves.
func (c *Coverage) Err() error {
	if len(c.reasons) == 0 {
		return nil
	}
	return &PartialError{
		Reason:  strings.Join(c.reasons, "; "),
		Covered: c.covered,
		Total:   c.total,
	}
}

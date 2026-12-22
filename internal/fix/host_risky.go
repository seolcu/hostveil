package fix

import (
	"fmt"
	"strings"

	"github.com/seolcu/hostveil/internal/model"
)

// registerHostRisky wires the host findings whose remediation is an exec action
// the operator has to accept: a reboot, or disabling an account something might
// depend on.
func registerHostRisky(r *Registry) {
	r.Register("updates.reboot-required", buildScheduleReboot)
	r.Register("accounts.uid0", buildDisableRogueRoot)
	r.Register("accounts.weak-password-hash", buildExpireWeakPassword)
}

// rebootDelay is how long `shutdown -r` waits: long enough for Hostveil to
// record the fix and for the operator to read the result or run `shutdown -c`.
const rebootDelay = "+1"

func buildScheduleReboot(model.Finding) (Fix, error) {
	return Fix{
		Label:          "Reboot the host to load the installed updates",
		Kind:           model.RemediationReview,
		IndividualOnly: true,
		Actions: []Action{{
			Label: "Reboot in one minute (`shutdown -r " + rebootDelay + "`)",
			Benefit: "The host starts with the updated kernel and libraries that are already " +
				"installed. Until then, the vulnerabilities they fix are still open.",
			Warning: "Every service on this host goes down until it is back, and you are " +
				"disconnected. Services without a restart policy, and programs you started by hand, " +
				"stay down afterwards. If the new kernel does not start, you need the console to " +
				"repair the host. You have one minute to cancel with `shutdown -c`. Hostveil cannot " +
				"roll this back.",
			Kind:          ActionExec,
			Commands:      [][]string{{"shutdown", "-r", rebootDelay, "hostveil: rebooting to load installed security updates"}},
			TakesEffectOn: "the reboot, one minute after this is applied",
		}},
	}, nil
}

// firstAccount is the first of a comma-separated "accounts" evidence list. These
// fixes act on one account at a time; the next scan reports the rest.
func firstAccount(f model.Finding) (string, error) {
	account, _, _ := strings.Cut(f.Evidence["accounts"], ", ")
	if account == "" {
		return "", fmt.Errorf("finding %s does not name any accounts; scan again before fixing", f.ID)
	}
	return account, nil
}

func buildDisableRogueRoot(f model.Finding) (Fix, error) {
	account, err := firstAccount(f)
	if err != nil {
		return Fix{}, err
	}
	return Fix{
		Label:          "Disable " + account + ", an account with UID 0",
		Kind:           model.RemediationReview,
		IndividualOnly: true,
		Actions: []Action{
			{
				Label: "Lock and expire " + account + " (`usermod --lock --expiredate 1`)",
				Benefit: "Nobody can log in as " + account + " with a password, an SSH key or `su`. " +
					"The account and its files stay in place, so you can find out where it came from.",
				Warning: "Anything on this host that logs in as " + account + " stops working, such " +
					"as a recovery procedure, a monitoring tool or a second admin login. " + noRollback + " " +
					"To undo it, run `usermod --unlock --expiredate '' " + account + "`.",
				Kind:     ActionExec,
				Commands: [][]string{{"usermod", "--lock", "--expiredate", "1", account}},
			},
			{
				Label:   "Delete " + account + " (`userdel`), keeping its home directory",
				Benefit: "The second root account is gone, so nobody can turn it back on.",
				Warning: "The account and its group are deleted. Files " + account + " owned look " +
					"like root's from then on, because both have UID 0. If you do not know yet how " +
					"the account got there, lock it first. " + noRollback,
				Kind:     ActionExec,
				Commands: [][]string{{"userdel", account}},
			},
		},
	}, nil
}

func buildExpireWeakPassword(f model.Finding) (Fix, error) {
	account, err := firstAccount(f)
	if err != nil {
		return Fix{}, err
	}
	return Fix{
		Label:          "Force " + account + " to choose a new password",
		Kind:           model.RemediationReview,
		IndividualOnly: true,
		Actions: []Action{{
			Label: "Expire " + account + "'s password (`passwd --expire`)",
			Benefit: account + " has to set a new password at the next login. The new one is stored " +
				"with the system's current hashing method, which replaces the weak DES or MD5 hash.",
			Warning: "The next login as " + account + " stops until the password is changed. A " +
				"script or an FTP client that logs in with the password fails. The weak hash stays " +
				"in /etc/shadow until the change. Check that ENCRYPT_METHOD in /etc/login.defs is " +
				"SHA512 or YESCRYPT, or the new hash is weak too. " + noRollback,
			Kind:          ActionExec,
			Commands:      [][]string{{"passwd", "--expire", account}},
			TakesEffectOn: account + "'s next password change",
		}},
	}, nil
}

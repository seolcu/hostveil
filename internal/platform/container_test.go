package platform

import (
	"strings"
	"testing"
)

func TestContainerRuntimeReadsEachRuntimesOwnMarker(t *testing.T) {
	for _, tc := range []struct {
		name     string
		evidence ContainerEvidence
		want     bool
		says     string
	}{
		{
			name:     "docker",
			evidence: ContainerEvidence{DockerEnv: true},
			want:     true, says: "/.dockerenv",
		},
		{
			name:     "podman writes both",
			evidence: ContainerEvidence{ContainerEnv: true, InitEnviron: "container=podman\x00PATH=/usr/bin"},
			want:     true, says: "/run/.containerenv",
		},
		{
			name:     "systemd-nspawn names itself on pid 1",
			evidence: ContainerEvidence{InitEnviron: "PATH=/usr/bin\x00container=systemd-nspawn\x00"},
			want:     true, says: "systemd-nspawn",
		},
		{
			name:     "lxc names itself on pid 1",
			evidence: ContainerEvidence{InitEnviron: "container=lxc\x00"},
			want:     true, says: "lxc",
		},
		{
			name:     "cgroup v1 path, no other marker",
			evidence: ContainerEvidence{InitCgroup: "12:pids:/docker/3b8f1e\n11:cpu:/docker/3b8f1e\n"},
			want:     true, says: "cgroup",
		},
		{
			name:     "kubernetes",
			evidence: ContainerEvidence{InitCgroup: "0::/kubepods/besteffort/pod9f/2a1b\n"},
			want:     true, says: "cgroup",
		},
		{
			name:     "an ordinary host",
			evidence: ContainerEvidence{InitEnviron: "PATH=/usr/bin\x00HOME=/root\x00", InitCgroup: "0::/init.scope\n"},
			want:     false,
		},
		{
			name:     "a host with nothing readable about pid 1",
			evidence: ContainerEvidence{},
			want:     false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, why := containerRuntime(tc.evidence)
			if got != tc.want {
				t.Fatalf("containerRuntime = %v (%q), want %v", got, why, tc.want)
			}
			if !got {
				if why != "" {
					t.Errorf("a host must carry no reason, got %q", why)
				}
				return
			}
			if !strings.Contains(why, tc.says) {
				t.Errorf("reason %q does not name %q; a skip the operator cannot act on "+
					"is the thing this gate is supposed to replace", why, tc.says)
			}
		})
	}
}

// A host running Docker has cgroup paths that contain "container". Reading it as
// one would skip the firewall domain on most of the hosts Hostveil is for.
func TestADockerHostIsNotAContainer(t *testing.T) {
	for _, cgroup := range []string{
		"0::/init.scope\n",
		"0::/system.slice/containerd.service\n", // the daemon, running on the host
		"0::/system.slice/docker.service\n",
		"11:name=systemd:/user.slice/user-1000.slice/session-3.scope\n",
	} {
		if got, why := containerRuntime(ContainerEvidence{InitCgroup: cgroup}); got {
			t.Errorf("cgroup %q read as a container (%q)", strings.TrimSpace(cgroup), why)
		}
	}
}

func TestAssumeHostOptsOutOfTheGate(t *testing.T) {
	t.Setenv(AssumeHostEnv, "1")
	if got, why := ContainerRuntime(); got {
		t.Errorf("ContainerRuntime = true (%q) with %s set", why, AssumeHostEnv)
	}
}

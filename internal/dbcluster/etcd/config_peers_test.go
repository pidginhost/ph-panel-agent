package etcd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestConfiguredPeerHostsRejectsIncompleteIdentity(t *testing.T) {
	const self = "m1=https://10.0.0.1:2380"
	const other = ",m3=https://10.0.0.3:2380"
	for _, tc := range []struct {
		name, member, advertise, cluster string
	}{
		{"missing member name", "", "https://10.0.0.1:2380", self + other},
		{"missing self entry", "m1", "https://10.0.0.1:2380", "m2=https://10.0.0.2:2380" + other},
		{"self name with another address", "m1", "https://10.0.0.1:2380", "m1=https://10.0.0.2:2380" + other},
		{"duplicate self name", "m1", "https://10.0.0.1:2380", self + ",m1=https://10.0.0.2:2380" + other},
		{"duplicate peer name", "m1", "https://10.0.0.1:2380", self + ",m3=https://10.0.0.2:2380" + other},
		{"self port mismatch", "m1", "https://10.0.0.1:2381", self + other},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			body, err := yaml.Marshal(etcdConfig{Name: tc.member, InitialAdvertisePeerURLs: tc.advertise, InitialCluster: tc.cluster})
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "etcd.conf.yml"), body, 0600))
			hosts, err := ConfiguredPeerHosts(dir)
			require.Error(t, err)
			assert.Nil(t, hosts, "an inconsistent config must never produce a partial peer list")
		})
	}
}

func TestConfiguredPeerHostsValidatesURLs(t *testing.T) {
	for _, raw := range []string{
		"https://10.0.0.2", "https://10.0.0.2:0", "https://10.0.0.2:65536",
		"http://10.0.0.2:2380", "//10.0.0.2:2380", "https://10.0.0.2:2380/path",
		"https://10.0.0.2:2380?token=private-value", "https://10.0.0.2:2380#private-value",
		"https://user:private-value@10.0.0.2:2380", "https://user:private-value@[invalid]:bad",
		"https://2001:db8::2:2380",
	} {
		t.Run(raw, func(t *testing.T) {
			for _, self := range []bool{false, true} {
				p, _ := newTestProvisioner(t, healthyExec(t))
				spec := specWithDefaults(validSpec())
				index := 1
				if self {
					index = 0
				}
				spec.InitialCluster[index].PeerURL = raw
				require.NoError(t, p.writeConfig(spec, clusterNewState))
				hosts, err := ConfiguredPeerHosts(p.paths.ConfigDir)
				require.Error(t, err)
				assert.Nil(t, hosts)
				assert.NotContains(t, err.Error(), "private-value")
			}
		})
	}
}

func TestConfiguredPeerHostsCanonicalAddresses(t *testing.T) {
	for _, tc := range []struct {
		name, advertise string
		members         []Peer
		want            []string
	}{
		{
			name: "IPv6 self aliases and duplicates", advertise: "2001:db8::1",
			members: []Peer{
				{"m1", "https://[2001:0db8:0:0::1]:2380"},
				{"alias", "https://[2001:db8::1]:2381"},
				{"m2", "https://[2001:0db8:0:0::2]:2380"},
				{"m3", "https://[2001:db8::2]:2381"},
			},
			want: []string{"2001:db8::2"},
		},
		{
			name: "mapped IPv4 self aliases and duplicates", advertise: "10.0.0.1",
			members: []Peer{
				{"m1", "https://10.0.0.1:2380"},
				{"alias", "https://[::ffff:10.0.0.1]:2381"},
				{"m2", "https://[::ffff:10.0.0.2]:2380"},
				{"m3", "https://10.0.0.2:2381"},
			},
			want: []string{"10.0.0.2"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := newTestProvisioner(t, healthyExec(t))
			spec := specWithDefaults(validSpec())
			spec.AdvertiseHost, spec.InitialCluster = tc.advertise, tc.members
			require.NoError(t, p.writeConfig(spec, clusterNewState))
			hosts, err := ConfiguredPeerHosts(p.paths.ConfigDir)
			require.NoError(t, err)
			assert.Equal(t, tc.want, hosts)
		})
	}
}

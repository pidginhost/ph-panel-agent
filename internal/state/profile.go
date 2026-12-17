package state

const (
	nodeProfileBucket = "node_profile"
	nodeProfileKey    = "current"
)

// NodeProfile returns the profile the agent last ran with. Empty means a
// hosting or DNS-only node, which is also every node from before profiles.
func (s *Store) NodeProfile() (string, error) {
	raw, err := s.Get(nodeProfileBucket, nodeProfileKey)
	return string(raw), err
}

// SetNodeProfile records the profile the agent runs with. An empty one
// removes the entry, so there is one way to say "no profile".
func (s *Store) SetNodeProfile(profile string) error {
	if profile == "" {
		return s.Delete(nodeProfileBucket, nodeProfileKey)
	}
	return s.Set(nodeProfileBucket, nodeProfileKey, []byte(profile))
}

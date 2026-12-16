package nginx

// accountVHost identifies the owner even when the Linux username is reused.
// An empty ID in a pending change removes the loaded record.
type accountVHost struct {
	id        string
	suspended bool
}

// LoadedAccount returns the loaded domain names and whether each is suspended.
// The caller gets a snapshot taken under the same lock as NginxReloaded.
func (p *Provisioner) LoadedAccount(id string) map[string]bool {
	unlock := LockConfigMutation()
	defer unlock()
	result := map[string]bool{}
	for name, host := range p.static.loadedHosts {
		if host.id == id {
			result[name] = host.suspended
		}
	}
	return result
}

// noteAccountVHost stages the new form with its file. Only a successful
// reload publishes it. An unchanged file seen for the first time after
// startup is known to be loaded once this process has reloaded nginx.
func (p *Provisioner) noteAccountVHost(change *ConfigChange, name string, host accountVHost, changed bool) {
	pending := p.static.pendingHosts
	previous, exists := pending[name]
	if !changed && !exists && p.static.reloaded {
		if host.id != "" {
			p.static.loadedHosts[name] = host
		}
		return
	}
	if !exists && host == p.static.loadedHosts[name] {
		return
	}
	set := func(value accountVHost, present bool) func() error {
		return func() error {
			if present {
				pending[name] = value
			} else {
				delete(pending, name)
			}
			return nil
		}
	}
	pending[name] = host
	change.Record(set(previous, exists), set(host, true))
}

func (s *staticState) publishAccountVHosts() {
	for name, host := range s.pendingHosts {
		if host.id == "" {
			delete(s.loadedHosts, name)
		} else {
			s.loadedHosts[name] = host
		}
	}
	clear(s.pendingHosts)
}

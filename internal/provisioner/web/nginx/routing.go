package nginx

// Routing ties a routing choice to the release the agent last confirmed.
type Routing struct {
	Domain, Release, Source string
}

// StaticRouting copies only the requested primary sites from a single nginx
// snapshot. A reused username or a domain in transition is insufficient proof
// of ownership. Both the loaded account ID and the rules owner must match.
func (p *Provisioner) StaticRouting(id, user string, names []string) []Routing {
	unlock := LockConfigMutation()
	defer unlock()
	var result []Routing
	for _, name := range names {
		host, ok := p.static.loadedHosts[name]
		d := p.static.domains[name]
		if !ok || host.id != id || d == nil || !d.static || !d.loaded || d.site != name || d.tenant != user {
			continue
		}
		st := p.static.sites[name]
		if st == nil || st.owner != user || !st.read || st.reread || st.live == nil || st.live.ID == "" || st.unapplied || p.static.unloaded[name] {
			continue
		}
		if source := st.inForce.effective.SPASource; source != "" {
			result = append(result, Routing{Domain: name, Release: st.live.ID, Source: string(source)})
		}
	}
	return result
}

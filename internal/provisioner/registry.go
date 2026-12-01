package provisioner

import "fmt"

type Registry struct {
	provisioners map[string]Provisioner
}

func NewRegistry() *Registry {
	return &Registry{provisioners: make(map[string]Provisioner)}
}

func (r *Registry) Register(p Provisioner) {
	r.provisioners[p.Name()] = p
}

func (r *Registry) Get(name string) (Provisioner, error) {
	p, ok := r.provisioners[name]
	if !ok {
		return nil, fmt.Errorf("provisioner not found: %s", name)
	}
	return p, nil
}

func (r *Registry) All() []Provisioner {
	out := make([]Provisioner, 0, len(r.provisioners))
	for _, p := range r.provisioners {
		out = append(out, p)
	}
	return out
}

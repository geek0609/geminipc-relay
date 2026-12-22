package main

import (
	_ "embed"
	"html/template"
	"log"
	"net/http"
)

const (
	pageCSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
	// Cloudflare would replace email addresses with a script, which the policy above blocks.
	noTransform = "no-store, no-transform"
)

//go:embed site.html
var siteHTML string

var sitePages = template.Must(template.New("site").Parse(siteHTML))

// siteInfo fills in the public pages. Whoever runs the relay has to name themselves before it shows a privacy policy.
type siteInfo struct {
	Operator, Contact string
}

func (i siteInfo) hasPolicy() bool { return i.Operator != "" && i.Contact != "" }

func (s *Server) handlePage(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if name != "home" && !s.site.hasPolicy() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", pageCSP)
		w.Header().Set("Cache-Control", noTransform)
		err := sitePages.ExecuteTemplate(w, name, map[string]any{
			"Operator": s.site.Operator, "Contact": s.site.Contact, "HasPolicy": s.site.hasPolicy(),
			"MaxMachines": s.prov.cfg.MaxMachinesPerUser, "IdleDays": s.prov.cfg.IdleReapDays, "InactiveMonths": inactiveMonths,
		})
		if err != nil {
			log.Printf("render %s: %v", name, err)
		}
	}
}

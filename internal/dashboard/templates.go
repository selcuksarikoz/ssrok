package dashboard

import (
	"bytes"
	"html/template"
	"net/http"

	"ssrok/internal/ui"
)

func (d *Dashboard) parseTemplates() (*template.Template, error) {
	d.tmplOnce.Do(func() {
		layoutContent, err := ui.Templates.ReadFile("layout.html")
		if err != nil {
			d.tmplErr = err
			return
		}
		dashboardContent, err := ui.Templates.ReadFile("dashboard.html")
		if err != nil {
			d.tmplErr = err
			return
		}
		t, err := template.New("layout").Parse(string(layoutContent))
		if err != nil {
			d.tmplErr = err
			return
		}
		t, err = t.Parse(string(dashboardContent))
		if err != nil {
			d.tmplErr = err
			return
		}
		d.tmpl = t
	})
	return d.tmpl, d.tmplErr
}

func (d *Dashboard) handleIndex(w http.ResponseWriter, r *http.Request) {
	via, ok := d.authenticate(r)
	if !ok {
		writeUnauthorized(w)
		return
	}
	if via != "cookie" {
		d.setAuthCookie(w, r)
	}

	t, err := d.parseTemplates()
	if err != nil {
		http.Error(w, "Dashboard template unavailable", http.StatusInternalServerError)
		return
	}

	var rendered bytes.Buffer
	if err := t.Execute(&rendered, map[string]string{"Title": "ssrok Dashboard"}); err != nil {
		http.Error(w, "Dashboard render error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(rendered.Bytes())
}

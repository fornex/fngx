// SPDX-License-Identifier: GPL-3.0-or-later

package whm

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/phpfpm"
	"github.com/fornex/fngx/internal/services"
)

// Services controls nginx and the PHP-FPM masters (U-6). Each action
// waits a bounded time for a running operation and tests the
// configuration first (package services).
type Services interface {
	// Status is the state of nginx and of the live configuration.
	Status(ctx context.Context) ServiceStatus
	// PHP lists the PHP versions set up for nginx mode.
	PHP(ctx context.Context) ([]phpfpm.VersionStatus, error)
	ReloadNginx(ctx context.Context) error
	RestartNginx(ctx context.Context) error
	// RestartPHP restarts the given masters, or every master with
	// domains when versions is empty.
	RestartPHP(ctx context.Context, versions []model.PHPVersion) ([]model.PHPVersion, error)
}

// ServiceStatus is what the services page shows about nginx ("fngx
// status").
type ServiceStatus struct {
	// Nginx is "running", "stopped" or a problem.
	Nginx string
	PID   int
	// Live is the live configuration generation; Pending says a switch
	// was interrupted and the next operation finishes it.
	Live       string
	Pending    bool
	ApplyError string
}

// Service actions of the form.
const (
	actRebuild      = "rebuild"
	actReloadNginx  = "reload-nginx"
	actRestartNginx = "restart-nginx"
	actRestartPHP   = "restart-php"
)

// servicesView is the data of the services page (U-6).
type servicesView struct {
	Status ServiceStatus
	PHP    []phpfpm.VersionStatus
	PHPErr string
	Active *ops.Job
	Error  string
	// Confirm is the action that waits for a confirmation; Version its
	// PHP version, empty for every version.
	Confirm, Version string
}

// servicesPage shows the state of nginx and the PHP-FPM masters and runs
// the actions of U-6 (customer decision 63): a rebuild of every domain as
// a background job, a reload of nginx at once, and restarts of nginx and
// PHP-FPM after a confirmation, since a restart ends the connections in
// progress.
func (h *Handler) servicesPage(w http.ResponseWriter, r *http.Request, p *page) {
	p.Title, p.Nav = p.T("services.title"), "services"
	if h.Services == nil {
		h.fail(w, http.StatusNotImplemented, p, errors.New("services are not available"))
		return
	}
	v := &servicesView{}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		if err := h.checkPost(r, p.id); err != nil {
			h.fail(w, http.StatusForbidden, p, err)
			return
		}
		action, version := r.PostForm.Get("action"), r.PostForm.Get("version")
		var versions []model.PHPVersion
		if version != "" {
			pv, err := phpfpm.ParseVersion(model.PHPVersion(version))
			if err != nil {
				h.fail(w, http.StatusBadRequest, p, err)
				return
			}
			versions = []model.PHPVersion{pv.Name()}
		}
		confirmed := r.PostForm.Get("confirm") == "yes"
		var err error
		switch action {
		case actRebuild:
			job, jerr := h.Jobs.CreateRebuild(p.id.User)
			if jerr == nil {
				if jerr = h.StartJob(job.ID); jerr != nil {
					if ferr := h.Jobs.Fail(job.ID, jerr); ferr != nil {
						h.logger().Error("jobs", "error", ferr.Error())
					}
				}
			}
			if jerr == nil {
				h.logger().Info("rebuild queued", "user", p.id.User, "job", job.ID)
				http.Redirect(w, r, p.URL("job", "id", job.ID), http.StatusSeeOther)
				return
			}
			err = jerr
		case actReloadNginx:
			if err = h.Services.ReloadNginx(r.Context()); err == nil {
				p.Flash = append(p.Flash, flash{Kind: "success", Text: p.T("services.reloaded")})
			}
		case actRestartNginx, actRestartPHP:
			if !confirmed {
				v.Confirm, v.Version = action, version
				break
			}
			if action == actRestartNginx {
				if err = h.Services.RestartNginx(r.Context()); err == nil {
					p.Flash = append(p.Flash, flash{Kind: "success", Text: p.T("services.nginx_restarted")})
				}
				break
			}
			var done []model.PHPVersion
			done, err = h.Services.RestartPHP(r.Context(), versions)
			for _, d := range done {
				p.Flash = append(p.Flash, flash{Kind: "success", Text: p.T("services.php_restarted", string(d))})
			}
			if err == nil && len(done) == 0 {
				p.Flash = append(p.Flash, flash{Kind: "info", Text: p.T("services.php_none")})
			}
		default:
			h.fail(w, http.StatusBadRequest, p, errors.New("unknown action"))
			return
		}
		h.logger().Info("service action", "user", p.id.User, "action", action, "version", version, "confirmed", confirmed, "error", errText(err))
		if err != nil {
			v.Error, status = err.Error(), http.StatusUnprocessableEntity
			var te *services.TestError
			switch {
			case errors.Is(err, services.ErrBusy):
				v.Error, status = p.T("error.busy"), http.StatusServiceUnavailable
			case errors.Is(err, ops.ErrJobActive):
				status = http.StatusConflict
			case errors.As(err, &te):
				v.Error = p.T("services.test_failed", te.Output)
			}
		}
	}
	v.Status = h.Services.Status(r.Context())
	list, err := h.Services.PHP(r.Context())
	if err != nil {
		v.PHPErr = err.Error()
	}
	for _, s := range list {
		if s.SetUp {
			v.PHP = append(v.PHP, s)
		}
	}
	if v.Active, err = h.Jobs.Active(); err != nil {
		h.logger().Warn("jobs", "error", err.Error())
	}
	if v.Confirm != "" {
		p.Title = p.T("services.confirm_title")
	}
	p.Data = v
	h.render(w, status, "services", p)
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// phpVersionList returns the names of the set-up versions.
func phpVersionList(list []phpfpm.VersionStatus) []model.PHPVersion {
	var out []model.PHPVersion
	for _, s := range list {
		if s.SetUp && !slices.Contains(out, model.PHPVersion(s.Version)) {
			out = append(out, model.PHPVersion(s.Version))
		}
	}
	return out
}

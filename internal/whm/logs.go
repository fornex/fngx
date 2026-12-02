// SPDX-License-Identifier: GPL-3.0-or-later

package whm

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/fornex/fngx/internal/logs"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/pipeline"
)

// logsView is the data of the logs page (U-7).
type logsView struct {
	// Domain is set for the logs of one domain.
	Domain  model.Domain
	Logs    []option
	Log     logs.Log
	Lines   []option
	Query   logs.Query
	Result  *logs.Result
	Error   string
	Problem string
}

// logsPage shows the last lines of one log (U-7, customer decisions 61
// and 62): a server log, or with "domain" a log of that domain. Reading
// changes nothing, so it is a GET and takes no lock.
func (h *Handler) logsPage(w http.ResponseWriter, r *http.Request, p *page) {
	p.Title, p.Nav = p.T("logs.title"), "logs"
	q := r.URL.Query()
	v := &logsView{Query: logs.Query{Lines: logs.DefaultLines, Filter: q.Get("q")}}
	if n, err := strconv.Atoi(q.Get("lines")); err == nil {
		v.Query.Lines = n
	}
	status := http.StatusOK
	if err := v.Query.Check(); err != nil {
		v.Error, status = err.Error(), http.StatusBadRequest
		v.Query = logs.Query{Lines: logs.DefaultLines}
	}
	var list []logs.Log
	if name := q.Get("domain"); name != "" {
		d, err := model.ParseDomain(name)
		if err != nil {
			h.fail(w, http.StatusBadRequest, p, err)
			return
		}
		v.Domain, p.Nav = d, "domains"
		p.Title = p.T("logs.domain_title", string(d))
		ld, err := ops.DomainLogs(r.Context(), h.Core, d)
		if err != nil {
			code := http.StatusInternalServerError
			if errors.Is(err, pipeline.ErrNotFound) {
				code = http.StatusNotFound
			}
			h.fail(w, code, p, err)
			return
		}
		list = h.Logs.Domain(ld)
	} else {
		var versions []model.PHPVersion
		if h.Services != nil {
			php, err := h.Services.PHP(r.Context())
			if err != nil {
				h.logger().Warn("php versions", "error", err.Error())
			}
			versions = phpVersionList(php)
		}
		list = h.Logs.Server(versions)
	}
	for _, l := range list {
		v.Logs = append(v.Logs, option{Value: l.ID, Label: p.logLabel(l)})
	}
	for _, n := range logs.LineChoices {
		v.Lines = append(v.Lines, option{Value: strconv.Itoa(n), Label: strconv.Itoa(n)})
	}
	id := q.Get("log")
	if id == "" && len(list) > 0 {
		id = list[0].ID
	}
	l, ok := logs.Find(list, id)
	if !ok {
		h.fail(w, http.StatusNotFound, p, errors.New("no such log"))
		return
	}
	v.Log = l
	res, err := logs.Tail(l.Path, v.Query, l.Match)
	if err != nil {
		v.Problem = err.Error()
	}
	v.Result = res
	p.Data = v
	h.render(w, status, "logs", p)
}

// logLabel is the name of a log in the list.
func (p *page) logLabel(l logs.Log) string {
	key, _, _ := strings.Cut(l.ID, ":")
	if l.Arg != "" {
		return p.T("log."+key, l.Arg)
	}
	return p.T("log." + key)
}

// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/tmplstore"
)

// JobState is where a background job is.
type JobState string

// Job states.
const (
	JobQueued  JobState = "queued"
	JobRunning JobState = "running"
	JobDone    JobState = "done"
	JobFailed  JobState = "failed"
)

// JobKind is what a job does.
type JobKind string

// Job kinds.
const (
	// JobServer changes the server settings (U-1); the empty kind of jobs
	// written before kinds existed is this one.
	JobServer JobKind = "server"
	// JobRebuild rebuilds every domain without a change (U-6).
	JobRebuild JobKind = "rebuild"
	// JobTemplate saves or removes one of the admin's templates and
	// rebuilds every domain (U-4, customer decision 60).
	JobTemplate JobKind = "template"
	// JobCRS installs, updates or rolls back the OWASP Core Rule Set and
	// rebuilds every domain (S-1, customer decision 66).
	JobCRS JobKind = "crs"
)

// Actions of a JobCRS.
const (
	CRSInstall  = "install"
	CRSUpdate   = "update"
	CRSRollback = "rollback"
)

// CRSFunc carries out a JobCRS action; the command line supplies it
// ("fngx modsecurity crs"), so the page and the command run the same
// code. warnings are shown with the result.
type CRSFunc func(ctx context.Context, action string) (res *pipeline.ChangeResult, warnings []string, err error)

// Job is a server-wide operation applied in the background (customer
// decision W3): rebuilding every domain can take longer than a web
// request may.
type Job struct {
	ID string `json:"id"`
	// Kind is what the job does; empty is JobServer.
	Kind JobKind `json:"kind,omitempty"`
	// Section is the page a change of the server settings came from
	// ("firewall", "deny"); empty is the server settings page.
	Section string `json:"section,omitempty"`
	// User is the WHM user who asked for the change.
	User     string     `json:"user"`
	Created  time.Time  `json:"created"`
	Started  *time.Time `json:"started,omitempty"`
	Finished *time.Time `json:"finished,omitempty"`
	// Version and Edits are the arguments of ChangeServer; for a
	// template, Version is the TemplateVersion the change was made on.
	Version string `json:"version"`
	Edits   []Edit `json:"edits"`
	// Template is the template a JobTemplate changes; Text its new text,
	// nil to remove the admin's template.
	Template string  `json:"template,omitempty"`
	Text     *string `json:"text,omitempty"`
	// Action is what a JobCRS does: CRSInstall, CRSUpdate or
	// CRSRollback.
	Action string     `json:"action,omitempty"`
	State  JobState   `json:"state"`
	PID    int        `json:"pid,omitempty"`
	Result *JobResult `json:"result,omitempty"`
}

// JobResult is the outcome of a job.
type JobResult struct {
	Error    string   `json:"error,omitempty"`
	Changed  bool     `json:"changed"`
	Reverted bool     `json:"reverted,omitempty"`
	Summary  *Summary `json:"summary,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// Summary is the part of a rebuild report an interface shows.
type Summary struct {
	ID        string `json:"id"`
	Applied   bool   `json:"applied"`
	Unchanged bool   `json:"unchanged"`
	Reloaded  bool   `json:"reloaded"`
	Nothing   bool   `json:"nothing,omitempty"`
	// RollbackFailed: nginx may run something else than the live set.
	RollbackFailed bool `json:"rollback_failed,omitempty"`
	Tests          int  `json:"tests"`
	// Counts holds the number of domains per outcome.
	Counts map[pipeline.Outcome]int `json:"counts"`
	// Failed are the domains that were not applied, at most MaxFailed.
	Failed     []pipeline.DomainResult `json:"failed,omitempty"`
	MoreFailed int                     `json:"more_failed,omitempty"`
	UserErrors []pipeline.UserError    `json:"user_errors,omitempty"`
	Warnings   []string                `json:"warnings,omitempty"`
}

// MaxFailed is how many failed domains a summary lists.
const MaxFailed = 50

// Summarize reduces a rebuild report to a Summary; nil gives nil.
func Summarize(rep *pipeline.Report) *Summary {
	if rep == nil {
		return nil
	}
	s := &Summary{
		ID: rep.ID, Applied: rep.Applied, Unchanged: rep.Unchanged, Reloaded: rep.Reloaded,
		Nothing: rep.Nothing, RollbackFailed: rep.RollbackFailed, Tests: rep.Tests,
		Counts: map[pipeline.Outcome]int{}, UserErrors: rep.UserErrors, Warnings: rep.Warnings,
	}
	for _, d := range rep.Domains {
		s.Counts[d.Outcome]++
		if d.Outcome == pipeline.OutcomeApplied || d.Outcome == pipeline.OutcomeRemoved {
			continue
		}
		if len(s.Failed) < MaxFailed {
			s.Failed = append(s.Failed, d)
		} else {
			s.MoreFailed++
		}
	}
	return s
}

// Jobs keeps the jobs in a directory, one JSON file each.
type Jobs struct {
	Dir string
	// Templates is the admin's template directory (JobTemplate).
	Templates tmplstore.Store
	// CRS runs a JobCRS; nil refuses such jobs.
	CRS CRSFunc
	// ModSecAllowed is called after a server change that allows
	// ModSecurity, to set up its audit log (decision 44); it returns
	// warnings. nil does nothing.
	ModSecAllowed func() []string
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// KeepJobs is how many finished jobs are kept.
const KeepJobs = 20

// ErrJobActive is returned when a job is still queued or running.
var ErrJobActive = errors.New("a change of the server settings is still being applied; wait for it to finish")

func (j Jobs) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}
	return time.Now()
}

func (j Jobs) path(id string) (string, error) {
	if id == "" || strings.ContainsFunc(id, func(r rune) bool { return (r < '0' || r > '9') && (r < 'a' || r > 'f') && r != '-' }) {
		return "", fmt.Errorf("bad job id %q", id)
	}
	return filepath.Join(j.Dir, id+".json"), nil
}

// Create stores a new queued change of the server settings and returns
// it. It fails with ErrJobActive while another job is queued or running.
func (j Jobs) Create(user, version string, edits []Edit) (*Job, error) {
	return j.CreateIn("", user, version, edits)
}

// CreateIn is Create for a change made on another page than the server
// settings (Job.Section).
func (j Jobs) CreateIn(section, user, version string, edits []Edit) (*Job, error) {
	return j.create(&Job{Kind: JobServer, Section: section, User: user, Version: version, Edits: edits})
}

// CreateRebuild stores a new queued rebuild of every domain (U-6).
func (j Jobs) CreateRebuild(user string) (*Job, error) {
	return j.create(&Job{Kind: JobRebuild, User: user})
}

// CreateTemplate stores a new queued change of the admin's template name
// (U-4): text replaces it, nil removes it. version is the
// TemplateVersion the change was made on. The change is checked first:
// a stale version is ErrConflict, a change that changes nothing
// ErrTemplateUnchanged.
func (j Jobs) CreateTemplate(user, name, version string, text *string) (*Job, error) {
	noop, err := checkTemplateChange(j.Templates, name, version, text)
	if err != nil {
		return nil, err
	}
	if noop {
		return nil, ErrTemplateUnchanged
	}
	return j.create(&Job{Kind: JobTemplate, User: user, Template: name, Version: version, Text: text})
}

// ErrNoCRS is returned for a rule set job where none can run.
var ErrNoCRS = errors.New("the rule set cannot be changed from here")

// CreateCRS stores a new queued change of the rule set (S-1, decision 66).
func (j Jobs) CreateCRS(user, action string) (*Job, error) {
	switch action {
	case CRSInstall, CRSUpdate, CRSRollback:
	default:
		return nil, fmt.Errorf("unknown rule set action %q", action)
	}
	if j.CRS == nil {
		return nil, ErrNoCRS
	}
	return j.create(&Job{Kind: JobCRS, User: user, Action: action})
}

// KindOf returns the kind of job, JobServer for an empty one.
func (job *Job) KindOf() JobKind {
	if job.Kind == "" {
		return JobServer
	}
	return job.Kind
}

func (j Jobs) create(job *Job) (*Job, error) {
	if active, err := j.Active(); err != nil {
		return nil, err
	} else if active != nil {
		return nil, ErrJobActive
	}
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	now := j.now().UTC()
	// Sorting the IDs sorts the jobs by time.
	job.ID = now.Format("20060102-150405-") + fmt.Sprintf("%09d", now.Nanosecond()) + "-" + hex.EncodeToString(b[:])
	job.Created, job.State = now, JobQueued
	if err := j.save(job); err != nil {
		return nil, err
	}
	j.prune()
	return job, nil
}

func (j Jobs) save(job *Job) error {
	p, err := j.path(job.ID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(j.Dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(job, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(j.Dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// Fail marks a queued job failed, for a job whose process could not be
// started.
func (j Jobs) Fail(id string, cause error) error {
	job, err := j.Load(id)
	if err != nil {
		return err
	}
	now := j.now().UTC()
	job.State, job.Finished = JobFailed, &now
	job.Result = &JobResult{Error: cause.Error()}
	return j.save(job)
}

// Load reads a job. A job left running or queued by a process that is
// gone is reported as failed.
func (j Jobs) Load(id string) (*Job, error) {
	p, err := j.path(id)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p) //nolint:gosec // the name is checked by path
	if err != nil {
		return nil, err
	}
	var job Job
	if err := json.Unmarshal(data, &job); err != nil {
		return nil, fmt.Errorf("job %s: %w", id, err)
	}
	j.checkAlive(&job)
	return &job, nil
}

// startTimeout is how long a job may stay queued before it counts as not
// started.
const startTimeout = time.Minute

func (j Jobs) checkAlive(job *Job) {
	switch job.State {
	case JobRunning:
		if job.PID > 0 && !alive(job.PID) {
			job.State = JobFailed
			job.Result = &JobResult{Error: "the job stopped before it finished; check the operation journal and the configuration with \"" + product.Name + " status\""}
		}
	case JobQueued:
		if j.now().Sub(job.Created) > startTimeout {
			job.State = JobFailed
			job.Result = &JobResult{Error: "the job did not start"}
		}
	}
}

// alive reports whether a process with this ID exists.
func alive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// List returns the jobs, newest first.
func (j Jobs) List() ([]*Job, error) {
	entries, err := os.ReadDir(j.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range entries {
		if id, ok := strings.CutSuffix(e.Name(), ".json"); ok && !strings.HasPrefix(id, ".") {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	slices.Reverse(ids)
	var out []*Job
	for _, id := range ids {
		job, err := j.Load(id)
		if err != nil {
			continue
		}
		out = append(out, job)
	}
	return out, nil
}

// Latest returns the newest job, nil if there is none.
func (j Jobs) Latest() (*Job, error) {
	list, err := j.List()
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return list[0], nil
}

// Active returns the job that is queued or running, nil if none is.
func (j Jobs) Active() (*Job, error) {
	list, err := j.List()
	if err != nil {
		return nil, err
	}
	for _, job := range list {
		if job.State == JobQueued || job.State == JobRunning {
			return job, nil
		}
	}
	return nil, nil
}

func (j Jobs) prune() {
	list, err := j.List()
	if err != nil {
		return
	}
	kept := 0
	for _, job := range list {
		if job.State == JobQueued || job.State == JobRunning {
			continue
		}
		kept++
		if kept > KeepJobs {
			if p, err := j.path(job.ID); err == nil {
				_ = os.Remove(p)
			}
		}
	}
}

// Run runs a queued job in this process, then writes the result in the
// job file.
func (j Jobs) Run(ctx context.Context, c Core, id string) error {
	job, err := j.Load(id)
	if err != nil {
		return err
	}
	if job.State != JobQueued {
		return fmt.Errorf("job %s is %s, not queued", id, job.State)
	}
	started := j.now().UTC()
	job.State, job.PID, job.Started = JobRunning, os.Getpid(), &started
	if err := j.save(job); err != nil {
		return err
	}
	var res *pipeline.ChangeResult
	var warnings []string
	switch job.KindOf() {
	case JobServer:
		res, err = ChangeServer(ctx, c, job.Version, job.Edits)
		if err == nil && res.Changed && j.ModSecAllowed != nil && allowsModSec(job.Edits) {
			warnings = j.ModSecAllowed()
		}
	case JobCRS:
		if j.CRS == nil {
			err = ErrNoCRS
			break
		}
		res, warnings, err = j.CRS(ctx, job.Action)
	case JobRebuild:
		res, err = c.Change(ctx, pipeline.Target{All: true}, func(*store.Store) (func(*store.Store) error, error) { return nil, nil })
	case JobTemplate:
		res, err = ChangeTemplate(ctx, c, j.Templates, job.Template, job.Version, job.Text)
	default:
		err = fmt.Errorf("unknown job kind %q", job.Kind)
	}
	finished := j.now().UTC()
	job.Finished = &finished
	job.Result = &JobResult{Warnings: warnings}
	if res != nil {
		job.Result.Changed, job.Result.Reverted = res.Changed, res.Reverted
		job.Result.Summary = Summarize(res.Rebuild)
	}
	job.State = JobDone
	if err != nil {
		job.State = JobFailed
		job.Result.Error = err.Error()
	}
	if serr := j.save(job); serr != nil {
		return errors.Join(err, serr)
	}
	return err
}

// allowsModSec reports whether edits switch ModSecurity on for the server.
func allowsModSec(edits []Edit) bool {
	for _, e := range edits {
		if e.Key == "modsecurity.enabled" && string(bytes.TrimSpace(e.Value)) == "true" {
			return true
		}
	}
	return false
}

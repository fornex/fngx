// SPDX-License-Identifier: GPL-3.0-or-later

// Package hooks keeps the nginx configuration in line with cPanel when
// accounts and domains change (A-2).
//
// cPanel runs a script for each Standardized Hook event it is registered
// for, with the event as JSON on standard input
// (docs/discovery/cpanel.md, section 2). The script, "fngx hook event",
// does not rebuild anything: it reads which account the event concerns,
// writes one small file into a queue directory and returns, so the cPanel
// action is not slowed down. A systemd path unit starts "fngx hook drain"
// whenever the queue is not empty; the drain takes every queued event,
// registers new domains with the default mode (M-4) and rebuilds the
// affected accounts with one test and one reload for the whole batch
// (A-6). A timer runs a full reconcile periodically, for changes no hook
// reports (docs/hooks.md).
//
// The events and their data were observed on a test server
// (cPanel 134); see docs/hooks.md.
package hooks

// Kind says how an event is turned into a target.
type Kind int

// Kinds.
const (
	// KindUser: the event names the account in one of Fields.
	KindUser Kind = iota
	// KindName: the event names a domain or virtual host in one of
	// Fields; the account is looked up.
	KindName
	// KindFull: the event may remove domains, or names nothing useful;
	// the drain reconciles every account, which also removes domains no
	// longer in cPanel.
	KindFull
)

// Event is one cPanel hook event the plugin registers for, at stage
// "post".
type Event struct {
	Category string
	Name     string
	// Escalate registers the hook with --escalateprivs: Cpanel-category
	// hooks run as the cPanel user otherwise, and could not write to the
	// queue.
	Escalate bool
	Kind     Kind
	// Fields are paths into the event data, tried in order. "args.user"
	// is the key "user" of the object "args".
	Fields []string
	// Domains are paths to domains the event may have turned into
	// something else; they are rebuilt by name, which removes them from
	// nginx when they are no longer domains. An addon domain fires
	// Domain::addsubdomain for its subdomain, then Domain::park onto it
	// (observed): the first event can make the subdomain a domain of its
	// own, which the second ends.
	Domains []string
	// SubDomain, when set, names the paths of a subdomain label and its
	// parent domain; the subdomain is rebuilt by name, like Domains.
	SubDomain *[2]string
	// Rename, when set, names the paths of an account's old and new name:
	// the account's own settings and client rules follow a rename
	// (observed for Accounts::Modify: "user" and "newuser").
	Rename *[2]string
	// Numbered (KindName only): the event may instead name several values
	// as "<field>-1", "<field>-2" and so on at the top of the data, the
	// form of a repeated argument in cPanel's APIs (observed for
	// Lang::PHP::set_vhost_versions); every one becomes a name.
	Numbered bool
}

// Events are the hooks the plugin registers. The Whostmgr events also
// fire for the same actions started from cPanel (UAPI and API 2 calls
// were observed to fire Domain::addsubdomain, Domain::park and
// Domain::delsubdomain); the Cpanel events cover actions observed to fire
// no Whostmgr event. Where docs/hooks.md marks an event as documented but
// not observed, its fields come from cPanel's documentation.
var Events = []Event{
	{Category: "Whostmgr", Name: "Accounts::Create", Kind: KindUser, Fields: []string{"user"}},
	// modifyacct can rename the account and its main domain. The data
	// has the old name ("user"), the new one ("newuser", also when it is
	// the same) and the new main domain ("DNS"), not the old one
	// (observed, cPanel 134): the reconcile finds the old main domain in
	// its own record (pipeline.NamesFile).
	{Category: "Whostmgr", Name: "Accounts::Modify", Kind: KindFull, Rename: &[2]string{"user", "newuser"}},
	{Category: "Whostmgr", Name: "Accounts::Remove", Kind: KindFull},
	// "user" of these two events is the caller ("root"); the account is
	// in "args".
	{Category: "Whostmgr", Name: "Accounts::suspendacct", Kind: KindUser, Fields: []string{"args.user"}},
	{Category: "Whostmgr", Name: "Accounts::unsuspendacct", Kind: KindUser, Fields: []string{"args.user"}},
	{Category: "Whostmgr", Name: "Accounts::SiteIP::set", Kind: KindUser, Fields: []string{"user"}},
	{Category: "Whostmgr", Name: "Domain::addsubdomain", Kind: KindUser, Fields: []string{"user"}},
	// The subdomain is rebuilt by name, which removes it; an addon domain
	// on it is removed by Api2::AddonDomain::deladdondomain or, when the
	// admin removed it, by the reconcile.
	{Category: "Whostmgr", Name: "Domain::delsubdomain", Kind: KindUser, Fields: []string{"user"}, SubDomain: &[2]string{"subdomain", "rootdomain"}},
	{Category: "Whostmgr", Name: "Domain::park", Kind: KindUser, Fields: []string{"user"}, Domains: []string{"target_domain"}},
	{Category: "Whostmgr", Name: "ParkAdmin::park", Kind: KindUser, Fields: []string{"user"}, Domains: []string{"target_domain"}},
	{Category: "Whostmgr", Name: "ParkAdmin::unpark", Kind: KindUser, Fields: []string{"user"}},
	{Category: "Whostmgr", Name: "SSL::installssl", Kind: KindName, Fields: []string{"domain"}},
	{Category: "Whostmgr", Name: "SSL::delssl", Kind: KindUser, Fields: []string{"domainowner"}},
	{Category: "Whostmgr", Name: "AutoSSL::installssl", Kind: KindUser, Fields: []string{"username"}},
	// MultiPHP: the PHP version of a virtual host decides the pool of a
	// domain in nginx mode (PHP-1). Several virtual hosts come as
	// "vhost-1", "vhost-2" and so on.
	{Category: "Whostmgr", Name: "Lang::PHP::set_vhost_versions", Kind: KindName, Fields: []string{"vhost"}, Numbered: true},
	// The system default reaches every domain without a version of its own.
	{Category: "Whostmgr", Name: "Lang::PHP::set_system_default_version", Kind: KindFull},
	// cPanel service subdomains and the hostname (M-2, decision 45):
	// Tweak Settings decide which service subdomains exist, and the event
	// carries no data saying which setting changed (documented; it did not
	// fire for "whmapi1 set_tweaksetting", whose changes the reconcile
	// picks up); upcp renews the certificate of the hostname, for which no
	// event of its own exists (docs/hooks.md).
	{Category: "Whostmgr", Name: "TweakSettings::Main", Kind: KindFull},
	{Category: "System", Name: "upcp", Kind: KindFull},
	{Category: "Cpanel", Name: "Api2::AddonDomain::deladdondomain", Escalate: true, Kind: KindUser, Fields: []string{"user"}, Domains: []string{"args.domain"}},
	{Category: "Cpanel", Name: "Api2::Park::unpark", Escalate: true, Kind: KindUser, Fields: []string{"user"}},
	{Category: "Cpanel", Name: "Api2::SubDomain::changedocroot", Escalate: true, Kind: KindUser, Fields: []string{"user"}},
	{Category: "Cpanel", Name: "UAPI::SSL::install_ssl", Escalate: true, Kind: KindUser, Fields: []string{"user"}},
	{Category: "Cpanel", Name: "UAPI::SSL::delete_ssl", Escalate: true, Kind: KindUser, Fields: []string{"user"}},
	// The account's own MultiPHP change fires no Whostmgr event (observed).
	{Category: "Cpanel", Name: "UAPI::LangPHP::php_set_vhost_versions", Escalate: true, Kind: KindUser, Fields: []string{"user"}},
}

// Stage is the hook stage of every registered event: after the change.
const Stage = "post"

// Find returns the registered event with this category and name.
func Find(category, name string) (Event, bool) {
	for _, e := range Events {
		if e.Category == category && e.Name == name {
			return e, true
		}
	}
	return Event{}, false
}

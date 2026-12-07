// SPDX-License-Identifier: GPL-3.0-or-later

package plugin

import (
	"bytes"
	_ "embed" // the icon and the styles
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"
	"text/template"

	"github.com/fornex/fngx/internal/product"
)

// The section in Jupiter (Guide to cPanel plugins,
// https://api.docs.cpanel.net/guides/guide-to-cpanel-plugins/).
const (
	// Theme is the only theme the plugin guide and install_plugin
	// describe; Meridian does not show third-party plugins yet
	// (docs/discovery/cpanel.md, section 4).
	Theme = "jupiter"
	// FrontendDir is where a theme's interface files go.
	FrontendDir = "/usr/local/cpanel/base/frontend"
	// InstallPlugin and UninstallPlugin are cPanel's commands; both take
	// the directory with install.json (The install_plugin Script,
	// https://docs.cpanel.net/whm/scripts/the-install_plugin-script/).
	InstallPlugin   = "/usr/local/cpanel/scripts/install_plugin"
	UninstallPlugin = "/usr/local/cpanel/scripts/uninstall_plugin"
	// Group is the existing Jupiter group the item goes in ("Domains").
	Group = "domains"
)

// RegisteredMarker is the file the installer writes in the registration
// directory after install_plugin succeeded; cPanel's own record of a
// plugin is not documented.
const RegisteredMarker = ".registered"

// Names of the section's files.
var (
	// PageDir is the directory of the interface files below the theme.
	PageDir = product.Name
	// ScriptName is the page cPanel runs; install_plugin requires a uri
	// ending in live.cgi (or another live.* suffix).
	ScriptName = "index.live.cgi"
	// IconName is the icon in the registration directory.
	IconName = product.Name + ".png"
)

// PagePath is the absolute path of an interface file.
func PagePath(name string) string { return path.Join(FrontendDir, Theme, PageDir, name) }

// PageConfig says where the registration files go.
type PageConfig struct {
	// Registration is the directory given to install_plugin and
	// uninstall_plugin: install.json and the icon.
	Registration string
}

//go:embed icon.png
var icon []byte

//go:embed app.css
var appCSS []byte

var plainPath = regexp.MustCompile(`^/[A-Za-z0-9/_.-]+$`)

// PageFiles returns the interface files (the page and its styles) and the
// registration files (install.json and the icon).
func PageFiles(cfg PageConfig) ([]File, error) {
	if !plainPath.MatchString(cfg.Registration) {
		return nil, fmt.Errorf("plugin: registration directory %q must be an absolute plain path", cfg.Registration)
	}
	var page bytes.Buffer
	if err := liveTmpl.Execute(&page, map[string]any{
		"Name": product.Name, "FullName": product.FullName, "Namespace": Namespace,
		"Function": UAPIFunction, "MaxRequest": MaxRequest, "MaxBody": MaxBody,
		"Script": "/frontend/" + Theme + "/" + PageDir + "/" + ScriptName,
	}); err != nil {
		return nil, err
	}
	item := []map[string]any{{
		"type": "link", "id": Feature, "feature": Feature, "group_id": Group,
		"name": "nginx", "description": "nginx settings of your domains", "icon": IconName, "order": 50,
		"uri": PageDir + "/" + ScriptName, "featuremanager": 1,
	}}
	ij, err := json.MarshalIndent(item, "", "  ")
	if err != nil {
		return nil, err
	}
	return []File{
		{Path: PagePath(ScriptName), Data: page.Bytes(), Mode: 0o755},
		{Path: PagePath("app.css"), Data: appCSS, Mode: 0o644},
		{Path: path.Join(cfg.Registration, "install.json"), Data: append(ij, '\n'), Mode: 0o644},
		{Path: path.Join(cfg.Registration, IconName), Data: icon, Mode: 0o644},
	}, nil
}

// liveTmpl is the page (Guide to the LiveAPI system): it runs as the
// cPanel user, puts the request into the shape of cpanelui.Request and
// passes it to the UAPI function, which takes it to the program as root,
// then prints the page between cPanel's header and footer. It decides
// nothing: the program checks the account, the form token and every
// value.
//
// Checked on cPanel 134 (docs/cpanel.md): the uapi result is under
// cpanelresult.result and Locale::get_attributes gives the user's locale.
// Whether cPanel sets cp_security_token in the environment is not known;
// the session in the URL works.
var liveTmpl = template.Must(template.New("live").Parse(strings.TrimLeft(`
#!/usr/local/cpanel/3rdparty/bin/perl
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The {{.FullName}} section in cPanel, written by "{{.Name}} install";
# changes are overwritten (docs/cpanel.md). It runs as the cPanel user and
# passes the request to the program through the UAPI function
# {{.Namespace}}::{{.Function}}.

use strict;
use warnings;

use Cpanel::LiveAPI ();
use JSON::PP        ();
use MIME::Base64    ();
use Encode          ();

my $MAX_BODY = {{.MaxBody}};
my $SCRIPT   = '{{.Script}}';

my $cpanel = Cpanel::LiveAPI->new();

sub _result {
    my ($res) = @_;
    return ref $res eq 'HASH' && ref $res->{'cpanelresult'} eq 'HASH' ? $res->{'cpanelresult'}{'result'} : undef;
}

sub _plain {
    my ( $status, $text ) = @_;
    print "Status: $status\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n$text\n";
    $cpanel->end();
    exit 0;
}

my $method = $ENV{'REQUEST_METHOD'} // 'GET';
_plain( '405 Method Not Allowed', 'Method not allowed.' ) if $method ne 'GET' && $method ne 'POST';

my $body = '';
if ( $method eq 'POST' ) {
    my $len = $ENV{'CONTENT_LENGTH'} // 0;
    _plain( '413 Payload Too Large', 'The form is too large.' ) if $len !~ m{\A[0-9]{1,9}\z} || $len > $MAX_BODY;
    _plain( '415 Unsupported Media Type', 'Unsupported form.' )
      if ( $ENV{'CONTENT_TYPE'} // '' ) !~ m{\Aapplication/x-www-form-urlencoded(?:\s*;.*)?\z}i;
    binmode STDIN;
    while ( length($body) < $len ) {
        my $n = read( STDIN, $body, $len - length($body), length($body) );
        last if !$n;
    }
    # A form cut short could still pass every check with a value the
    # user did not choose.
    _plain( '400 Bad Request', 'Incomplete form.' ) if length($body) != $len;
}

my $session = $ENV{'cp_security_token'} // '';
if ( $session !~ m{\A/cpsess[0-9]{1,20}\z} ) {
    ($session) = ( ( $ENV{'REQUEST_URI'} // '' ) =~ m{\A(/cpsess[0-9]{1,20})/} );
    $session //= '';
}

my $lang = 'en';
my $loc  = _result( $cpanel->uapi( 'Locale', 'get_attributes' ) );
if ( $loc && ref $loc->{'data'} eq 'HASH' && ( $loc->{'data'}{'locale'} // '' ) =~ m{\A([a-z]{2,3}(?:[_-][A-Za-z0-9]{1,8}){0,3})\z} ) {
    $lang = $1;
}

my $json    = JSON::PP->new->utf8->canonical;
my $request = MIME::Base64::encode_base64(
    $json->encode(
        {
            method  => $method,
            query   => Encode::decode( 'ISO-8859-1', $ENV{'QUERY_STRING'} // '' ),
            body    => Encode::decode( 'ISO-8859-1', $body ),
            session => $session,
            lang    => $lang,
        }
    ),
    ''
);

my $res = _result( $cpanel->uapi( '{{.Namespace}}', '{{.Function}}', { request => $request } ) );
if ( !$res || !$res->{'status'} || ref $res->{'data'} ne 'HASH' ) {
    # Only the refusals written for the client are shown; any other error
    # text may name files or internals of the server.
    my %shown = map { $_ => 1 } (
        'The {{.Name}} feature is not enabled for this account.',
        'This feature is disabled in demo mode.',
        'The {{.Name}} section is available to the account owner only.',
    );
    my @errors = $res && ref $res->{'errors'} eq 'ARRAY' ? grep { defined && $shown{$_} } @{ $res->{'errors'} } : ();
    _plain( '500 Internal Server Error', @errors ? $errors[0] : 'The nginx section is not available.' );
}
my $encoded = $res->{'data'}{'response'} // '';
_plain( '500 Internal Server Error', 'Invalid response.' ) if $encoded !~ m{\A[A-Za-z0-9+/=]+\z};
my $page = eval { $json->decode( MIME::Base64::decode_base64($encoded) ) };
_plain( '500 Internal Server Error', 'Invalid response.' ) if ref $page ne 'HASH';

my %REASON = (
    200 => 'OK', 303 => 'See Other', 400 => 'Bad Request', 403 => 'Forbidden', 404 => 'Not Found',
    409 => 'Conflict', 413 => 'Payload Too Large', 422 => 'Unprocessable Entity',
    500 => 'Internal Server Error', 503 => 'Service Unavailable',
);
my $code = $page->{'status'} // 500;
my $type = $page->{'type'}   // '';
_plain( '500 Internal Server Error', 'Invalid response.' ) if !defined $REASON{$code} || ( $type ne 'text/html; charset=utf-8' && $type ne 'text/plain; charset=utf-8' );
my $status = "$code $REASON{$code}";

# The program checks the redirect; the page checks it again: only to this
# page in the same session, without anything that could split the header.
if ( $code == 303 ) {
    my $location = $page->{'location'} // '';
    my $prefix   = $session . $SCRIPT;
    _plain( '500 Internal Server Error', 'Invalid response.' )
      if index( $location, $prefix ) != 0 || $location =~ m{[\x00-\x20\x7f]} || substr( $location, length $prefix ) !~ m{\A(?:\?.*)?\z};
    print "Status: 303 See Other\r\nLocation: $location\r\n\r\n";
    $cpanel->end();
    exit 0;
}

my $out = Encode::encode( 'UTF-8', $page->{'body'} // '' );
if ( $type ne 'text/html; charset=utf-8' ) {
    print "Status: $status\r\nContent-Type: $type\r\n\r\n", $out;
    $cpanel->end();
    exit 0;
}
my $title = $page->{'title'} // '';
$title =~ s{[\x00-\x1f\x7f]}{}g;
# cPanel's header may not escape the title.
$title =~ s{&}{&amp;}g;
$title =~ s{<}{&lt;}g;
$title =~ s{>}{&gt;}g;
$title =~ s{"}{&quot;}g;
print "Status: $status\r\nContent-Type: text/html; charset=utf-8\r\n\r\n";
print $cpanel->header( Encode::encode( 'UTF-8', $title ) );
print $out;
print $cpanel->footer();
$cpanel->end();
`, "\n")))

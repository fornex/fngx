// SPDX-License-Identifier: GPL-3.0-or-later

// Package plugin makes the files of the client's section in cPanel
// (docs/cpanel.md) that carry a request from the client to the program
// running as root (A-7, customer decision 68):
//
//	live.cgi in Jupiter (as the client)
//	  -> LiveAPI uapi('Fngx', 'request')
//	  -> Cpanel::API::Fngx::request in cPanel's own process (as the client)
//	  -> Cpanel::AdminBin::Call::call('Fngx', 'Client', 'REQUEST')
//	  -> Cpanel::Admin::Modules::Fngx::Client::REQUEST (as root)
//	  -> "fngx cpanel serve --user NAME"
//
// cPanel documents admin modules as the way to run code as root for a
// cPanel user, written in Perl as subclasses of Cpanel::Admin::Base
// (https://api.docs.cpanel.net/guides/guide-to-api-privilege-escalation).
// cPanel 134 lets only its compiled programs call an admin module, not the
// Perl interpreter of a live.cgi (Cpanel/Admin/Base.pm, _allowed_parents,
// read on the test server), so the page calls a UAPI function of its own,
// which runs inside cPanel's process, as cPanel's own
// Cpanel/API/NginxCaching.pm does.
//
// The Perl files only carry an opaque request: base64 text, so nothing on
// the way changes the bytes of a form. The account name comes from cPanel
// (get_caller_username) and is the only argument the program trusts; the
// program checks everything else.
package plugin

import (
	"bytes"
	"fmt"
	"path"
	"strings"
	"text/template"
	"time"

	"github.com/fornex/fngx/internal/product"
)

// Names cPanel knows the plugin by.
const (
	// Namespace is the vendor namespace of the admin module and the name
	// of the UAPI module ("Fngx").
	Namespace = "Fngx"
	// AdminModule is the admin module in Namespace.
	AdminModule = "Client"
	// AdminAction is the module's one action.
	AdminAction = "REQUEST"
	// UAPIFunction is the UAPI function live.cgi calls.
	UAPIFunction = "request"
)

// Feature is the Feature Manager feature of the section (U-10, customer
// decision 70): the id of the install.json item.
var Feature = product.Name

// cPanel's locations.
const (
	// AdminModulesDir is where cPanel loads third-party admin modules
	// from (Guide to API privilege escalation, the admin module method).
	AdminModulesDir = "/var/cpanel/perl/Cpanel/Admin/Modules"
	// UAPIDir is where a custom UAPI module goes
	// (https://api.docs.cpanel.net/cpanel/custom).
	UAPIDir = "/usr/local/cpanel/Cpanel/API"
)

// Limits of the request and the response, as base64 text. The program
// checks them too; the Perl side checks them before it starts anything.
const (
	// MaxBody bounds the form of a POST: the largest form is the
	// client's rules (at most userrules' ceiling of 1 MiB),
	// percent-encoded.
	MaxBody = 3 << 20
	// MaxRequest fits the largest form with the rest of the request, as
	// base64 of JSON.
	MaxRequest = 6 << 20
	// MaxResponse bounds the page the program returns.
	MaxResponse = 16 << 20
)

// ServeTimeout bounds the work of one request in the program; Wait bounds
// the admin module's wait for it. cPanel gives an admin module call 350
// seconds (Cpanel::Admin::Base, _alarm, read on the test server).
const (
	ServeTimeout = 4 * time.Minute
	Wait         = 5 * time.Minute
)

// AdminModulePath is the absolute path of the admin module.
func AdminModulePath() string {
	return path.Join(AdminModulesDir, Namespace, AdminModule+".pm")
}

// UAPIPath is the absolute path of the UAPI module.
func UAPIPath() string { return path.Join(UAPIDir, Namespace+".pm") }

// File is one file the installer writes.
type File struct {
	Path string
	Data []byte
	Mode uint32
}

// Config says where the program is.
type Config struct {
	// Program is the installed program the admin module runs.
	Program string
}

func (cfg Config) data() (map[string]any, error) {
	if !strings.HasPrefix(cfg.Program, "/") || strings.ContainsAny(cfg.Program, "'\\\n\r\x00") {
		return nil, fmt.Errorf("plugin: program %q must be an absolute path without quotes, backslashes or line breaks", cfg.Program)
	}
	return map[string]any{
		"Name": product.Name, "FullName": product.FullName, "Program": cfg.Program,
		"Namespace": Namespace, "Module": AdminModule, "Action": AdminAction,
		"Function": UAPIFunction, "Feature": Feature,
		"MaxRequest": MaxRequest, "MaxResponse": MaxResponse,
		"Timeout": int(ServeTimeout.Seconds()), "Wait": int(Wait.Seconds()),
	}, nil
}

// Files returns the files of the root path: the admin module and the UAPI
// module, which calls it.
func Files(cfg Config) ([]File, error) {
	data, err := cfg.data()
	if err != nil {
		return nil, err
	}
	var out []File
	for _, f := range []struct {
		path string
		tmpl *template.Template
		mode uint32
	}{
		// The module is read by cpsrvd as root; nobody else needs it.
		{AdminModulePath(), adminTmpl, 0o600},
		// cPanel's process runs the UAPI module as the client, so it
		// must be readable.
		{UAPIPath(), uapiTmpl, 0o644},
	} {
		var b bytes.Buffer
		if err := f.tmpl.Execute(&b, data); err != nil {
			return nil, err
		}
		out = append(out, File{Path: f.path, Data: b.Bytes(), Mode: f.mode})
	}
	return out, nil
}

// uapiTmpl is the UAPI module (https://api.docs.cpanel.net/cpanel/custom):
// it checks the feature and demo mode as that page shows, and passes the
// request on to the admin module. It runs as the client: it checks nothing
// the admin module does not check again.
var uapiTmpl = template.Must(template.New("uapi").Parse(`# SPDX-License-Identifier: GPL-3.0-or-later
#
# UAPI module of {{.FullName}}, written by "{{.Name}} install"; changes are
# overwritten (docs/cpanel.md). It runs as the cPanel user and passes the
# request of the {{.Name}} page to the admin module {{.Namespace}}::{{.Module}},
# which runs as root.
package Cpanel::API::{{.Namespace}};

use strict;
use warnings;

use Cpanel::AdminBin::Call ();

our $VERSION = '1.0';

sub {{.Function}} {
    my ( $args, $result ) = @_;

    if ( !main::hasfeature('{{.Feature}}') ) {
        $result->raw_error('The {{.Name}} feature is not enabled for this account.');
        return 0;
    }
    if ( $Cpanel::CPDATA{'DEMO'} ) {
        $result->raw_error('This feature is disabled in demo mode.');
        return 0;
    }
    my ($request) = $args->get('request');
    if ( !defined $request || ref $request || length($request) > {{.MaxRequest}} || $request !~ m{\A[A-Za-z0-9+/=]+\z} ) {
        $result->raw_error('Invalid request.');
        return 0;
    }
    my $response = Cpanel::AdminBin::Call::call( '{{.Namespace}}', '{{.Module}}', '{{.Action}}', $request );
    $result->data( { response => $response } );
    return 1;
}

1;
`))

// adminTmpl is the admin module (Guide to API privilege escalation, the
// admin module method). Cpanel::Admin::Base gives it the caller's account
// from cPanel's session and refuses demo accounts for actions not in
// _demo_actions. It refuses team users (customer decision 76) and
// accounts without the feature (U-10), checks the shape and size of the
// request, and runs the program with a fixed argument list and a clean
// environment.
var adminTmpl = template.Must(template.New("admin").Parse(`# SPDX-License-Identifier: GPL-3.0-or-later
#
# Admin module of {{.FullName}}, written by "{{.Name}} install"; changes are
# overwritten (docs/cpanel.md). cpsrvd runs it as root for the cPanel user
# who called it. It runs "{{.Name}} cpanel serve" for that user.
package Cpanel::Admin::Modules::{{.Namespace}}::{{.Module}};

use strict;
use warnings;

use parent qw( Cpanel::Admin::Base );

use Cpanel::Exception ();
use POSIX ();

use constant _actions => ('{{.Action}}');

my $PROGRAM      = '{{.Program}}';
my $MAX_REQUEST  = {{.MaxRequest}};
my $MAX_RESPONSE = {{.MaxResponse}};
my $TIMEOUT      = {{.Wait}};

sub _refuse {
    my ($message) = @_;
    die Cpanel::Exception::create( 'AdminError', [ message => $message ] );
}

sub {{.Action}} {
    my ( $self, $request ) = @_;

    _refuse('The {{.Name}} section is available to the account owner only.')
      if defined $self->get_caller_team_user();
    _refuse('The {{.Name}} feature is not enabled for this account.')
      if !$self->cpuser_has_feature('{{.Feature}}');
    _refuse('Invalid request.')
      if !defined $request || ref $request || length($request) > $MAX_REQUEST || $request !~ m{\A[A-Za-z0-9+/=]+\z};

    # The name comes from cPanel's session, not from the request. The
    # program checks it again; it is one argument of a fixed list, never
    # seen by a shell.
    my $user = $self->get_caller_username();
    # The pattern of model.User.Validate.
    _refuse('Invalid account.') if !defined $user || $user !~ m{\A[a-z][a-z0-9_-]{0,31}\z};

    local $SIG{'PIPE'} = 'IGNORE';
    pipe( my $in_r,  my $in_w )  or die "pipe: $!\n";
    pipe( my $out_r, my $out_w ) or die "pipe: $!\n";
    my $pid = fork();
    die "fork: $!\n" if !defined $pid;
    if ( !$pid ) {
        close $in_w;
        close $out_r;
        open( STDIN,  '<&', $in_r )      or POSIX::_exit(126);
        open( STDOUT, '>&', $out_w )     or POSIX::_exit(126);
        open( STDERR, '>',  '/dev/null' ) or POSIX::_exit(126);
        %ENV = ( 'PATH' => '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' );
        { no warnings 'exec'; exec {$PROGRAM} $PROGRAM, 'cpanel', 'serve', '--user', $user; }
        POSIX::_exit(127);
    }
    close $in_r;
    close $out_w;
    binmode $in_w;
    binmode $out_r;
    # The program reads the whole request before it writes anything.
    # The program ends its own work after {{.Timeout}} seconds; this is
    # the bound of the wait for it, below cPanel's bound of an admin call.
    # A program that does not answer in time is left to finish what it
    # does (a change cut short is undone by its own pipeline), not killed.
    my $response = '';
    my $ok       = eval {
        local $SIG{'ALRM'} = sub { die "timeout\n" };
        alarm($TIMEOUT);
        {
            # A program that ends before it reads the request makes these
            # fail; its exit status tells.
            no warnings;
            print {$in_w} $request;
            close $in_w;
        }
        while (1) {
            my $n = sysread( $out_r, my $chunk, 65536 );
            die "read: $!\n" if !defined $n;
            last if !$n;
            $response .= $chunk;
            if ( length($response) > $MAX_RESPONSE ) {
                kill 'KILL', $pid;
                last;
            }
        }
        alarm(0);
        1;
    };
    alarm(0);
    close $out_r;
    die "{{.Name}} cpanel serve did not answer in time; see the operation journal\n" if !$ok;
    waitpid( $pid, 0 );
    my $status = $?;
    die "{{.Name}} cpanel serve failed (status $status); see the operation journal\n"
      if $status != 0 || length($response) > $MAX_RESPONSE || $response !~ m{\A[A-Za-z0-9+/=]+\n?\z};
    chomp $response;
    return $response;
}

1;
`))

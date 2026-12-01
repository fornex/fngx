// SPDX-License-Identifier: GPL-3.0-or-later

// Package plugin makes the files that register the WHM pages with cPanel
// (docs/whm.md): the AppConfig file, the CGI wrapper, the Template Toolkit
// template that puts a page into WHM's header and footer, and the icon.
// The installer writes them and runs register_appconfig.
//
// The wrapper is a short Perl program because cPanel documents its ACL
// check and its page template for Perl (customer decision W1). It checks
// the WHM user, runs "fngx whm cgi" and wraps the HTML it returns; the
// program checks the user again and does everything else.
package plugin

import (
	"bytes"
	_ "embed" // the icon
	"fmt"
	"path"
	"strings"
	"text/template"

	"github.com/fornex/fngx/internal/product"
)

// cPanel's locations (docs/discovery/cpanel.md, section 3; docs/whm.md).
const (
	// DocRoot is WHM's document root; AppConfig URLs are relative to it.
	DocRoot = "/usr/local/cpanel/whostmgr/docroot"
	// AppsDir is where register_appconfig keeps registered files.
	AppsDir = "/var/cpanel/apps"
	// RegisterAppConfig and UnregisterAppConfig are cPanel's commands.
	RegisterAppConfig   = "/usr/local/cpanel/bin/register_appconfig"
	UnregisterAppConfig = "/usr/local/cpanel/bin/unregister_appconfig"
	// Perl is cPanel's own Perl, which has its modules.
	Perl = "/usr/local/cpanel/3rdparty/bin/perl"
	// ACL is the WHM privilege the pages need (customer decision W2).
	ACL = "all"
)

// Paths of the plugin's files, below DocRoot except AppConfig.
var (
	// Name is the AppConfig name of the plugin.
	Name = product.Name
	// Script is the URL path of the CGI, which the pages link to.
	Script = "/cgi/" + product.Name + "/index.cgi"
	// TemplateFile is the template, relative to WHM's templates directory.
	TemplateFile = product.Name + "/page.tmpl"
	// IconFile is the icon's name in addon_plugins.
	IconFile = product.Name + ".png"
)

//go:embed icon.png
var icon []byte

// File is one file the installer writes.
type File struct {
	Path string
	Data []byte
	Mode uint32
}

// Config says where the program and the AppConfig file are.
type Config struct {
	// Program is the installed fngx program the wrapper runs.
	Program string
	// AppConfig is where the installer keeps the AppConfig file it
	// registers (cPanel copies it into AppsDir).
	AppConfig string
	// EnvLang and EnvWrap are the environment variables the wrapper
	// sets (whm.EnvLang, whm.EnvWrap); TitleHeader the header it reads.
	EnvLang, EnvWrap, TitleHeader string
}

// CGIPath is the absolute path of the CGI wrapper.
func CGIPath() string { return path.Join(DocRoot, Script) }

// TemplatePath is the absolute path of the page template.
func TemplatePath() string { return path.Join(DocRoot, "templates", TemplateFile) }

// IconPath is the absolute path of the icon.
func IconPath() string { return path.Join(DocRoot, "addon_plugins", IconFile) }

// RegisteredPath is where cPanel keeps the registered AppConfig file.
func RegisteredPath() string { return path.Join(AppsDir, Name+".conf") }

// Files returns every file of the plugin, AppConfig last: it is
// registered only when the files it names exist.
func Files(cfg Config) ([]File, error) {
	// The values go into quoted Perl and Template Toolkit strings.
	for _, v := range []string{cfg.Program, cfg.EnvLang, cfg.EnvWrap, cfg.TitleHeader, product.FullName, product.Name} {
		if strings.ContainsAny(v, "'\\\n\r") {
			return nil, fmt.Errorf("plugin: %q has a quote, backslash or line break", v)
		}
	}
	data := map[string]string{
		"Name": product.Name, "FullName": product.FullName, "Program": cfg.Program,
		"Script": Script, "Template": TemplateFile, "Icon": IconFile, "ACL": ACL, "Perl": Perl,
		"EnvLang": cfg.EnvLang, "EnvWrap": cfg.EnvWrap, "TitleHeader": cfg.TitleHeader,
		"Entry": strings.TrimPrefix(Script, "/cgi/"),
	}
	var out []File
	for _, f := range []struct {
		path string
		tmpl *template.Template
		mode uint32
	}{
		{CGIPath(), wrapperTmpl, 0o755},
		{TemplatePath(), pageTmpl, 0o644},
		{cfg.AppConfig, appConfigTmpl, 0o644},
	} {
		var b bytes.Buffer
		if err := f.tmpl.Execute(&b, data); err != nil {
			return nil, err
		}
		out = append(out, File{Path: f.path, Data: b.Bytes(), Mode: f.mode})
	}
	// The icon goes before the AppConfig file that names it.
	out = append(out[:2], File{Path: IconPath(), Data: icon, Mode: 0o644}, out[2])
	return out, nil
}

// appConfigTmpl is the AppConfig file
// (https://api.docs.cpanel.net/guides/guide-to-whm-plugins/guide-to-whm-plugins-appconfig-configuration-file).
// url limits the app to its CGI; entryurl, relative to cgi/, adds the
// menu link; target=_self opens it inside WHM.
var appConfigTmpl = template.Must(template.New("appconfig").Parse(`# AppConfig of {{.FullName}}, written by "{{.Name}} install" (docs/whm.md).
name={{.Name}}
service=whostmgr
user=root
url={{.Script}}
acls={{.ACL}}
displayname={{.FullName}}
entryurl={{.Entry}}
icon={{.Icon}}
target=_self
searchtext=nginx {{.Name}}
`))

// pageTmpl puts a page into WHM's header and footer
// (https://api.docs.cpanel.net/guides/guide-to-whm-plugins/guide-to-whm-plugins-plugin-files/guide-to-whm-plugins-interfaces).
var pageTmpl = template.Must(template.New("page").Parse(`[%# Page template of {{.FullName}}, written by "{{.Name}} install" (docs/whm.md). %]
[%-
WRAPPER 'master_templates/master.tmpl'
    header = plugin_title
    theme = 'bootstrap'
    skipsupport = 1
    breadcrumbdata = {
        previous = [
            { name = "Home", url = "/scripts/command?PFILE=main" },
            { name = "Plugins", url = "/scripts/command?PFILE=Plugins" },
        ],
        name = '{{.FullName}}',
        url = '{{.Script}}',
    };
-%]
[% plugin_body %]
[%- END -%]
`))

// wrapperTmpl is the CGI. It must stay small: everything it does not
// need to do in Perl is done by the program.
var wrapperTmpl = template.Must(template.New("wrapper").Parse(`#!{{.Perl}}
# SPDX-License-Identifier: GPL-3.0-or-later
#
# WHM plugin wrapper of {{.FullName}}, written by "{{.Name}} install";
# changes are overwritten (docs/whm.md). It checks the WHM user, runs
# "{{.Name}} whm cgi" and puts the page it returns into WHM's header and
# footer.
#
#WHMADDON:{{.Name}}:{{.FullName}}
#ACLS:{{.ACL}}

use strict;
use warnings;
use lib '/usr/local/cpanel';

use Whostmgr::ACLS ();
use Cpanel::Template ();

my $program = '{{.Program}}';

sub fail {
    my ( $status, $text ) = @_;
    print "Status: $status\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n$text\n";
    exit 0;
}

Whostmgr::ACLS::init_acls();
fail( '403 Forbidden', 'Access denied.' ) if !Whostmgr::ACLS::checkacl('{{.ACL}}');

my $lang = eval {
    require Cpanel::Locale;
    Cpanel::Locale->get_handle()->get_language_tag();
};
$ENV{'{{.EnvLang}}'} = defined $lang ? $lang : 'en';
$ENV{'{{.EnvWrap}}'} = '1';

# The program reads the request body from our standard input; no shell.
my $pid = open( my $out, '-|' );
fail( '500 Internal Server Error', 'Cannot start the program.' ) if !defined $pid;
if ( !$pid ) {
    exec {$program} $program, 'whm', 'cgi';
    exit 127;
}
binmode $out;
my $response = do { local $/; <$out> };
close $out;
fail( '500 Internal Server Error', 'The program failed; see the operation journal.' )
  if $? != 0 || !defined $response || $response eq '';

my ( $head, $body ) = split /\r?\n\r?\n/, $response, 2;
$body = '' if !defined $body;
my ( $title, @headers );
for my $line ( split /\r?\n/, $head ) {
    if ( $line =~ /^\Q{{.TitleHeader}}\E:\s*(.*)$/i ) {
        $title = $1;
        next;
    }
    push @headers, $line;
}
if ( !defined $title ) {
    # A redirect, an asset or a plain error: passed on as it is.
    binmode STDOUT;
    print $response;
    exit 0;
}
$title =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg;
print join( "\r\n", @headers ), "\r\n\r\n";
Cpanel::Template::process_template(
    'whostmgr',
    {
        template_file => '{{.Template}}',
        print         => 1,
        plugin_title  => $title,
        plugin_body   => $body,
    }
);
`))

// SPDX-License-Identifier: GPL-3.0-or-later

package bench

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fornex/fngx/internal/model"
)

// DomainsPerAccount is the number of domains (configuration units) of
// each synthetic account: the main domain, two subdomains and an addon
// domain. The main domain also has a parked domain, an alias of its unit.
const DomainsPerAccount = 4

// Tree is a synthetic cPanel data tree in the layout internal/cpanel
// reads, under Root instead of "/".
type Tree struct {
	Root     string
	Accounts []Account
	// Address is the one address of the server, listed by listips; every
	// domain uses it.
	Address string
	// ApacheHTTP and ApacheHTTPS are Apache's ports in cpanel.config.
	ApacheHTTP, ApacheHTTPS int
}

// Account is a synthetic account and its domains, main domain first.
type Account struct {
	User    model.User
	Home    string
	Domains []model.Domain
}

// Domains returns every domain of the tree, in account order.
func (t *Tree) Domains() []model.Domain {
	var out []model.Domain
	for _, a := range t.Accounts {
		out = append(out, a.Domains...)
	}
	return out
}

// Owner returns the account of the n-th domain of Domains.
func (t *Tree) Owner(n int) Account { return t.Accounts[n/DomainsPerAccount] }

// userName and siteName give names that sort in creation order and
// contain no real domain: example is reserved (RFC 2606).
func userName(i int) model.User   { return model.User(fmt.Sprintf("bench%05d", i)) }
func siteName(i int) model.Domain { return model.Domain(fmt.Sprintf("site%05d.example", i)) }

// writeTree writes accounts × DomainsPerAccount domains under root. Every
// domain has TLS: AutoSSL gives every domain of a cPanel server a
// certificate, and nginx -t reads each one. The certificate files have
// the same content; nginx reads and parses each file all the same.
func writeTree(root string, accounts int, address string, apacheHTTP, apacheHTTPS int) (*Tree, error) {
	t := &Tree{Root: root, Address: address, ApacheHTTP: apacheHTTP, ApacheHTTPS: apacheHTTPS}
	combined, err := selfSigned("site.example")
	if err != nil {
		return nil, err
	}
	w := &writer{root: root}
	w.file("var/cpanel/cpanel.config", fmt.Sprintf("apache_port=0.0.0.0:%d\napache_ssl_port=0.0.0.0:%d\nproxysubdomains=0\n", apacheHTTP, apacheHTTPS))
	w.file("var/cpanel/mainip", address+"\n")
	w.file("proc/sys/kernel/hostname", "host.bench.example\n")
	w.file("etc/apache2/conf/httpd.conf", fmt.Sprintf("Listen 0.0.0.0:%d\n<IfModule ssl_module>\n    Listen 0.0.0.0:%d\n</IfModule>\n", apacheHTTP, apacheHTTPS))
	var owners strings.Builder
	for i := range accounts {
		u := userName(i)
		home := filepath.Join(root, "home", string(u))
		main := siteName(i)
		sub, sub2 := "shop."+main, "blog."+main
		addon := model.Domain(fmt.Sprintf("addon%05d.example", i))
		addonSub := "addon." + main // cPanel's subdomain behind an addon domain
		parked := model.Domain(fmt.Sprintf("parked%05d.example", i))
		// cPanel keeps the addon domain's settings under its subdomain;
		// the plugin configures it under the addon domain's own name.
		a := Account{User: u, Home: home, Domains: []model.Domain{main, sub, sub2, addon}}
		t.Accounts = append(t.Accounts, a)

		w.file("var/cpanel/users/"+string(u), fmt.Sprintf("USER=%s\nDNS=%s\nDNS1=%s\nDNS2=%s\nIP=%s\nOWNER=root\nRS=jupiter\n", u, main, addon, parked, address))
		w.file("var/cpanel/userdata/"+string(u)+"/main", fmt.Sprintf(
			"---\naddon_domains:\n  %s: %s\nmain_domain: %s\nparked_domains:\n  - %s\nsub_domains:\n  - %s\n  - %s\n  - %s\n",
			addon, addonSub, main, parked, sub, sub2, addonSub))
		vhost := func(name model.Domain, docroot, aliases string) {
			body := fmt.Sprintf("---\ndocumentroot: %s\ngroup: %s\nhomedir: %s\nip: %s\nowner: root\nport: '80'\nserveradmin: webmaster@%s\nserveralias: %s\nservername: %s\nusecanonicalname: 'Off'\nuser: %s\n",
				docroot, u, home, address, name, aliases, name, u)
			w.file("var/cpanel/userdata/"+string(u)+"/"+string(name), body)
			w.file("var/cpanel/userdata/"+string(u)+"/"+string(name)+"_SSL", strings.Replace(body, "port: '80'", "port: '443'", 1))
			w.file("var/cpanel/ssl/apache_tls/"+string(name)+"/combined", combined)
			w.dir(docroot)
		}
		vhost(main, filepath.Join(home, "public_html"), fmt.Sprintf("%s mail.%s www.%s www.%s", parked, main, main, parked))
		vhost(sub, filepath.Join(home, "public_html", "shop"), "www."+string(sub))
		vhost(sub2, filepath.Join(home, "public_html", "blog"), "www."+string(sub2))
		vhost(addonSub, filepath.Join(home, string(addon)), fmt.Sprintf("%s www.%s", addon, addon))
		w.file(filepath.Join("home", string(u), "public_html", "index.html"), "bench\n")
		for _, d := range []model.Domain{main, sub, sub2, addonSub, addon, parked} {
			fmt.Fprintf(&owners, "%s: %s\n", d, u)
		}
	}
	w.file("etc/userdomains", owners.String()+"*: nobody\n")
	if w.err != nil {
		return nil, w.err
	}
	return t, nil
}

// renewCertificates writes a new certificate for every domain, as an
// AutoSSL run that renews them all would. Each domain's configuration
// names its certificate version, so the next rebuild changes every file.
func (t *Tree) renewCertificates() error {
	combined, err := selfSigned("site.example")
	if err != nil {
		return err
	}
	// One directory per virtual host: an addon domain's certificate is
	// under its cPanel subdomain's name, as cPanel keeps it.
	dirs, err := os.ReadDir(filepath.Join(t.Root, "var/cpanel/ssl/apache_tls"))
	if err != nil {
		return err
	}
	w := &writer{root: t.Root}
	for _, d := range dirs {
		w.file("var/cpanel/ssl/apache_tls/"+d.Name()+"/combined", combined)
	}
	return w.err
}

// listIPs is the answer of "whmapi1 --output=json listips" for the tree:
// one shared address.
func (t *Tree) listIPs() []byte {
	return fmt.Appendf(nil, `{"data":{"ip":[{"mainaddr":1,"public_ip":%[1]q,"dedicated":0,"used":1,"ip":%[1]q,"active":1,"if":"lo"}]},"metadata":{"reason":"OK","command":"listips","version":1,"result":1}}`, t.Address)
}

// writer writes files under root and keeps the first error.
type writer struct {
	root string
	err  error
}

func (w *writer) dir(path string) {
	if w.err != nil {
		return
	}
	// Directories other users' nginx workers read (document roots) must
	// be searchable by them.
	w.err = os.MkdirAll(path, 0o755) //nolint:gosec // document roots are read by the nginx workers
}

func (w *writer) file(name, content string) {
	if w.err != nil {
		return
	}
	p := filepath.Join(w.root, filepath.FromSlash(name))
	if filepath.IsAbs(name) {
		p = name
	}
	if w.err = os.MkdirAll(filepath.Dir(p), 0o755); w.err != nil { //nolint:gosec // see dir
		return
	}
	w.err = os.WriteFile(p, []byte(content), 0o644) //nolint:gosec // synthetic data; certificates are read by the nginx master
}

// selfSigned returns a private key followed by a self-signed certificate
// in PEM, the layout of cPanel's "combined" files.
func selfSigned(name string) (string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return "", err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

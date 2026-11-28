// SPDX-License-Identifier: GPL-3.0-or-later

package cpanel

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// writeScaleTree writes accounts × 4 domains (main, subdomain, addon, and
// a second subdomain) plus a parked domain per account, in the layout of
// testdata/server.
func writeScaleTree(tb testing.TB, root string, accounts int) {
	tb.Helper()
	mk := func(name, content string) {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			tb.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			tb.Fatal(err)
		}
	}
	vhost := func(u, name, aliases string) string {
		return fmt.Sprintf("---\ndocumentroot: /home/%s/%s\ngroup: %s\nhomedir: /home/%s\nip: 192.0.2.10\nowner: root\nport: '80'\nserveradmin: webmaster@%s\nserveralias: %s\nservername: %s\nusecanonicalname: 'Off'\nuser: %s\n",
			u, name, u, u, name, aliases, name, u)
	}
	mk("var/cpanel/cpanel.config", "apache_port=0.0.0.0:81\napache_ssl_port=0.0.0.0:444\n")
	mk("var/cpanel/mainip", "192.0.2.10\n")
	for i := range accounts {
		u := fmt.Sprintf("user%d", i)
		main := fmt.Sprintf("site%d.example", i)
		sub, sub2, addonSub := "shop."+main, "blog."+main, "addon."+main
		addon := fmt.Sprintf("addon%d.example", i)
		parked := fmt.Sprintf("parked%d.example", i)
		mk("var/cpanel/users/"+u, "USER="+u+"\nDNS="+main+"\nIP=192.0.2.10\nOWNER=root\n")
		mk("var/cpanel/userdata/"+u+"/main", fmt.Sprintf("---\naddon_domains:\n  %s: %s\nmain_domain: %s\nparked_domains:\n  - %s\nsub_domains:\n  - %s\n  - %s\n  - %s\n",
			addon, addonSub, main, parked, sub, sub2, addonSub))
		mk("var/cpanel/userdata/"+u+"/"+main, vhost(u, main, parked+" mail."+main+" www."+main+" www."+parked))
		mk("var/cpanel/userdata/"+u+"/"+main+"_SSL", vhost(u, main, "www."+main))
		mk("var/cpanel/ssl/apache_tls/"+main+"/combined", "x")
		mk("var/cpanel/userdata/"+u+"/"+sub, vhost(u, sub, "www."+sub))
		mk("var/cpanel/userdata/"+u+"/"+sub2, vhost(u, sub2, "www."+sub2))
		mk("var/cpanel/userdata/"+u+"/"+addonSub, vhost(u, addonSub, addon+" www."+addon))
	}
}

// BenchmarkFullReadN1 reads every account of a server with 10 000 domains
// (N-1), as "rebuild all" does: one Users call, one Account call per
// account, one whmapi1 call in total.
func BenchmarkFullReadN1(b *testing.B) {
	root := b.TempDir()
	const accounts = 2500 // × 4 domains = 10 000
	writeScaleTree(b, root, accounts)
	b.ResetTimer()
	for b.Loop() {
		calls := 0
		s, err := New(Config{Root: root, Run: fakeRunner(b, "testdata/listips.json", &calls)})
		if err != nil {
			b.Fatal(err)
		}
		ctx := context.Background()
		users, err := s.Users(ctx)
		if err != nil {
			b.Fatal(err)
		}
		n := 0
		for _, u := range users {
			a, err := s.Account(ctx, u)
			if err != nil {
				b.Fatal(err)
			}
			for _, d := range a.Domains {
				if d.Err != nil {
					b.Fatal(d.Err)
				}
			}
			n += len(a.Domains)
		}
		if n != 4*accounts || calls != 1 {
			b.Fatalf("%d domains, %d whmapi1 calls", n, calls)
		}
		_ = s.Close()
	}
}

func TestScaleTreeReads(t *testing.T) {
	root := t.TempDir()
	writeScaleTree(t, root, 3)
	s := open(t, root)
	users, err := s.Users(context.Background())
	if err != nil || len(users) != 3 {
		t.Fatalf("%v %v", users, err)
	}
	a, err := s.Account(context.Background(), users[0])
	if err != nil || len(a.Domains) != 4 {
		t.Fatalf("%+v %v", a, err)
	}
}

---
customlog:
  -
    format: combined
    target: /etc/apache2/logs/domlogs/addon.example.com
documentroot: /home/user1/public_html/example.org
group: user1
hascgi: '0'
homedir: /home/user1
ip: 192.0.2.10
ipv6: ~
no_cache_update: '0'
owner: root
phpopenbasedirprotect: '1'
serveradmin: webmaster@addon.example.com
serveralias: example.org mail.example.org www.example.org www.addon.example.com
servername: addon.example.com
usecanonicalname: 'Off'
user: user1
userdirprotect: ''

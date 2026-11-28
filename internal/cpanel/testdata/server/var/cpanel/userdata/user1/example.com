---
customlog:
  -
    format: combined
    target: /etc/apache2/logs/domlogs/example.com
  -
    format: "\"%{%s}t %I .\\n%{%s}t %O .\""
    target: /etc/apache2/logs/domlogs/example.com-bytes_log
documentroot: /home/user1/public_html
group: user1
hascgi: '0'
homedir: /home/user1
ip: 192.0.2.10
owner: root
phpopenbasedirprotect: '1'
port: '80'
scriptalias:
  -
    path: /home/user1/public_html/cgi-bin
    url: /cgi-bin/
serveradmin: webmaster@example.com
serveralias: example.net mail.example.net mail.example.com www.example.net www.example.com
servername: example.com
usecanonicalname: 'Off'
user: user1

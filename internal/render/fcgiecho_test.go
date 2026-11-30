// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
)

// serveFCGIParams is a minimal FastCGI responder for tests: for every
// request it writes the text answer(params) as the body of a 200 response.
// Unlike net/http/fcgi it sees every parameter nginx sent, QUERY_STRING
// included. One request per connection, as nginx sends without
// fastcgi_keep_alive. Record layout: FastCGI specification, section 3
// (https://fastcgi-archives.github.io/FastCGI_Specification.html).
func serveFCGIParams(ln net.Listener, answer func(params map[string]string) string) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = conn.Close() }()
			r := bufio.NewReader(conn)
			var id uint16
			var params []byte
			for {
				var h [8]byte
				if _, err := io.ReadFull(r, h[:]); err != nil {
					return
				}
				typ, reqID := h[1], binary.BigEndian.Uint16(h[2:4])
				body := make([]byte, int(binary.BigEndian.Uint16(h[4:6]))+int(h[6]))
				if _, err := io.ReadFull(r, body); err != nil {
					return
				}
				body = body[:binary.BigEndian.Uint16(h[4:6])]
				id = reqID
				switch typ {
				case 4: // FCGI_PARAMS
					params = append(params, body...)
				case 5: // FCGI_STDIN; an empty record ends the request body
					if len(body) == 0 {
						out := "Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n" + answer(decodeFCGIParams(params))
						writeFCGIRecord(conn, 6, id, []byte(out)) // FCGI_STDOUT
						writeFCGIRecord(conn, 6, id, nil)
						writeFCGIRecord(conn, 3, id, make([]byte, 8)) // FCGI_END_REQUEST
						return
					}
				}
			}
		}()
	}
}

func writeFCGIRecord(w io.Writer, typ byte, id uint16, body []byte) {
	h := []byte{1, typ, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(h[2:4], id)
	binary.BigEndian.PutUint16(h[4:6], uint16(len(body))) //nolint:gosec // test bodies are short
	_, _ = w.Write(append(h, body...))
}

func decodeFCGIParams(b []byte) map[string]string {
	out := map[string]string{}
	size := func() int {
		if len(b) == 0 {
			return -1
		}
		if b[0]>>7 == 0 {
			n := int(b[0])
			b = b[1:]
			return n
		}
		if len(b) < 4 {
			return -1
		}
		n := int(binary.BigEndian.Uint32(b[:4]) & 0x7fffffff)
		b = b[4:]
		return n
	}
	for len(b) > 0 {
		nl, vl := size(), size()
		if nl < 0 || vl < 0 || nl+vl > len(b) {
			break
		}
		out[string(b[:nl])] = string(b[nl : nl+vl])
		b = b[nl+vl:]
	}
	return out
}

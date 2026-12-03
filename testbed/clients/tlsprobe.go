// QuantumSOC multi-stack client (review point B): a benign client built on Go's own
// crypto/tls (not OpenSSL). Go 1.24+ offers X25519MLKEM768 + X25519 by default.
// Usage: tlsprobe <host> <rounds> <pause_seconds> <port> [port...]
package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"
)

func main() {
	host := os.Args[1]
	rounds, _ := strconv.Atoi(os.Args[2])
	pause, _ := strconv.Atoi(os.Args[3])
	for r := 1; r <= rounds; r++ {
		for _, p := range os.Args[4:] {
			d := &net.Dialer{Timeout: 4 * time.Second}
			c, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(host, p), &tls.Config{InsecureSkipVerify: true})
			ts := time.Now().UTC().Format(time.RFC3339)
			if err != nil {
				fmt.Printf("%s go-crypto/tls round=%d port=%s status=FAILED err=%q\n", ts, r, p, err.Error())
				continue
			}
			st := c.ConnectionState()
			fmt.Printf("%s go-crypto/tls round=%d port=%s status=OK version=%s cipher=%s\n", ts, r, p,
				tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite))
			c.Close()
		}
		time.Sleep(time.Duration(pause) * time.Second)
	}
}

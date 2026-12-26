// Control for the clock proof: does Go's chain verification accept the
// file as a trust anchor at the present system time?
package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"time"
)

func main() {
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Println("read:", err)
		os.Exit(2)
	}
	block, _ := pem.Decode(data)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		fmt.Println("parse:", err)
		os.Exit(2)
	}
	pool := x509.NewCertPool()
	fmt.Println("AppendCertsFromPEM ok:", pool.AppendCertsFromPEM(data))
	fmt.Println("time.Now (UTC):", time.Now().UTC().Format(time.RFC3339))
	fmt.Println("NotAfter (UTC):", cert.NotAfter.UTC().Format(time.RFC3339))
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		fmt.Println("Verify:", err)
		os.Exit(1)
	}
	fmt.Println("Verify: ok")
}

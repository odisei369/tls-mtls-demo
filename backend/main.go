package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
)

func main() {
	certsDir := "../certs/out"

	// Load CA cert for verifying client certificates
	caCert, err := os.ReadFile(certsDir + "/ca.pem")
	if err != nil {
		log.Fatal("Failed to read CA cert: ", err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caCert)

	serverCert, err := tls.LoadX509KeyPair(certsDir+"/server.pem", certsDir+"/server.key")
	if err != nil {
		log.Fatal("Failed to load server cert: ", err)
	}

	// --- Port 8443: TLS only (no client cert required) ---
	tlsMux := http.NewServeMux()
	tlsMux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{
			"message": "Hello from TLS server",
			"auth":    "server-only (one-way TLS)",
		})
	})

	tlsServer := &http.Server{
		Addr:    ":8443",
		Handler: tlsMux,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{serverCert},
			ClientAuth:   tls.NoClientCert, // <-- TLS: server proves identity only
		},
	}

	// --- Port 8444: mTLS (client cert required) ---
	mtlsMux := http.NewServeMux()
	mtlsMux.HandleFunc("/secure", func(w http.ResponseWriter, r *http.Request) {
		cn := "unknown"
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			cn = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		json.NewEncoder(w).Encode(map[string]string{
			"message": fmt.Sprintf("Hello %s, mutual trust established", cn),
			"auth":    "mutual TLS (both sides verified)",
			"client":  cn,
		})
	})

	mtlsServer := &http.Server{
		Addr:    ":8444",
		Handler: mtlsMux,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{serverCert},
			ClientAuth:   tls.RequireAndVerifyClientCert, // <-- mTLS: both sides prove identity
			ClientCAs:    caPool,
		},
	}

	// Start both servers
	log.Println("Starting TLS server on :8443 (server auth only)")
	log.Println("Starting mTLS server on :8444 (mutual auth required)")

	go func() {
		if err := tlsServer.ListenAndServeTLS("", ""); err != nil {
			log.Fatal("TLS server error: ", err)
		}
	}()

	if err := mtlsServer.ListenAndServeTLS("", ""); err != nil {
		log.Fatal("mTLS server error: ", err)
	}
}

package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"math/rand"
	"net/http"
	"os"
	"time"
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

	// Load CA key for signing CSRs (used by provisioning endpoint)
	caKeyPEM, err := os.ReadFile(certsDir + "/ca.key")
	if err != nil {
		log.Fatal("Failed to read CA key: ", err)
	}
	caKeyBlock, _ := pem.Decode(caKeyPEM)
	caKey, err := x509.ParseECPrivateKey(caKeyBlock.Bytes)
	if err != nil {
		log.Fatal("Failed to parse CA key: ", err)
	}

	// Parse CA cert for signing
	caCertBlock, _ := pem.Decode(caCert)
	caCertParsed, err := x509.ParseCertificate(caCertBlock.Bytes)
	if err != nil {
		log.Fatal("Failed to parse CA cert: ", err)
	}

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

	// --- Port 8445: Provisioning (TLS only, accepts CSR) ---
	provMux := http.NewServeMux()
	provMux.HandleFunc("/sign-csr", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "Failed to read body", http.StatusBadRequest)
			return
		}

		// Parse the PEM-encoded CSR
		block, _ := pem.Decode(body)
		if block == nil || block.Type != "CERTIFICATE REQUEST" {
			http.Error(w, "Invalid PEM: expected CERTIFICATE REQUEST", http.StatusBadRequest)
			return
		}

		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			http.Error(w, "Failed to parse CSR: "+err.Error(), http.StatusBadRequest)
			return
		}

		if err := csr.CheckSignature(); err != nil {
			http.Error(w, "CSR signature invalid: "+err.Error(), http.StatusBadRequest)
			return
		}

		// Sign the CSR with our CA
		template := &x509.Certificate{
			SerialNumber: big.NewInt(rand.Int63()),
			Subject:      csr.Subject,
			NotBefore:    time.Now(),
			NotAfter:     time.Now().Add(365 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}

		certDER, err := x509.CreateCertificate(nil, template, caCertParsed, csr.PublicKey, caKey)
		if err != nil {
			http.Error(w, "Failed to sign certificate: "+err.Error(), http.StatusInternalServerError)
			return
		}

		// Return PEM-encoded certificate
		w.Header().Set("Content-Type", "application/x-pem-file")
		pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: certDER})

		log.Printf("[provisioning] Signed certificate for CN=%s", csr.Subject.CommonName)
	})

	provServer := &http.Server{
		Addr:    ":8445",
		Handler: provMux,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{serverCert},
			ClientAuth:   tls.NoClientCert, // Provisioning: no client cert needed
		},
	}

	// Start all three servers
	log.Println("Starting TLS server on :8443 (server auth only)")
	log.Println("Starting mTLS server on :8444 (mutual auth required)")
	log.Println("Starting provisioning server on :8445 (CSR signing)")

	go func() {
		if err := tlsServer.ListenAndServeTLS("", ""); err != nil {
			log.Fatal("TLS server error: ", err)
		}
	}()

	go func() {
		if err := mtlsServer.ListenAndServeTLS("", ""); err != nil {
			log.Fatal("mTLS server error: ", err)
		}
	}()

	if err := provServer.ListenAndServeTLS("", ""); err != nil {
		log.Fatal("Provisioning server error: ", err)
	}
}

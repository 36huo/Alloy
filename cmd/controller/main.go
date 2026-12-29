package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
	_ "time/tzdata"

	"alloy/internal/controller"
	"alloy/internal/store"
)

var version = "dev"

func main() {
	var (
		listen       = flag.String("listen", ":8080", "HTTP listen address")
		dataPath     = flag.String("data", "./data/alloy.db", "SQLite database path")
		adminUsr     = flag.String("admin-user", "admin", "initial admin username")
		adminPw      = flag.String("admin-password", "", "initial admin password (env ALLOY_ADMIN_PASSWORD)")
		tlsCert      = flag.String("tls-cert", "", "optional TLS certificate file")
		tlsKey       = flag.String("tls-key", "", "optional TLS key file")
		pollInterval = flag.Duration("poll", 10*time.Second, "node poll/push interval")
		releaseBase  = flag.String("release-base", "https://github.com/36huo/Alloy/releases/download", "release asset base URL for remote agent upgrades")
		showVer      = flag.Bool("version", false, "print version")
	)
	flag.Parse()
	if *showVer {
		log.Printf("alloy-controller %s", version)
		return
	}
	if err := os.MkdirAll(dirOf(*dataPath), 0755); err != nil {
		log.Fatalf("create data dir: %v", err)
	}
	st, err := store.Open(*dataPath)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()

	n, err := st.AdminCount()
	if err != nil {
		log.Fatalf("check admins: %v", err)
	}
	if n == 0 {
		pw := *adminPw
		if pw == "" {
			pw = os.Getenv("ALLOY_ADMIN_PASSWORD")
		}
		generated := false
		if pw == "" {
			b := make([]byte, 12)
			if _, err := rand.Read(b); err != nil {
				log.Fatalf("rand: %v", err)
			}
			pw = base64.RawURLEncoding.EncodeToString(b)
			generated = true
		} else if len(pw) < 8 {
			log.Fatalf("initial admin password must be at least 8 characters")
		}
		hash, err := controller.HashPasswordForInit(pw)
		if err != nil {
			log.Fatalf("hash password: %v", err)
		}
		if err := st.CreateAdmin(*adminUsr, hash); err != nil {
			log.Fatalf("create admin: %v", err)
		}
		if generated {
			log.Printf("INITIAL ADMIN: username=%s password=%s (change this)", *adminUsr, pw)
		} else {
			log.Printf("created admin user %s", *adminUsr)
		}
	}

	srv := controller.NewServer(st, version)
	srv.SetPollInterval(*pollInterval)
	srv.SetReleaseBase(*releaseBase)
	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go srv.RunPoller(ctx)
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()
	log.Printf("alloy-controller %s listening on %s", version, *listen)
	var serveErr error
	if *tlsCert != "" && *tlsKey != "" {
		serveErr = httpSrv.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		serveErr = httpSrv.ListenAndServe()
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		log.Fatalf("listen: %v", serveErr)
	}
}

func dirOf(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' || path[i] == '\\' {
			if i == 0 {
				return string(path[0])
			}
			return path[:i]
		}
	}
	return "."
}

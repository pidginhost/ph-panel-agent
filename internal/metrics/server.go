package metrics

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/drafthttp"
	"github.com/pidginhost/phpanel-server-agent/internal/server"
)

// ListenAndServe starts an mTLS HTTP server that exposes a /metrics endpoint
// for Prometheus scraping. It uses the same CertStore as the gRPC server so
// that TLS certificates are shared and hot-swapped together. The server shuts
// down gracefully when ctx is cancelled.
func ListenAndServe(ctx context.Context, addr string, cs *server.CertStore, collector *Collector) error {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collector)
	if err := drafthttp.RegisterMetrics(reg); err != nil {
		return fmt.Errorf("register draft HTTP metrics: %w", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))

	srv := &http.Server{
		Addr:      addr,
		Handler:   mux,
		TLSConfig: cs.TLSConfig(),
		// Bound slow-header attacks; 15s is orders of magnitude above
		// an honest Prometheus scrape's sub-100ms header RTT.
		ReadHeaderTimeout: 15 * time.Second,
	}

	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()

	slog.Info("metrics server starting", "address", addr)
	err := srv.ListenAndServeTLS("", "")
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

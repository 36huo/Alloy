package main

import (
	"context"
	"flag"
	"log"
	"os/signal"
	"syscall"
	_ "time/tzdata"

	"alloy/internal/agent"
)

var version = "dev"

func main() {
	var (
		cfgPath       = flag.String("config", "", "agent-lite config JSON path")
		nodeID        = flag.Int64("node-id", 0, "node id override")
		apiToken      = flag.String("api-token", "", "node API token override")
		clusterSecret = flag.String("cluster-secret", "", "cluster secret override")
		listen        = flag.String("listen", "", "API listen address override")
		stateDir      = flag.String("state-dir", "", "state directory override")
		xrayAPI       = flag.String("xray-api", "", "xray API address override")
		inboundTag    = flag.String("vless-inbound-tag", "", "VLESS inbound tag override")
		stats         = flag.Duration("stats", 0, "stats interval override")
		sync          = flag.Duration("sync", 0, "peer sync interval override")
		reconcile     = flag.Duration("reconcile", 0, "reconcile interval override")
		mock          = flag.Bool("mock", false, "use mock xray backend (local dev)")
		mockTraffic   = flag.Bool("mock-traffic", false, "simulate traffic in mock backend")
		showVer       = flag.Bool("version", false, "print version")
	)
	flag.Parse()
	if *showVer {
		log.Printf("alloy-agent-lite %s", version)
		return
	}
	cfg, err := agent.LoadConfigWithDefaults(*cfgPath, agent.DefaultLiteConfig())
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if *nodeID > 0 {
		cfg.NodeID = *nodeID
	}
	if *apiToken != "" {
		cfg.APIToken = *apiToken
	}
	if *clusterSecret != "" {
		cfg.ClusterSecret = *clusterSecret
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	if *stateDir != "" {
		cfg.StateDir = *stateDir
	}
	if *xrayAPI != "" {
		cfg.XrayAPI = *xrayAPI
	}
	if *inboundTag != "" {
		cfg.VlessInboundTag = *inboundTag
	}
	if *stats > 0 {
		cfg.StatsInterval = *stats
	}
	if *sync > 0 {
		cfg.SyncInterval = *sync
	}
	if *reconcile > 0 {
		cfg.ReconcileInterval = *reconcile
	}
	if *mock {
		cfg.Mock = true
	}
	if *mockTraffic {
		cfg.Mock = true
		cfg.MockTraffic = true
	}
	// Lite agent never manages static files/services.
	cfg.ManageStatic = false
	cfg.ManageSS = false
	cfg.Version = version
	if err := cfg.Validate(); err != nil {
		log.Fatalf("config: %v", err)
	}
	a, err := agent.New(cfg)
	if err != nil {
		log.Fatalf("init agent: %v", err)
	}
	defer a.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := a.Run(ctx); err != nil {
		log.Fatalf("agent-lite: %v", err)
	}
}

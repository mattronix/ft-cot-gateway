// Command ft-cot-gateway bridges a Meshtastic radio into a FrostTak/TAK server
// as Cursor-on-Target (CoT), and is remotely managed by that server.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/mattronix/ft-cot-gateway/internal/config"
	"github.com/mattronix/ft-cot-gateway/internal/logbuf"
)

// Version is overridden at build time via -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	configPath := flag.String("config", "/etc/ft-cot-gateway/config.yaml", "path to config.yaml")
	once := flag.Bool("once", false, "dry run: print CoT XML to stdout instead of POSTing to the server")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(Version)
		return
	}

	log.SetFlags(log.LstdFlags | log.LUTC)
	// Tee the standard logger into a capped ring so the runtime can stream recent
	// lines to FrostTak for the admin log viewer — stderr/journald still get them.
	logs := logbuf.New(256 * 1024)
	log.SetOutput(io.MultiWriter(os.Stderr, logs))
	log.Printf("ft-cot-gateway %s starting (config=%s, dryRun=%v)", Version, *configPath, *once)

	local, err := config.LoadLocal(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	gw := newGateway(local, Version, *once, logs)
	if err := gw.Run(ctx); err != nil && ctx.Err() == nil {
		log.Fatalf("gateway: %v", err)
	}
	log.Printf("ft-cot-gateway stopped")
}

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"mixgate/internal/nodeagent"
	"mixgate/internal/version"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "version":
		fmt.Fprintf(os.Stdout, "node_mix %s\n", version.Info())
	case "enroll":
		fs := flag.NewFlagSet("enroll", flag.ExitOnError)
		masterURL := fs.String("master", "", "Master panel base URL")
		token := fs.String("token", "", "Single-use enrollment token")
		dataDir := fs.String("data-dir", "/var/lib/mixgate/node_mix", "Agent data directory")
		host := fs.String("host", "", "Public host/IP to advertise")
		caCert := fs.String("ca-cert", "", "Path to Master CA certificate PEM for verified HTTPS enrollment")
		caPin := fs.String("ca-pin", "", "Optional SHA-256 hex fingerprint pin for Master TLS certificate")
		_ = fs.Parse(os.Args[2:])

		cfg, err := nodeagent.Enroll(context.Background(), *masterURL, *token, *dataDir, *host, *caCert, *caPin)
		if err != nil {
			log.Fatalf("enrollment failed: %v", err)
		}
		fmt.Fprintf(os.Stdout, "Enrolled node_mix successfully (node_id=%d, uuid=%s, control_port=%d)\n", cfg.NodeID, cfg.NodeUUID, cfg.ControlPort)

	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		dataDir := fs.String("data-dir", "/var/lib/mixgate/node_mix", "Agent data directory")
		_ = fs.Parse(os.Args[2:])

		agent, err := nodeagent.NewAgent(*dataDir)
		if err != nil {
			log.Fatalf("init agent failed: %v", err)
		}

		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()

		if err := agent.Run(ctx); err != nil && ctx.Err() == nil {
			log.Fatalf("agent exited with error: %v", err)
		}

	case "doctor":
		fs := flag.NewFlagSet("doctor", flag.ExitOnError)
		dataDir := fs.String("data-dir", "/var/lib/mixgate/node_mix", "Agent data directory")
		_ = fs.Parse(os.Args[2:])

		checks := nodeagent.RunDoctor(*dataDir)
		allOK := true
		for _, c := range checks {
			mark := "OK"
			if !c.OK {
				mark = "FAIL"
				allOK = false
			}
			fmt.Fprintf(os.Stdout, "[%s] %s: %s\n", mark, c.Name, c.Detail)
		}
		if !allOK {
			os.Exit(1)
		}

	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  node_mix enroll --master <url> --token <token> --data-dir <dir> [--host <ip>]")
	fmt.Fprintln(os.Stderr, "  node_mix run --data-dir <dir>")
	fmt.Fprintln(os.Stderr, "  node_mix doctor --data-dir <dir>")
	fmt.Fprintln(os.Stderr, "  node_mix version")
}

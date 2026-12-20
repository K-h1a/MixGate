package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"

	"mixgate/internal/mixelagent"
	"mixgate/internal/version"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "version":
		fmt.Fprintf(os.Stdout, "mixel %s\n", version.Info())

	case "enroll":
		fs := flag.NewFlagSet("enroll", flag.ExitOnError)
		masterURL := fs.String("master", "", "Master panel base URL")
		token := fs.String("token", "", "Single-use enrollment token")
		dataDir := fs.String("data-dir", "/var/lib/mixgate/mixel", "Agent data directory")
		host := fs.String("host", "", "Public host/IP to advertise")
		caCert := fs.String("ca-cert", "", "Path to Master CA certificate PEM for verified HTTPS enrollment")
		caPin := fs.String("ca-pin", "", "Optional SHA-256 hex fingerprint pin for Master TLS certificate")
		_ = fs.Parse(os.Args[2:])

		cfg, err := mixelagent.Enroll(context.Background(), *masterURL, *token, *dataDir, *host, *caCert, *caPin)
		if err != nil {
			log.Fatalf("enrollment failed: %v", err)
		}
		fmt.Fprintf(os.Stdout, "Enrolled mixel successfully (node_id=%d, uuid=%s, control_port=%d)\n", cfg.NodeID, cfg.NodeUUID, cfg.ControlPort)

	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		dataDir := fs.String("data-dir", "/var/lib/mixgate/mixel", "Agent data directory")
		_ = fs.Parse(os.Args[2:])

		agent, err := mixelagent.NewAgent(*dataDir)
		if err != nil {
			log.Fatalf("init mixel agent failed: %v", err)
		}

		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()

		if err := agent.Run(ctx); err != nil && ctx.Err() == nil {
			log.Fatalf("mixel agent exited with error: %v", err)
		}

	case "status":
		fs := flag.NewFlagSet("status", flag.ExitOnError)
		dataDir := fs.String("data-dir", "/var/lib/mixgate/mixel", "Agent data directory")
		_ = fs.Parse(os.Args[2:])

		report, err := mixelagent.QueryStatus(*dataDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "status error: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stdout, "mixel %s | node_id=%d | connected=%v | tunnels=%d\n",
			report.AgentVersion, report.NodeID, report.Connected, len(report.Tunnels))
		if len(report.Tunnels) == 0 {
			fmt.Fprintln(os.Stdout, "No active tunnels configured.")
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tMODE\tPORTS\tSTATUS\tRTT\tLOSS\tRX/TX")
		for _, t := range report.Tunnels {
			fmt.Fprintf(tw, "%d\t%s\t%s\t:%d->%s:%d\t%s\t%.1fms\t%.1f%%\t%d/%d\n",
				t.TunnelID, t.Name, t.Mode, t.ListenPort, t.PeerHost, t.TargetPort,
				t.Status, t.LatencyMs, t.PacketLoss, t.RxBytes, t.TxBytes)
		}
		_ = tw.Flush()

	case "doctor":
		fs := flag.NewFlagSet("doctor", flag.ExitOnError)
		dataDir := fs.String("data-dir", "/var/lib/mixgate/mixel", "Agent data directory")
		_ = fs.Parse(os.Args[2:])

		checks := mixelagent.RunDoctor(*dataDir)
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
	fmt.Fprintln(os.Stderr, "  mixel enroll --master <url> --token <token> --data-dir <dir> [--host <ip>]")
	fmt.Fprintln(os.Stderr, "  mixel run --data-dir <dir>")
	fmt.Fprintln(os.Stderr, "  mixel status --data-dir <dir>")
	fmt.Fprintln(os.Stderr, "  mixel doctor --data-dir <dir>")
	fmt.Fprintln(os.Stderr, "  mixel version")
}

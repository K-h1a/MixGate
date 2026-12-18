package version

import "fmt"

var (
	Version   = "v0.1.1"
	Commit    = "none"
	BuildDate = "unknown"
)

func Info() string {
	return fmt.Sprintf("%s (commit=%s, built=%s)", Version, Commit, BuildDate)
}

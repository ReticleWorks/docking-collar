// Package version holds the release version that every surface reports.
package version

// Version is the release this source builds. A release build can override it:
//
//	go build -ldflags "-X github.com/ReticleWorks/docking-collar/internal/version.Version=0.1.0+local" ./cmd/collar
var Version = "0.1.0"

// Package version holds the engine version, overridden at build time with
// -ldflags "-X redborder-scanner/internal/version.Version=x.y.z".
package version

// Version of the rb-scanner engine. Reported to the webui on every run.
var Version = "1.0.0"

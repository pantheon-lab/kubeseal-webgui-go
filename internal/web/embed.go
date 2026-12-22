package web

import "embed"

// Assets contains the static zero-dependency web UI embedded directly into the Go binary.
//
//go:embed static/*
var Assets embed.FS

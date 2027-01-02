package redis

import "testing"

func TestBuildStandaloneOptions_UnixSocketPath(t *testing.T) {
	opts := buildStandaloneOptions(Config{
		Host:           "redis.example.internal",
		Port:           6379,
		UnixSocketPath: "/run/redis/redis.sock",
	})
	if opts.Network != "unix" {
		t.Errorf("Network = %q, want unix", opts.Network)
	}
	if opts.Addr != "/run/redis/redis.sock" {
		t.Errorf("Addr = %q, want /run/redis/redis.sock", opts.Addr)
	}
}

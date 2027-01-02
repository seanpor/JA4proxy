package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"sync"
)

var (
	ConnectionsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_connections_total", Help: "Total connections by action"},
		[]string{"action"},
	)
	ActiveConnections = prometheus.NewGauge(
		prometheus.GaugeOpts{Name: "ja4proxy_active_connections", Help: "Current active connections"},
	)
	RiskScore = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "ja4proxy_risk_score",
			Help:    "Risk score distribution (0-100)",
			Buckets: []float64{0, 10, 25, 40, 55, 70, 85, 100},
		},
	)
	DialCurrent = prometheus.NewGauge(
		prometheus.GaugeOpts{Name: "ja4proxy_dial_current", Help: "Current dial value (0-100)"},
	)
	DialChangesTotal = prometheus.NewCounter(
		prometheus.CounterOpts{Name: "ja4proxy_dial_changes_total", Help: "Total dial setting changes"},
	)
	SecurityEventsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_security_events_total", Help: "Security events by type"},
		[]string{"type"},
	)
	TarpitConcurrent = prometheus.NewGauge(
		prometheus.GaugeOpts{Name: "ja4proxy_tarpit_concurrent", Help: "Current tarpit connections"},
	)
	TarpitOverflowTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_tarpit_overflow_total", Help: "Tarpit overflows by action"},
		[]string{"action"},
	)
	ConfigReloadsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{Name: "ja4proxy_config_reloads_total", Help: "Total config reloads"},
	)
	ConfigReloadFailuresTotal = prometheus.NewCounter(
		prometheus.CounterOpts{Name: "ja4proxy_config_reload_failures_total", Help: "Failed config reloads"},
	)
	HealthCheckPanicsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{Name: "ja4proxy_health_check_panics_total", Help: "Health check goroutine panics recovered"},
	)
	HandlerPanicsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{Name: "ja4proxy_handler_panics_total", Help: "Connection handler goroutine panics recovered"},
	)
	BypassTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_bypass_total", Help: "Connections handled by each bypass rule"},
		[]string{"rule"},
	)
	SignalTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_signal_total", Help: "Signal firings by name"},
		[]string{"name"},
	)
	// phase-309 WP-6: BeaconingSuspects is the current size of the
	// beacon:suspects leaderboard — distinct (IP, JA4) pairs the detector has
	// flagged as beaconing within the short window. Backs the BeaconingDetected
	// alert. Set from the leaderboard ZCARD each time a suspect is recorded.
	BeaconingSuspects = prometheus.NewGauge(
		prometheus.GaugeOpts{Name: "ja4proxy_beaconing_suspects", Help: "Current number of active beaconing suspects (beacon:suspects leaderboard size)"},
	)
	AbuseIPDBQueueDroppedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{Name: "ja4proxy_abuseipdb_queue_dropped_total", Help: "Dropped AbuseIPDB requests"},
	)
	AbuseIPDBLookupsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_abuseipdb_lookups_total", Help: "AbuseIPDB lookup results"},
		[]string{"result"}, // hit, miss, error
	)
	// phase-309 WP-6: AbuseIPDBQuotaExhausted is 1 when the most recent API
	// response indicated the daily check quota is spent (HTTP 429, or a 200
	// carrying X-RateLimit-Remaining: 0). It self-clears to 0 on the next
	// successful lookup with remaining quota — at the UTC reset the next
	// enqueued lookup returns 200 and flips it back. Backs the
	// AbuseIPDBQuotaExhausted alert.
	AbuseIPDBQuotaExhausted = prometheus.NewGauge(
		prometheus.GaugeOpts{Name: "ja4proxy_abuseipdb_quota_exhausted", Help: "1 if the AbuseIPDB daily quota is exhausted, 0 otherwise"},
	)
	WeakCipherTotal = prometheus.NewCounter(
		prometheus.CounterOpts{Name: "ja4proxy_weak_cipher_total", Help: "Total weak cipher connections"},
	)
	// phase-203b: JA4 prefix ↔ negotiated TLS version mismatch counter.
	JA4TLSMismatchTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_ja4_tls_mismatch_total", Help: "JA4-claimed TLS version vs negotiated TLS version mismatches"},
		[]string{"action"},
	)
	// phase-203a: TAP-consumed OS mismatch lookup and signal counters.
	TapLookupsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_tap_lookups_total", Help: "Phase-20 TAP fingerprint lookup results"},
		[]string{"result"}, // hit_match, hit_mismatch, miss, error
	)
	TapSignalTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_tap_signal_total", Help: "TAP-derived OS mismatch signals emitted"},
		[]string{"action"},
	)
	// phase-316c: TAP-consumed JA4T blocklist lookup and signal counters.
	TapJA4TLookupsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_tap_ja4t_lookups_total", Help: "Passive JA4T fp:ja4t:ip lookup results (hit_blocklisted, hit_clean, miss, error)"},
		[]string{"result"},
	)
	TapJA4TSignalTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_tap_ja4t_signal_total", Help: "TAP-derived JA4T blocklist signals emitted"},
		[]string{"action"},
	)
	WriteBufferQueueDepth = prometheus.NewGauge(
		prometheus.GaugeOpts{Name: "ja4proxy_write_buffer_queue_depth", Help: "Current event buffer depth"},
	)
	WriteBufferDroppedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{Name: "ja4proxy_write_buffer_dropped_total", Help: "Total dropped events"},
	)
	TorExitListEntries = prometheus.NewGauge(
		prometheus.GaugeOpts{Name: "ja4proxy_tor_exit_list_entries", Help: "Current Tor exit list size"},
	)
	ASNClassificationTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_asn_classification_total", Help: "ASN classification events"},
		[]string{"type"},
	)
	PipelineDurationSeconds = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "ja4proxy_pipeline_duration_seconds",
			Help:    "Pipeline processing time in seconds",
			Buckets: prometheus.DefBuckets,
		},
	)
	BlocklistMatchesTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_blocklist_matches_total", Help: "Blocklist match counts"},
		[]string{"list"},
	)
	// phase-309 WP-6: blocklist feed-downloader telemetry. The Go proxy now
	// downloads Spamhaus DROP/EDROP (and any configured CIDR feeds) on a timer
	// instead of relying on an out-of-band populated file. These two metrics
	// back the SpamhausDownloadFailed and SpamhausListStale alerts.
	BlocklistDownloadErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_blocklist_download_errors_total", Help: "Blocklist feed download/parse failures by feed"},
		[]string{"feed"},
	)
	// BlocklistLastRefreshSuccessSeconds is the Unix timestamp of the most
	// recent successful refresh (200 with a parsed body, or a 304 confirming
	// the cached copy is still current) per feed. The SpamhausListStale alert
	// fires when time() - this gauge exceeds the staleness budget.
	BlocklistLastRefreshSuccessSeconds = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{Name: "ja4proxy_blocklist_last_refresh_success_seconds", Help: "Unix timestamp of the last successful blocklist feed refresh, per feed"},
		[]string{"feed"},
	)
	DNSEnrichmentQueueDepth = prometheus.NewGauge(
		prometheus.GaugeOpts{Name: "ja4proxy_dns_enrichment_queue_depth", Help: "DNS enrichment queue depth"},
	)
	RDAPEnrichmentQueueDepth = prometheus.NewGauge(
		prometheus.GaugeOpts{Name: "ja4proxy_rdap_enrichment_queue_depth", Help: "RDAP enrichment queue depth"},
	)
	AbuseIPDBEnrichmentQueueDepth = prometheus.NewGauge(
		prometheus.GaugeOpts{Name: "ja4proxy_abuseipdb_enrichment_queue_depth", Help: "AbuseIPDB queue depth"},
	)
	DNSEnrichmentTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_dns_enrichment_total", Help: "DNS enrichment results"},
		[]string{"result"},
	)
	DNSPTRErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_dns_ptr_errors_total", Help: "DNS PTR lookup errors"},
		[]string{"error"},
	)
	DNSPTRClassificationTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_dns_ptr_classification_total", Help: "DNS PTR classifications"},
		[]string{"type"},
	)
	DNSResolverErrorsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{Name: "ja4proxy_dns_resolver_errors_total", Help: "DNS resolver errors"},
	)
	DNSEnrichmentQueueDropsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{Name: "ja4proxy_dns_enrichment_queue_drops_total", Help: "Dropped DNS enrichment requests"},
	)
	SNISignalTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_sni_signal_total", Help: "SNI signal events"},
		[]string{"signal"},
	)
	SNIDGAScore = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "ja4proxy_sni_dga_score",
			Help:    "SNI DGA score distribution",
			Buckets: []float64{0.1, 0.25, 0.5, 0.75, 0.9, 1.0},
		},
	)
	TCPSignalTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_tcp_signal_total", Help: "TCP signal events"},
		[]string{"signal"},
	)
	SyncClockDriftSeconds = prometheus.NewGauge(
		prometheus.GaugeOpts{Name: "ja4proxy_sync_clock_drift_seconds", Help: "NTP clock drift in seconds"},
	)
	// SyncClockMonitorAvailable is 1 when NTP drift can actually be read
	// (chronyc or ntpstat present and working), 0 otherwise.
	//
	// F-400-04 (issue #245): when neither binary is available,
	// ja4proxy_sync_clock_drift_seconds is simply never Set. A never-set gauge
	// is indistinguishable from "drift is currently 0" on a dashboard, so
	// clock-skew monitoring could be silently disabled in production with the
	// drift panel showing a reassuring flat zero. Alert on this gauge being 0
	// rather than trusting the drift value on its own.
	SyncClockMonitorAvailable = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "ja4proxy_sync_clock_monitor_available",
			Help: "1 if the NTP drift monitor can read drift (chronyc/ntpstat present), 0 if unavailable",
		},
	)
	SyncPeerSkewSeconds = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{Name: "ja4proxy_sync_peer_skew_seconds", Help: "Clock skew relative to peer DC"},
		[]string{"peer"},
	)
	SyncWANConnected = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{Name: "ja4proxy_sync_wan_connected", Help: "WAN connection status to peers (1=connected, 0=disconnected)"},
		[]string{"peer"},
	)
	SyncReplicationLagSeconds = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{Name: "ja4proxy_sync_replication_lag_seconds", Help: "Cross-DC state replication lag"},
		[]string{"stream"},
	)
	SyncEventsProcessedTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_sync_events_processed_total", Help: "Total sync events applied locally"},
		[]string{"op", "dc"},
	)
	SyncErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_sync_errors_total", Help: "Total sync failures"},
		[]string{"type"},
	)

	// ── Phase 63 — SLO metrics ───────────────────────────────────────────
	// ConnectionErrorsTotal counts unhandled errors in the connection handler
	// before a policy decision was reached. Used as the "bad" term of the
	// availability SLI.

	SignalLatencySeconds = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "ja4proxy_signal_latency_seconds",
			Help:    "Execution latency for individual signal modules in seconds",
			Buckets: []float64{0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1},
		},
		[]string{"signal"},
	)
	SignalDriftTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ja4proxy_signal_drift_total",
			Help: "Total detected scoring drift events between nodes or sources",
		},
		[]string{"source", "type"},
	)

	// WorkChanDroppedTotal counts connections that bypassed async scoring
	// because the workChan was full (fail-open by design, but actionable).
	WorkChanDroppedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "ja4proxy_workchan_dropped_total",
			Help: "Connections that bypassed async scoring due to full workChan",
		},
	)

	// Phase 843: Fail-open and fail-closed resilience telemetry
	FailOpenEventsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ja4proxy_fail_open_events_total",
			Help: "Total connections allowed due to fail-open policy on subsystem degradation",
		},
		[]string{"subsystem"},
	)
	FailClosedEventsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ja4proxy_fail_closed_events_total",
			Help: "Total connections blocked/dropped due to fail-closed policy on subsystem degradation",
		},
		[]string{"subsystem"},
	)

	// AuditJobsDroppedTotal counts mesh drift audit jobs dropped because the
	// bounded audit worker queue was saturated.
	AuditJobsDroppedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "ja4proxy_audit_jobs_dropped_total",
			Help: "Mesh drift audit jobs dropped due to saturated audit worker queue",
		},
	)

	// BeaconingJobsDroppedTotal counts beaconing jobs dropped because the
	// bounded beaconing worker queue was saturated (JA4PROXY-2026-0102).
	BeaconingJobsDroppedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "ja4proxy_beaconing_jobs_dropped_total",
			Help: "Beaconing jobs dropped due to saturated beaconing worker queue",
		},
	)

	// RDAPQueueDroppedTotal counts RDAP lookups dropped because the
	// async RDAP queue was saturated (JA4PROXY-2026-0102).
	RDAPQueueDroppedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "ja4proxy_rdap_queue_dropped_total",
			Help: "RDAP lookups dropped due to saturated RDAP worker queue",
		},
	)

	ConnectionErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ja4proxy_connection_errors_total",
			Help: "Unhandled errors in the connection handler before a policy decision",
		},
		// phase-63 review-fix: source-aware error classification.
		// Values: client_read_timeout, client_read_error, backend_dial_timeout,
		// backend_dial_error, backend_refused, redis_timeout, redis_error,
		// connection_refused, oom, timeout, unknown.
		// (TLS parse failures are NOT counted here — see cmd/proxy/main.go.)
		[]string{"error_type"},
	)
	// RedisOperationsTotal counts every Redis call by command and result.
	// Used as both terms of the Redis correctness SLI.
	RedisOperationsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ja4proxy_redis_operations_total",
			Help: "Redis operations performed by the proxy",
		},
		[]string{"command", "result"}, // result: ok | error
	)
	// TLSCertExpiryTimestampSeconds is the listener TLS certificate's NotAfter
	// as a Unix timestamp. Set at startup and on config reload. Phase 64 alerts
	// on this gauge (see slo_recording_rules.yml & PHASE_64).
	TLSCertExpiryTimestampSeconds = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "ja4proxy_tls_cert_expiry_timestamp_seconds",
			Help: "Listener TLS certificate NotAfter as a Unix timestamp (phase-63)",
		},
	)

	// phase-201c: see docs/runbooks/go_proxy_operations.md
	// Redis client health gauge. Labels: status=ok|error. 1=current, 0=stale.
	// Wired by internal/redis/client.go HealthCheck() and cmd/proxy/main.go ticker.
	RedisHealth = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "ja4proxy_redis_health",
			Help: "Redis health status (1=current, 0=stale). Labels: status=ok|error.",
		},
		[]string{"status"},
	)
	// phase-201c: see docs/runbooks/go_proxy_operations.md
	// Count of sliding_window.lua reloads after Redis restart/SCRIPT FLUSH.
	// Labels: result=ok|error. Incremented from HealthCheck() when an empty SHA
	// is detected and loadScripts() is re-invoked.
	RedisScriptReloadsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ja4proxy_redis_script_reloads_total",
			Help: "Count of sliding_window.lua reloads after Redis restart/flush. Labels: result=ok|error.",
		},
		[]string{"result"},
	)
	// StreamEventQueueDepth is the current depth of the bounded XADD event
	// queue used to publish connection decisions to Redis Streams.
	// JA4PROXY-2026-0031 — we replaced the previous unbounded
	// `go func() { p.redis.XAdd(context.Background(), ... ) }()` with a
	// bounded channel drained by a fixed worker pool. This gauge lets us
	// alert when Redis is lagging and the queue is filling up.
	StreamEventQueueDepth = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "ja4proxy_stream_event_queue_depth",
			Help: "Current depth of the bounded XADD event queue (JA4PROXY-2026-0031).",
		},
	)
	// StreamEventDropsTotal counts events that were dropped because the
	// bounded queue was full. Every drop corresponds to one connection
	// decision whose ECS event did not reach Redis — the connection itself
	// was still handled correctly, this is a telemetry loss metric only.
	StreamEventDropsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "ja4proxy_stream_event_drops_total",
			Help: "XADD events dropped because the bounded queue was full (JA4PROXY-2026-0031).",
		},
	)
	// StreamEventWriteErrorsTotal counts XADD calls that failed from the
	// worker pool, labelled by reason. reason=timeout means Redis did not
	// acknowledge within the per-call deadline; reason=error covers every
	// other backend failure.
	StreamEventWriteErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ja4proxy_stream_event_write_errors_total",
			Help: "XADD worker failures by reason (JA4PROXY-2026-0031).",
		},
		[]string{"reason"},
	)
	// RedisACLEnabled is 1 when acl_users.enabled is true, 0 otherwise.
	// JA4PROXY-2026-0050 — when 0, the proxy is connecting as the Redis
	// "default" user which (in a stock install) has +@all ~*. That means
	// any actor holding the Redis password can rewrite ban lists, the
	// dial, and every other piece of security state stored in Redis.
	// Dashboards should alert on this being 0 for any prod Redis that is
	// not loopback-only. We keep the default at 0 because flipping it
	// would break every existing deployment that has not run
	// scripts/redis-acl-setup.sh — see docs/security/findings.yaml.
	RedisACLEnabled = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "ja4proxy_redis_acl_enabled",
			Help: "1 if per-service Redis ACL users are in use, 0 if the proxy connects as the unrestricted default user (JA4PROXY-2026-0050).",
		},
	)

	// PROXY protocol parser events (JA4PROXY-2026-0001, -0002).
	// Labels:
	//   event=spoof_stripped  — header arrived from an untrusted source and was
	//                           stripped so the backend never sees attacker-
	//                           controlled src/dst IPs. (Finding 0001.)
	//   event=smuggling_blocked — a second PROXY header followed the first and
	//                             the connection was closed. (Finding 0002.)
	ProxyProtocolParserEvents = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ja4proxy_proxy_protocol_parser_events_total",
			Help: "PROXY protocol parser security events. Labels: event=spoof_stripped|smuggling_blocked.",
		},
		[]string{"event"},
	)

	// phase-315a: Go Redis backup engine. These four series back the
	// deploy/monitoring/alertmanager/rules/backup.rules.yml alerts, which were
	// dead because nothing emitted them. (Restore's three series land in 315b.)
	// Note: the alert previously used ja4proxy_backup_last_success_timestamp;
	// OBSERVABILITY_STANDARDS bans the _timestamp suffix, so this is _seconds and
	// backup.rules.yml is updated to match.
	BackupOperationsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_backup_operations_total", Help: "Backup operations by outcome. Labels: status=success|failure."},
		[]string{"status"},
	)
	BackupLastSuccessSeconds = prometheus.NewGauge(
		prometheus.GaugeOpts{Name: "ja4proxy_backup_last_success_seconds", Help: "Unix time of the last successful backup."},
	)
	BackupCurrentlyRunning = prometheus.NewGauge(
		prometheus.GaugeOpts{Name: "ja4proxy_backup_currently_running", Help: "1 while a backup is running, else 0."},
	)
	BackupDurationSeconds = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "ja4proxy_backup_duration_seconds",
			Help:    "Backup wall-clock duration in seconds.",
			Buckets: []float64{0.5, 1, 2, 5, 10, 30, 60, 120, 300},
		},
	)

	// phase-315b: Go Redis restore. Completes the backup.rules.yml alert set.
	RestoreOperationsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_restore_operations_total", Help: "Restore operations by outcome. Labels: status=success|failure."},
		[]string{"status"},
	)
	RestoreCurrentlyRunning = prometheus.NewGauge(
		prometheus.GaugeOpts{Name: "ja4proxy_restore_currently_running", Help: "1 while a restore is running, else 0."},
	)
	RestoreDurationSeconds = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "ja4proxy_restore_duration_seconds",
			Help:    "Restore wall-clock duration in seconds.",
			Buckets: []float64{0.5, 1, 2, 5, 10, 30, 60, 120, 300},
		},
	)
	RestoreSkippedTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_restore_skipped_total", Help: "Keys skipped during restore. Labels: reason=erased|block_gated."},
		[]string{"reason"},
	)
	// phase-248: auto-escalating IP defense escalation counter
	OffenseEscalationsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "ja4proxy_offense_escalations_total", Help: "Auto-escalation actions taken. Labels: action=tarpit|block|ban."},
		[]string{"action"},
	)

	// phase-249: Datacenter policy enforcement.
	DatacenterPolicyActionsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ja4proxy_datacenter_policy_actions_total",
			Help: "Datacenter policy actions applied. Labels: action=tarpit|block, exception=true|false.",
		},
		[]string{"action", "exception"},
	)

	// Phase 875a: TLS version policy events. Labels: version = the effective
	// TLS version string observed ("1.0".."1.3", "ssl3", "unknown" when
	// unparsable); mode = "enforce" | "shadow"; action = "block" | "signal" |
	// "pass". Shadow events are observable here even when the policy never
	// blocks traffic (e.g. demoted-to-shadow at dial=0).
	TLSVersPolicyEventsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ja4proxy_tls_version_policy_events_total",
			Help: "TLS version policy evaluation events. Labels: version, mode, action.",
		},
		[]string{"version", "mode", "action"},
	)

	// Phase 878b ([SEC-01]): GeoIP DB load/format errors (e.g. IP2Location .BIN
	// supplied to the MaxMind .mmdb reader).
	GeoIPLoadErrorsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "ja4proxy_geoip_load_errors_total",
			Help: "GeoIP database load and format validation errors (e.g. non-MaxMind .BIN file).",
		},
	)

	// Phase 878c ([SEC-02]): PROXY protocol v1/v2 preambles received from
	// untrusted peers (or while upstream_trust.enabled is false).
	ProxyProtocolUntrustedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "ja4proxy_proxy_protocol_untrusted_total",
			Help: "PROXY protocol headers received from untrusted peers or while upstream_trust is disabled.",
		},
	)

	// Phase 879a ([STATE-01]): Redis circuit breaker state (0=closed, 1=half_open, 2=open).
	RedisCircuitState = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "ja4proxy_redis_circuit_state",
			Help: "Redis circuit breaker state (0=closed, 1=half_open, 2=open).",
		},
	)

	// Phase 879b ([STATE-02]): Rejected Pub/Sub control-plane messages by reason.
	PubSubRejectedTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ja4proxy_pubsub_messages_rejected_total",
			Help: "Pub/Sub messages rejected by reason (missing_secret, malformed, channel_mismatch, stale_timestamp, duplicate_nonce, bad_hmac).",
		},
		[]string{"reason"},
	)

	// Coalesced Pub/Sub reload triggers dropped because a reload signal is already queued.
	PubSubReloadCoalescedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "ja4proxy_pubsub_reload_coalesced_total",
			Help: "Total Pub/Sub config reload triggers coalesced while a reload was already pending.",
		},
	)

	// Phase 879c ([STATE-04]): Failed security-list reloads from Redis (last-known-good preserved).
	SecurityListReloadErrorsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "ja4proxy_security_list_reload_errors_total",
			Help: "Security list reload failures from Redis where last-known-good sets were preserved.",
		},
	)

	// Phase 880a ([MEM-01], [OBS-03]): Tarpit isolation and backend dial errors.
	TarpitBackendErrorsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "ja4proxy_tarpit_backend_errors_total",
			Help: "Failed TCP dials to the tarpit backend.",
		},
	)
	TarpitOverflowDroppedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "ja4proxy_tarpit_overflow_dropped_total",
			Help: "Tarpit connections dropped immediately because TarpitSem was saturated.",
		},
	)

	// Phase 880d ([MEM-05]): Context-bounded DNS lookup timeouts.
	DNSEnrichmentTimeoutsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "ja4proxy_dns_enrichment_timeouts_total",
			Help: "DNS PTR/FCrDNS lookups aborted on context timeout.",
		},
	)
	// Phase 882c ([OBS-03]): non-blocking logger drop counter and TLS parse error counter.
	LogDroppedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "ja4proxy_log_dropped_total",
			Help: "Structured log lines dropped because the async log writer queue was full.",
		},
	)
	TLSParseErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ja4proxy_tls_parse_errors_total",
			Help: "ClientHello parse failures by closed error reason.",
		},
		[]string{"reason"},
	)
)

// Collectors returns all proxy prometheus collectors.
func Collectors() []prometheus.Collector {
	return []prometheus.Collector{
		ConnectionsTotal,
		SignalLatencySeconds,
		SignalDriftTotal,
		WorkChanDroppedTotal,
		FailOpenEventsTotal,
		FailClosedEventsTotal,
		AuditJobsDroppedTotal,
		BeaconingJobsDroppedTotal,
		RDAPQueueDroppedTotal,
		ActiveConnections, RiskScore,
		DialCurrent, DialChangesTotal, SecurityEventsTotal, TarpitConcurrent,
		TarpitOverflowTotal, ConfigReloadsTotal, BypassTotal, SignalTotal,
		AbuseIPDBQueueDroppedTotal, AbuseIPDBLookupsTotal, WeakCipherTotal, WriteBufferQueueDepth,
		WriteBufferDroppedTotal, TorExitListEntries, ASNClassificationTotal,
		PipelineDurationSeconds, BlocklistMatchesTotal, DNSEnrichmentQueueDepth,
		RDAPEnrichmentQueueDepth, AbuseIPDBEnrichmentQueueDepth,
		DNSEnrichmentTotal, DNSPTRErrorsTotal, DNSPTRClassificationTotal,
		DNSResolverErrorsTotal, DNSEnrichmentQueueDropsTotal,
		SNISignalTotal, SNIDGAScore, TCPSignalTotal, SyncClockDriftSeconds,
		SyncClockMonitorAvailable,
		SyncPeerSkewSeconds, SyncWANConnected, SyncReplicationLagSeconds,
		SyncEventsProcessedTotal, SyncErrorsTotal,
		// phase-63
		ConnectionErrorsTotal, RedisOperationsTotal, TLSCertExpiryTimestampSeconds,
		// phase-201c
		RedisHealth, RedisScriptReloadsTotal,
		// phase-203a/b
		JA4TLSMismatchTotal, TapLookupsTotal, TapSignalTotal,
		TapJA4TLookupsTotal, TapJA4TSignalTotal,
		// JA4PROXY-2026-0001/-0002
		ProxyProtocolParserEvents,
		// JA4PROXY-2026-0031
		StreamEventQueueDepth, StreamEventDropsTotal, StreamEventWriteErrorsTotal,
		// JA4PROXY-2026-0050
		RedisACLEnabled,
		// phase-209
		ConfigReloadFailuresTotal, HealthCheckPanicsTotal, HandlerPanicsTotal,
		// phase-309 WP-6: feed-downloader + quota + beaconing-suspect gauges
		BlocklistDownloadErrorsTotal, BlocklistLastRefreshSuccessSeconds,
		AbuseIPDBQuotaExhausted, BeaconingSuspects,
		// phase-315a: backup engine (restore's series land in 315b)
		BackupOperationsTotal, BackupLastSuccessSeconds,
		BackupCurrentlyRunning, BackupDurationSeconds,
		// phase-315b: restore engine
		RestoreOperationsTotal, RestoreCurrentlyRunning,
		RestoreDurationSeconds, RestoreSkippedTotal,
		// phase-248: offense escalation
		OffenseEscalationsTotal,
		// phase-249: datacenter policy
		DatacenterPolicyActionsTotal,
		// phase-875a: TLS version policy events
		TLSVersPolicyEventsTotal,
		// phase-878b/c
		GeoIPLoadErrorsTotal,
		ProxyProtocolUntrustedTotal,
		// phase-879a/b/c
		RedisCircuitState,
		PubSubRejectedTotal,
		PubSubReloadCoalescedTotal,
		SecurityListReloadErrorsTotal,
		// phase-880a/d
		TarpitBackendErrorsTotal,
		TarpitOverflowDroppedTotal,
		DNSEnrichmentTimeoutsTotal,
		LogDroppedTotal,
		TLSParseErrorsTotal,
	}
}

func Register() {
	prometheus.MustRegister(Collectors()...)
	for _, action := range []string{"allow", "flag", "rate_limit", "tarpit", "block", "ban"} {
		ConnectionsTotal.WithLabelValues(action)
	}
}

// CardinalityGuard prevents label cardinality DoS by limiting unique label values.
// JA4PROXY-2026-0045: Observability safety.
type CardinalityGuard struct {
	maxUnique int
	values    map[string]struct{}
	mu        sync.Mutex
}

func NewCardinalityGuard(maxUnique int) *CardinalityGuard {
	return &CardinalityGuard{
		maxUnique: maxUnique,
		values:    make(map[string]struct{}, maxUnique),
	}
}

func (g *CardinalityGuard) GetLabel(val string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.values[val]; ok {
		return val
	}
	if len(g.values) >= g.maxUnique {
		return "other"
	}
	g.values[val] = struct{}{}
	return val
}

// Global guards for high-cardinality labels
var (
	SNIGuard = NewCardinalityGuard(1000)
	JA4Guard = NewCardinalityGuard(1000)
)

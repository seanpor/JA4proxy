package security

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/seanpor/ja4proxy/internal/metrics"
	"github.com/sirupsen/logrus"
)

// dnsResolver abstracts net.Resolver for deterministic timeout tests (Phase 880d).
type dnsResolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// DNSEnrichmentConfig configures DNS PTR/FCrDNS enrichment.
type DNSEnrichmentConfig struct {
	Enabled           bool
	Workers           int           // default 4
	NoPTRScore        int           // default 15
	FCrDNSFailedScore int           // default 20
	ResidentialScore  int           // default -10 (negative — reduces risk)
	TTL               int           // default 3600
	LookupTimeout     time.Duration // default 2s (Phase 880d, [MEM-05])
	NegativeTTLSec    int           // default 300s (Phase 880d)
}

// RedisWriter adds write operations needed by enrichment modules.
// Since SetString is already in RedisReader, this is an alias for RedisReader.
type RedisWriter interface {
	RedisReader
}

// DNSEnrichment performs async PTR lookups and caches results in Redis.
// Port of src/security/dns_enrichment.py.
type DNSEnrichment struct {
	cfg      *DNSEnrichmentConfig
	redis    RedisWriter
	resolver dnsResolver
	log      *logrus.Logger
	queue    chan string
	wg       sync.WaitGroup
}

// NewDNSEnrichment creates a DNSEnrichment with the given configuration.
func NewDNSEnrichment(cfg *DNSEnrichmentConfig, redis RedisWriter, log *logrus.Logger) *DNSEnrichment {
	if log == nil {
		log = logrus.New()
	}
	if cfg == nil {
		cfg = &DNSEnrichmentConfig{}
	}
	return &DNSEnrichment{
		cfg:      cfg,
		redis:    redis,
		resolver: net.DefaultResolver,
		log:      log,
		queue:    make(chan string, 1000),
	}
}

// Start launches worker goroutines. Call once at startup.
func (d *DNSEnrichment) Start(ctx context.Context) {
	workers := d.cfg.Workers
	if workers == 0 {
		workers = 4
	}
	for i := 0; i < workers; i++ {
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.worker(ctx)
		}()
	}
}

// Stop waits for all running workers to terminate.
func (d *DNSEnrichment) Stop() {
	d.wg.Wait()
}

func (d *DNSEnrichment) worker(ctx context.Context) {
	for {
		metrics.DNSEnrichmentQueueDepth.Set(float64(len(d.queue)))
		select {
		case <-ctx.Done():
			return
		case ip := <-d.queue:
			metrics.DNSEnrichmentQueueDepth.Set(float64(len(d.queue)))
			d.enrich(ctx, ip)
		}
	}
}

func (d *DNSEnrichment) lookupTimeout() time.Duration {
	if d.cfg.LookupTimeout > 0 {
		return d.cfg.LookupTimeout
	}
	return 2 * time.Second
}

func (d *DNSEnrichment) negativeTTL() int {
	if d.cfg.NegativeTTLSec > 0 {
		return d.cfg.NegativeTTLSec
	}
	return 300
}

func (d *DNSEnrichment) enrich(ctx context.Context, clientIP string) {
	if d.redis == nil {
		return
	}
	ttl := d.cfg.TTL
	if ttl == 0 {
		ttl = 3600
	}
	key := fmt.Sprintf("dns:fcrdns:%s", clientIP)
	res := d.resolver
	if res == nil {
		res = net.DefaultResolver
	}

	// Context-bounded PTR lookup (Phase 880d, [MEM-05]).
	ptrCtx, ptrCancel := context.WithTimeout(ctx, d.lookupTimeout())
	names, err := res.LookupAddr(ptrCtx, clientIP)
	ptrCancel()
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			metrics.DNSEnrichmentTimeoutsTotal.Inc()
			d.redis.SetString(ctx, key, "lookup_timeout", d.negativeTTL())
			return
		}
		metrics.DNSPTRErrorsTotal.WithLabelValues("no_ptr").Inc()
		d.redis.SetString(ctx, key, "no_ptr", d.negativeTTL())
		return
	}
	if len(names) == 0 {
		metrics.DNSPTRErrorsTotal.WithLabelValues("no_ptr").Inc()
		d.redis.SetString(ctx, key, "no_ptr", d.negativeTTL())
		return
	}

	hostname := strings.TrimSuffix(names[0], ".")

	// Context-bounded FCrDNS forward verification.
	fwdCtx, fwdCancel := context.WithTimeout(ctx, d.lookupTimeout())
	addrs, err := res.LookupHost(fwdCtx, hostname)
	fwdCancel()
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			metrics.DNSEnrichmentTimeoutsTotal.Inc()
			d.redis.SetString(ctx, key, "lookup_timeout", d.negativeTTL())
			return
		}
		metrics.DNSResolverErrorsTotal.Inc()
		d.redis.SetString(ctx, key, "fcrdns_failed", d.negativeTTL())
		return
	}

	confirmed := false
	for _, addr := range addrs {
		if addr == clientIP {
			confirmed = true
			break
		}
	}
	if !confirmed {
		metrics.DNSPTRErrorsTotal.WithLabelValues("fcrdns_failed").Inc()
		d.redis.SetString(ctx, key, "fcrdns_failed", ttl)
		return
	}

	// Classify: check if hostname looks residential
	lower := strings.ToLower(hostname)
	residentialPatterns := []string{"dsl", "cable", "fiber", "adsl", "broadband", "dynamic", "home", "residential", "pool", "dhcp"}
	isResidential := false
	for _, pat := range residentialPatterns {
		if strings.Contains(lower, pat) {
			isResidential = true
			break
		}
	}
	if isResidential {
		metrics.DNSPTRClassificationTotal.WithLabelValues("residential").Inc()
		d.redis.SetString(ctx, key, "confirmed_residential", ttl)
	} else if strings.Contains(lower, "datacenter") || strings.Contains(lower, "cloud") || strings.Contains(lower, "hosting") {
		metrics.DNSPTRClassificationTotal.WithLabelValues("datacenter").Inc()
		d.redis.SetString(ctx, key, "confirmed_datacenter", ttl)
	} else {
		metrics.DNSPTRClassificationTotal.WithLabelValues("unknown").Inc()
		d.redis.SetString(ctx, key, "confirmed_unknown", ttl)
	}
}

// isVerifiedResidentialASN rejects spoofable PTR discounts when ASN is unknown
// or looks like a cloud/hosting/datacenter provider (Phase 880d, [SEC-07]).
func isVerifiedResidentialASN(asn uint32, org string) bool {
	if asn == 0 {
		return false
	}
	lower := strings.ToLower(org)
	for _, bad := range []string{"amazon", "aws", "google cloud", "microsoft", "azure", "digitalocean", "linode", "vultr", "hetzner", "ovh", "oracle", "cloud", "hosting", "datacenter", "server", "vps"} {
		if strings.Contains(lower, bad) {
			return false
		}
	}
	return true
}

// GetSignal returns the cached DNS risk signal for the connection's IP.
// If no cached result, enqueues a lookup and returns nil.
// Never blocks; browser traffic (h2/h1) is never enqueued.
func (d *DNSEnrichment) GetSignal(ctx context.Context, conn *ConnectionContext) *RiskSignal {
	if !d.cfg.Enabled || d.redis == nil {
		return nil
	}

	key := fmt.Sprintf("dns:fcrdns:%s", conn.ClientIP)
	cached := d.redis.GetString(ctx, key)

	noPTRScore := d.cfg.NoPTRScore
	fcrdnsScore := d.cfg.FCrDNSFailedScore
	residentialScore := d.cfg.ResidentialScore

	switch cached {
	case "no_ptr":
		metrics.DNSEnrichmentTotal.WithLabelValues("no_ptr").Inc()
		return &RiskSignal{Name: "no_ptr", Score: noPTRScore, Reason: "no PTR record", Weight: 1.0}
	case "fcrdns_failed":
		metrics.DNSEnrichmentTotal.WithLabelValues("fcrdns_failed").Inc()
		return &RiskSignal{Name: "fcrdns_failed", Score: fcrdnsScore, Reason: "FCrDNS verification failed", Weight: 1.0}
	case "confirmed_residential":
		if !isVerifiedResidentialASN(conn.ASN, conn.ASNOrg) {
			return nil
		}
		metrics.DNSEnrichmentTotal.WithLabelValues("residential").Inc()
		return &RiskSignal{Name: "residential_ptr", Score: residentialScore, Reason: "confirmed residential PTR", Weight: 1.0}
	case "confirmed_datacenter", "confirmed_unknown", "lookup_timeout":
		metrics.DNSEnrichmentTotal.WithLabelValues("benign").Inc()
		return nil // no additional signal
	default:
		// Not cached: enqueue lookup (skip browser traffic)
		if conn.ALPN != "h2" && conn.ALPN != "h1" {
			select {
			case d.queue <- conn.ClientIP:
				metrics.DNSEnrichmentQueueDepth.Set(float64(len(d.queue)))
			default: // queue full, skip silently
				metrics.DNSEnrichmentQueueDropsTotal.Inc()
			}
		}
		return nil
	}
}

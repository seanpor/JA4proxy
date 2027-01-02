package redis

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"time"
	"unicode/utf8"

	rdb "github.com/redis/go-redis/v9"
	"github.com/sirupsen/logrus"

	"github.com/seanpor/ja4proxy/internal/cache"
	"github.com/seanpor/ja4proxy/internal/metrics"
)

const (
	// ChannelConfigReload is the pub/sub channel used to trigger config hot-reload.
	// The Python proxy publishes to this channel on SIGHUP or Management UI reload.
	ChannelConfigReload = "config:reload"
	// ChannelDialChange is published when the dial value is updated.
	ChannelDialChange = "config:dial:change"
	// ChannelBanUpdate is published when an IP ban is added or lifted (Phase 879b).
	ChannelBanUpdate = "ban:update"
	// JA4 and CIDR update channels (parity with Python)
	ChannelBlacklistAdd    = "ja4:blacklist:add"
	ChannelBlacklistRemove = "ja4:blacklist:remove"
	ChannelWhitelistAdd    = "ja4:whitelist:add"
	ChannelWhitelistRemove = "ja4:whitelist:remove"
	ChannelCIDRUpdate      = "geoip:cidr:update"

	pubSubReplayWindowSeconds = 60
	pubSubNonceTTL            = 120 * time.Second
	pubSubNonceCacheCap       = 10000
)

// criticalChannels is the set of channels whose messages are HMAC-verified
// when a secret is configured. JA4PROXY-2026-0019 / Phase 879b ([STATE-02]).
var criticalChannels = map[string]struct{}{
	ChannelConfigReload:    {},
	ChannelDialChange:      {},
	ChannelBanUpdate:       {},
	ChannelBlacklistAdd:    {},
	ChannelBlacklistRemove: {},
	ChannelWhitelistAdd:    {},
	ChannelWhitelistRemove: {},
	ChannelCIDRUpdate:      {},
}

// signedPubSubMessage is the canonical v2 HMAC-authenticated JSON envelope
// shared by Go (internal/redis/pubsub.go) and Python (management/api/pubsub_signing.py).
// Data signed = "<channel>:<ts>:<nonce>:<value>" as UTF-8, HMAC-SHA256, lowercase hex.
type signedPubSubMessage struct {
	Type      string `json:"type"`
	Value     string `json:"value"`
	TS        int64  `json:"ts"`
	Nonce     string `json:"nonce"`
	Signature string `json:"signature"`
}

// PubSubHandler listens on Redis pub/sub channels and calls registered handlers.
type PubSubHandler struct {
	client        *Client
	log           *logrus.Logger
	onReload      func()
	onRefresh     func() // Refresh JA4/CIDR lists
	OnDialChange  func(value string)
	OnBanChange   func(value string)
	hmacSecret    atomic.Pointer[[]byte] // JA4PROXY-2026-0019 (lock-free hot swap)
	allowUnsigned atomic.Bool            // JA4PROXY-2026-0121 — test escape hatch only
	reloadCh      chan struct{}          // coalescing non-blocking reload trigger
	runActive     atomic.Bool
	nonceCache    *cache.LRU
}

// NewPubSubHandler creates a handler that calls onReload or onRefresh when
// Redis messages arrive.
func NewPubSubHandler(client *Client, log *logrus.Logger, onReload, onRefresh func()) *PubSubHandler {
	if log == nil {
		log = logrus.New()
	}
	return &PubSubHandler{
		client:     client,
		log:        log,
		onReload:   onReload,
		onRefresh:  onRefresh,
		reloadCh:   make(chan struct{}, 1),
		nonceCache: cache.New(pubSubNonceCacheCap),
	}
}

// SetAllowUnsigned permits unsigned messages on critical channels when no HMAC
// secret is configured (test-only).
func (h *PubSubHandler) SetAllowUnsigned(allow bool) {
	h.allowUnsigned.Store(allow)
}

// SetHMACSecret configures HMAC verification for critical pub/sub channels.
// An empty string unsets the key, causing critical channels to drop messages
// unless SetAllowUnsigned(true) has been explicitly engaged.
func (h *PubSubHandler) SetHMACSecret(secret string) {
	if secret == "" {
		h.hmacSecret.Store(nil)
		h.log.Warn("pubsub: HMAC secret not configured; unsigned messages on critical channels will be dropped (JA4PROXY-2026-0121)")
		return
	}
	b := []byte(secret)
	h.hmacSecret.Store(&b)
}

// Run subscribes to config channels and blocks until ctx is cancelled.
// Reconnects automatically on connection failures (fail open) with exponential backoff.
func (h *PubSubHandler) Run(ctx context.Context) {
	h.runActive.Store(true)
	defer h.runActive.Store(false)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-h.reloadCh:
				if h.onReload != nil {
					h.onReload()
				}
			}
		}
	}()
	const (
		minBackoff = 100 * time.Millisecond
		maxBackoff = 30 * time.Second
	)
	backoff := time.Duration(0)

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		start := time.Now()
		h.runOnce(ctx)

		// If we stayed connected for more than 10 seconds, reset backoff
		if time.Since(start) > 10*time.Second {
			backoff = 0
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
			if backoff == 0 {
				backoff = minBackoff
			} else {
				backoff *= 2
				if backoff > maxBackoff {
					backoff = maxBackoff
				}
			}
		}
	}
}

func (h *PubSubHandler) runOnce(ctx context.Context) {
	h.log.Info("pubsub: subscribing to config channels")
	sub := h.client.rdb.Subscribe(ctx,
		ChannelConfigReload,
		ChannelDialChange,
		ChannelBanUpdate,
		ChannelBlacklistAdd,
		ChannelBlacklistRemove,
		ChannelWhitelistAdd,
		ChannelWhitelistRemove,
		ChannelCIDRUpdate,
	)
	defer sub.Close()
	ch := sub.Channel()
	for {
		select {
		case <-ctx.Done():
			return
		case msg, ok := <-ch:
			if !ok {
				h.log.Warn("pubsub: channel closed; will reconnect")
				return
			}
			h.handleMessage(msg)
		}
	}
}

func (h *PubSubHandler) handleMessage(msg *rdb.Message) {
	h.log.WithFields(logrus.Fields{
		"channel":    msg.Channel,
		"pubsub_raw": msg.Payload,
	}).Debug("pubsub: received message")

	var parsedVal = msg.Payload
	if _, critical := criticalChannels[msg.Channel]; critical {
		var secret []byte
		if sp := h.hmacSecret.Load(); sp != nil {
			secret = *sp
		}
		if len(secret) == 0 {
			if !h.allowUnsigned.Load() {
				metrics.PubSubRejectedTotal.WithLabelValues("missing_secret").Inc()
				h.log.WithFields(logrus.Fields{
					"channel": msg.Channel,
					"reason":  "unsigned message on critical channel rejected (HMAC secret required)",
				}).Warn("pubsub: unsigned message on critical channel dropped (JA4PROXY-2026-0121)")
				return
			}
		} else {
			env, reason, err := verifyPubSubHMACDetailed(secret, msg.Channel, msg.Payload, time.Now().Unix())
			if err != nil {
				metrics.PubSubRejectedTotal.WithLabelValues(reason).Inc()
				h.log.WithFields(logrus.Fields{
					"channel": msg.Channel,
					"reason":  err.Error(),
				}).Warn("pubsub: HMAC verification failed; dropping message (JA4PROXY-2026-0019 / Phase 879b)")
				return
			}
			if h.nonceCache != nil {
				nonceKey := msg.Channel + ":" + env.Nonce
				if _, seen := h.nonceCache.Get(nonceKey); seen {
					metrics.PubSubRejectedTotal.WithLabelValues("duplicate_nonce").Inc()
					h.log.WithFields(logrus.Fields{
						"channel": msg.Channel,
						"reason":  "duplicate_nonce",
					}).Warn("pubsub: replayed message dropped (Phase 879b)")
					return
				}
				h.nonceCache.Set(nonceKey, struct{}{}, pubSubNonceTTL)
			}
			parsedVal = env.Value
		}
	}

	switch msg.Channel {
	case ChannelConfigReload:
		if h.onReload != nil {
			if h.runActive.Load() {
				select {
				case h.reloadCh <- struct{}{}:
				default:
					metrics.PubSubReloadCoalescedTotal.Inc()
				}
			} else {
				h.onReload()
			}
		}
	case ChannelDialChange:
		if h.OnDialChange != nil {
			h.OnDialChange(parsedVal)
		} else if h.onReload != nil {
			if h.runActive.Load() {
				select {
				case h.reloadCh <- struct{}{}:
				default:
					metrics.PubSubReloadCoalescedTotal.Inc()
				}
			} else {
				h.onReload()
			}
		}
	case ChannelBanUpdate:
		if h.OnBanChange != nil {
			h.OnBanChange(parsedVal)
		}
	case ChannelBlacklistAdd, ChannelBlacklistRemove, ChannelWhitelistAdd, ChannelWhitelistRemove, ChannelCIDRUpdate:
		if h.onRefresh != nil {
			h.onRefresh()
		}
	default:
		h.log.WithField("channel", msg.Channel).Debug("pubsub: unknown channel; ignoring")
	}
}

// verifyPubSubHMAC validates the v2 channel-bound timestamped HMAC envelope.
func verifyPubSubHMAC(secret []byte, channel, payload string) error {
	_, _, err := verifyPubSubHMACDetailed(secret, channel, payload, time.Now().Unix())
	return err
}

func verifyPubSubHMACDetailed(secret []byte, channel, payload string, nowUnix int64) (signedPubSubMessage, string, error) {
	if payload == "" {
		return signedPubSubMessage{}, "malformed", fmt.Errorf("empty payload")
	}
	var env signedPubSubMessage
	if err := json.Unmarshal([]byte(payload), &env); err != nil {
		return signedPubSubMessage{}, "malformed", fmt.Errorf("malformed JSON envelope: %w", err)
	}
	if env.Signature == "" || env.Nonce == "" || env.TS <= 0 {
		return signedPubSubMessage{}, "malformed", fmt.Errorf("signature, ts, and nonce are required")
	}
	if env.Type != "" && env.Type != channel {
		return signedPubSubMessage{}, "channel_mismatch", fmt.Errorf("envelope type %q does not match channel %q", env.Type, channel)
	}
	diff := nowUnix - env.TS
	if diff > pubSubReplayWindowSeconds || diff < -pubSubReplayWindowSeconds {
		return signedPubSubMessage{}, "stale_timestamp", fmt.Errorf("timestamp outside ±%ds replay window", pubSubReplayWindowSeconds)
	}
	want, err := hex.DecodeString(env.Signature)
	if err != nil {
		return signedPubSubMessage{}, "malformed", fmt.Errorf("signature not hex: %w", err)
	}
	canonical := fmt.Sprintf("%s:%d:%s:%s", channel, env.TS, env.Nonce, env.Value)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(canonical))
	if !hmac.Equal(mac.Sum(nil), want) {
		return signedPubSubMessage{}, "bad_hmac", fmt.Errorf("HMAC mismatch")
	}
	return env, "", nil
}

// SignPubSubMessage produces a canonical v2 channel-bound timestamp+nonce
// HMAC-SHA256 JSON envelope matching management/api/pubsub_signing.py.
func SignPubSubMessage(secret []byte, channel, value string) (string, error) {
	if !utf8.ValidString(channel) || !utf8.ValidString(value) {
		return "", fmt.Errorf("pubsub: message channel or value contains invalid UTF-8")
	}
	var nonceBytes [16]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return "", err
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	ts := time.Now().Unix()
	canonical := fmt.Sprintf("%s:%d:%s:%s", channel, ts, nonce, value)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(canonical))
	env := signedPubSubMessage{
		Type:      channel,
		Value:     value,
		TS:        ts,
		Nonce:     nonce,
		Signature: hex.EncodeToString(mac.Sum(nil)),
	}
	b, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

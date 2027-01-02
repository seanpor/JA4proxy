// SPDX-License-Identifier: LicenseRef-FoxIO-1.1
//
// Portions of this file implement JA4Q, a JA4+ fingerprinting method.
// Copyright (c) 2024, FoxIO, LLC. All rights reserved. Patent Pending.
// JA4+ methods are licensed under the FoxIO License 1.1 (non-commercial
// use only). See LICENSE.foxio at the repository root, or
// https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE
//
// The remainder of this file is (c) 2026 Sean O'Riordain, MIT License.
//
// Header style mirrors the convention used in the canonical FoxIO
// repository (see rust/ja4/src/main.rs there).

//go:build !no_ja4plus

package quic

import (
	tlsparse "github.com/seanpor/ja4proxy/internal/tls"
)

// ComputeJA4Q computes the canonical FoxIO JA4 fingerprint for QUIC ClientHello
// features using transport prefix 'q' (GREASE-filtered, sorted cipher/extension
// hashes, no raw SNI leakage — JA4PROXY-2027-0148 / [TLS-05]).
// Returns "" if features is nil.
func ComputeJA4Q(version uint32, features *ClientHelloFeatures) string {
	_ = version
	if features == nil {
		return ""
	}
	legacy := features.LegacyVersion
	if legacy == 0 {
		legacy = 0x0303
	}
	info := &tlsparse.ClientHelloInfo{
		LegacyVersion:            legacy,
		CipherSuites:             features.CipherSuites,
		Extensions:               features.ExtensionOrder,
		SupportedVersions:        features.SupportedVersions,
		SupportedVersionsPresent: len(features.SupportedVersions) > 0,
		ALPNProtocols:            features.ALPN,
		SignatureAlgorithms:      features.SignatureAlgorithms,
		SNIPresent:               features.SNIPresent || features.SNI != "",
	}
	return tlsparse.ComputeJA4WithProto('q', info)
}

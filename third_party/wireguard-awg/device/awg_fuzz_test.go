/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"math"
	"testing"
)

func FuzzAWGParseCPS(f *testing.F) {
	seeds := []string{
		"",
		"   ",
		"<b 0xdeadbeef>",
		"<b 0x00112233><c><t><r 16><rc 12><rd 8>",
		"<r 1000>",
		"<r 1001>",
		"<b 0x123>",
		"stray<t>",
		"<unclosed",
		"<>",
		"<b <t>>",
		"<r 0>",
		"<rc -1>",
		"<r 1>\nprivate_key=00",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		chain, err := parseCPSChain(raw)
		if err != nil || chain == nil {
			return
		}
		if _, err := chain.Generate(); err != nil {
			t.Fatalf("valid parsed chain failed Generate: %v", err)
		}
	})
}

func FuzzAWGParseUintRange(f *testing.F) {
	seeds := []string{
		"",
		"(off)",
		"0",
		"1",
		"15",
		"100-200",
		"200-100",
		"0-65535",
		"1-4294967295",
		"-10",
		"10-",
		"18446744073709551616",
		"not-a-number",
		"10-20-30",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if r16, err := ParseUintRange(raw, math.MaxUint16); err == nil {
			if r16.Min > r16.Max || uint64(r16.Max) > math.MaxUint16 {
				t.Fatalf("invalid uint16 range invariant violated: %+v", r16)
			}
		}
		if r32, err := ParseUintRange(raw, math.MaxUint32); err == nil {
			if r32.Min > r32.Max {
				t.Fatalf("invalid uint32 range invariant violated: %+v", r32)
			}
		}
	})
}

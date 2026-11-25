// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0
#pragma once
#include <stdint.h>

// Shared memory ABI. Every word is naturally aligned and accessed atomically.
#define AE_DNS_UID_MAGIC 0x32444955U
#define AE_DNS_UID_SLOTS 2048U
#define AE_DNS_UID_TTL_MS 5000U
#define AE_DNS_UID_UNKNOWN UINT32_MAX
struct AeDnsUidEntry {
    uint32_t sequence, epoch, time_ms, hash_lo, hash_hi, uid;
};
struct AeDnsUidTable {
    uint32_t magic, epoch;
    struct AeDnsUidEntry entries[AE_DNS_UID_SLOTS];
};

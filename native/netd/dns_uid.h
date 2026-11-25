// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0
#pragma once
#include "zygisk_next_api.h"
#include <stddef.h>
#include <stdint.h>

bool ae_dns_uid_install(const ZygiskNextAPI *, const char *resolver_image, bool legacy);
int ae_dns_uid_create_memory(const char *name, size_t size);
bool ae_dns_uid_observing();
void ae_dns_uid_attach(int fd);
int ae_dns_uid_demand_fd();
void ae_dns_uid_activate(uint64_t generation);

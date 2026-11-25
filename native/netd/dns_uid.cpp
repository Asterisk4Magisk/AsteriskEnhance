// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0
#include "dns_uid.h"
#include "query_lifetime.h"
#include "../common/dns_uid_table.h"

#include <android/log.h>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/memfd.h>
#include <mutex>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

namespace {
using Send = ssize_t (*)(int, const void *, size_t, int);
using SendTo = ssize_t (*)(int, const void *, size_t, int, const sockaddr *, socklen_t);
using SendToChecked =
    ssize_t (*)(int, const void *, size_t, size_t, int, const sockaddr *, socklen_t);
using Writev = ssize_t (*)(int, const iovec *, int);
Send original_send = nullptr;
SendTo original_sendto = nullptr;
SendToChecked original_sendto_checked = nullptr;
Writev original_writev = nullptr;
std::atomic<uint64_t> active_generation{0};
std::mutex table_lock;
AeDnsUidTable *table = nullptr;
// The demand word is separate from the read-only UID table. Its mapping lives
// as long as netd so the disabled hot path never needs the table mutex.
std::atomic<uint32_t *> demand{nullptr};

uint32_t load(const uint32_t &word) {
    return __atomic_load_n(&word, __ATOMIC_SEQ_CST);
}
void store(uint32_t &word, uint32_t value) {
    __atomic_store_n(&word, value, __ATOMIC_SEQ_CST);
}

void hash_bytes(uint64_t &hash, const void *buffer, size_t size) {
    const auto *bytes = static_cast<const uint8_t *>(buffer);
    for (size_t i = 0; i < size; ++i)
        hash = (hash ^ bytes[i]) * 1099511628211ULL;
}

bool hash_address(uint64_t &hash, const sockaddr_storage &address, bool destination) {
    const void *ip;
    uint16_t port;
    uint8_t family;
    if (address.ss_family == AF_INET) {
        const auto &v4 = reinterpret_cast<const sockaddr_in &>(address);
        ip = &v4.sin_addr;
        port = v4.sin_port;
        family = 4;
    } else if (address.ss_family == AF_INET6) {
        const auto &v6 = reinterpret_cast<const sockaddr_in6 &>(address);
        const bool mapped = IN6_IS_ADDR_V4MAPPED(&v6.sin6_addr);
        ip = v6.sin6_addr.s6_addr + (mapped ? 12 : 0);
        port = v6.sin6_port;
        family = mapped ? 4 : 6;
    } else {
        return false;
    }
    if (!port || (destination && port != htons(53)))
        return false;
    hash_bytes(hash, &family, sizeof(family));
    hash_bytes(hash, ip, family == 4 ? 4 : 16);
    hash_bytes(hash, &port, sizeof(port));
    return true;
}

uint64_t observation_generation() {
    const uint64_t generation = active_generation.load(std::memory_order_relaxed);
    if (!generation)
        return 0;
    const auto *requested = demand.load(std::memory_order_acquire);
    return requested && __atomic_load_n(requested, __ATOMIC_RELAXED) ? generation : 0;
}

struct PreserveErrno {
    const int saved = errno;
    ~PreserveErrno() {
        errno = saved;
    }
};

void publish(uint64_t generation,
             int fd,
             uint8_t protocol,
             const void *data,
             size_t size,
             const sockaddr *destination = nullptr,
             socklen_t destination_size = 0) {
    uint32_t uid;
    if (!ae_query_uid(generation, &uid) || !data || size < 12 || size > UINT16_MAX)
        return;
    const auto *query = static_cast<const uint8_t *>(data);
    if ((query[2] & 0x80) != 0)
        return;
    const PreserveErrno preserve_errno;
    sockaddr_storage source{}, remote{};
    socklen_t source_size = sizeof(source), remote_size = sizeof(remote);
    if (destination && destination_size > 0 &&
        static_cast<size_t>(destination_size) <= sizeof(remote)) {
        std::memcpy(&remote, destination, destination_size);
    } else if (getpeername(fd, reinterpret_cast<sockaddr *>(&remote), &remote_size)) {
        return;
    }
    if (getsockname(fd, reinterpret_cast<sockaddr *>(&source), &source_size))
        return;
    uint64_t hash = 14695981039346656037ULL;
    hash_bytes(hash, &protocol, 1);
    if (!hash_address(hash, source, false) || !hash_address(hash, remote, true))
        return;
    // BPF2SOCKS rewrites UDP transaction IDs in its shared DNS relay.
    const size_t skip = protocol == IPPROTO_UDP ? sizeof(uint16_t) : 0;
    hash_bytes(hash, query + skip, size - skip);
    timespec now{};
    if (clock_gettime(CLOCK_MONOTONIC, &now))
        return;
    const uint32_t ms =
        static_cast<uint32_t>(static_cast<uint64_t>(now.tv_sec) * 1000 + now.tv_nsec / 1000000);
    std::unique_lock lock(table_lock, std::try_to_lock);
    if (!lock || !table || observation_generation() != generation)
        return;
    const uint32_t epoch = load(table->epoch);
    auto &entry = table->entries[hash & (AE_DNS_UID_SLOTS - 1)];
    const uint32_t lo = static_cast<uint32_t>(hash), hi = static_cast<uint32_t>(hash >> 32);
    if (load(entry.epoch) == epoch && load(entry.hash_lo) == lo && load(entry.hash_hi) == hi &&
        ms - load(entry.time_ms) <= AE_DNS_UID_TTL_MS && load(entry.uid) != uid)
        uid = AE_DNS_UID_UNKNOWN;
    const uint32_t sequence = load(entry.sequence);
    store(entry.sequence, sequence + 1);
    store(entry.epoch, epoch);
    store(entry.time_ms, ms);
    store(entry.hash_lo, lo);
    store(entry.hash_hi, hi);
    store(entry.uid, uid);
    store(entry.sequence, sequence + 2);
}

ssize_t send_query(int fd, const void *data, size_t size, int flags) {
    if (const auto generation = observation_generation())
        publish(generation, fd, IPPROTO_UDP, data, size);
    return original_send(fd, data, size, flags);
}

ssize_t sendto_query(int fd,
                     const void *data,
                     size_t size,
                     int flags,
                     const sockaddr *destination,
                     socklen_t destination_size) {
    if (const auto generation = observation_generation())
        publish(generation, fd, IPPROTO_UDP, data, size, destination, destination_size);
    return original_sendto(fd, data, size, flags, destination, destination_size);
}

ssize_t sendto_checked_query(int fd,
                             const void *data,
                             size_t size,
                             size_t capacity,
                             int flags,
                             const sockaddr *destination,
                             socklen_t destination_size) {
    if (const auto generation = observation_generation(); generation && size <= capacity)
        publish(generation, fd, IPPROTO_UDP, data, size, destination, destination_size);
    return original_sendto_checked(fd, data, size, capacity, flags, destination, destination_size);
}

ssize_t writev_query(int fd, const iovec *vectors, int count) {
    if (const auto generation = observation_generation();
        generation && vectors && count == 2 && vectors[0].iov_base && vectors[0].iov_len == 2) {
        uint16_t length;
        std::memcpy(&length, vectors[0].iov_base, sizeof(length));
        if (ntohs(length) == vectors[1].iov_len)
            publish(generation, fd, IPPROTO_TCP, vectors[1].iov_base, vectors[1].iov_len);
    }
    return original_writev(fd, vectors, count);
}
} // namespace

bool ae_dns_uid_observing() {
    return observation_generation() != 0;
}

bool ae_dns_uid_install(const ZygiskNextAPI *api, const char *resolver_image, bool legacy) {
#if defined(__LP64__)
    constexpr char libc_path[] = "/system/lib64/libc.so";
#else
    constexpr char libc_path[] = "/system/lib/libc.so";
#endif
    // Before the resolver moved out of libc, its sendto/writev calls used libc's own PLT.
    auto *symbols = api->newSymbolResolver(legacy ? libc_path : resolver_image, nullptr);
    if (!symbols)
        return false;
    void *base = api->getBaseAddress(symbols);
    bool udp = false;
    if (!legacy && api->pltHook(base,
                                "send",
                                reinterpret_cast<void *>(send_query),
                                reinterpret_cast<void **>(&original_send)) == ZN_SUCCESS)
        udp = true;
    if (api->pltHook(base,
                     "sendto",
                     reinterpret_cast<void *>(sendto_query),
                     reinterpret_cast<void **>(&original_sendto)) == ZN_SUCCESS)
        udp = true;
    if (!legacy && api->pltHook(base,
                                "__sendto_chk",
                                reinterpret_cast<void *>(sendto_checked_query),
                                reinterpret_cast<void **>(&original_sendto_checked)) == ZN_SUCCESS)
        udp = true;
    const bool tcp = api->pltHook(base,
                                  "writev",
                                  reinterpret_cast<void *>(writev_query),
                                  reinterpret_cast<void **>(&original_writev)) == ZN_SUCCESS;
    api->freeSymbolResolver(symbols);
    return udp || tcp;
}

int ae_dns_uid_create_memory(const char *name, size_t size) {
    constexpr char context[] = "u:object_r:asterisk_enhance_dns_memfd:s0";
    const int fd =
        static_cast<int>(syscall(__NR_memfd_create, name, MFD_CLOEXEC | MFD_ALLOW_SEALING));
    if (fd >= 0 && !fsetxattr(fd, "security.selinux", context, sizeof(context), 0) &&
        !ftruncate(fd, static_cast<off_t>(size)) &&
        fcntl(fd, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0)
        return fd;
    __android_log_print(ANDROID_LOG_WARN,
                        "AsteriskEnhance",
                        "DNS observation memory %s unavailable: %d",
                        name,
                        errno);
    if (fd >= 0)
        close(fd);
    return -1;
}

int ae_dns_uid_demand_fd() {
    // Only the netd broker worker calls this while establishing its channel.
    static int fd = -1;
    if (fd >= 0)
        return fd;
    const int file = ae_dns_uid_create_memory("asterisk-dns-observation", sizeof(uint32_t));
    if (file < 0)
        return -1;
    auto *memory = mmap(nullptr, sizeof(uint32_t), PROT_READ | PROT_WRITE, MAP_SHARED, file, 0);
    if (memory == MAP_FAILED) {
        const int error = errno;
        close(file);
        __android_log_print(ANDROID_LOG_WARN,
                            "AsteriskEnhance",
                            "DNS observation demand mapping unavailable: %d",
                            error);
        return -1;
    }
    demand.store(static_cast<uint32_t *>(memory), std::memory_order_release);
    return fd = file;
}

void ae_dns_uid_attach(int fd) {
    std::lock_guard lock(table_lock);
    active_generation.store(0);
    if (table) {
        store(table->epoch, 0);
        munmap(table, sizeof(*table));
        table = nullptr;
    }
    if (fd < 0)
        return;
    struct stat info {};
    if (fstat(fd, &info) || info.st_size != sizeof(*table))
        return;
    void *memory = mmap(nullptr, sizeof(*table), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (memory != MAP_FAILED) {
        table = static_cast<AeDnsUidTable *>(memory);
        store(table->magic, AE_DNS_UID_MAGIC);
    }
}

void ae_dns_uid_activate(uint64_t generation) {
    std::lock_guard lock(table_lock);
    if (!table || generation == active_generation.load())
        return;
    // A generation can change during a callback. TLS from an older generation
    // cannot publish into the replacement table epoch.
    static uint32_t next_epoch = 0;
    if (generation && ++next_epoch == 0)
        ++next_epoch;
    store(table->epoch, generation ? next_epoch : 0);
    active_generation.store(generation);
}

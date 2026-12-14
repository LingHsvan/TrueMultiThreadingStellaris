#pragma once

#include "pal_platform.h"

#include <cstdint>

#if defined(_WIN32)
#include <intrin.h>
#elif defined(__APPLE__)
#include <os/lock.h>
#include <pthread.h>
#include <sched.h>
#else
#include <mutex>
#include <shared_mutex>
#include <thread>
#endif

namespace mts {

MTS_FORCEINLINE void mts_cpu_relax() noexcept {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    _mm_pause();
#elif defined(__x86_64__) || defined(__i386__)
    __asm__ __volatile__("pause" ::: "memory");
#elif defined(__aarch64__) || defined(_M_ARM64)
    // On Apple Silicon, NEVER emit ARM64 `yield` (degrades to 1-cycle NOP or triggers contention throttle).
    // `isb` provides a ~15-30 cycle micro-architectural spin backoff without polluting memory buses.
    __asm__ __volatile__("isb" ::: "memory");
#endif
}

MTS_FORCEINLINE void mts_spin_backoff(uint32_t iter) noexcept {
    if (iter < 64u) {
        mts_cpu_relax();
    } else {
#if defined(_WIN32)
        SwitchToThread();
#elif defined(__APPLE__) || defined(__unix__)
        sched_yield();
#else
        std::this_thread::yield();
#endif
    }
}

class MtsLock {
public:
    MtsLock() noexcept = default;
    MtsLock(const MtsLock&) = delete;
    MtsLock& operator=(const MtsLock&) = delete;

    void lock() noexcept {
#if defined(_WIN32)
        AcquireSRWLockExclusive(&lock_);
#elif defined(__APPLE__)
        os_unfair_lock_lock(&lock_);
#else
        lock_.lock();
#endif
    }

    bool try_lock() noexcept {
#if defined(_WIN32)
        return TryAcquireSRWLockExclusive(&lock_) != 0;
#elif defined(__APPLE__)
        return os_unfair_lock_trylock(&lock_);
#else
        return lock_.try_lock();
#endif
    }

    void unlock() noexcept {
#if defined(_WIN32)
        ReleaseSRWLockExclusive(&lock_);
#elif defined(__APPLE__)
        os_unfair_lock_unlock(&lock_);
#else
        lock_.unlock();
#endif
    }

private:
#if defined(_WIN32)
    SRWLOCK lock_ = SRWLOCK_INIT;
#elif defined(__APPLE__)
    os_unfair_lock lock_ = OS_UNFAIR_LOCK_INIT;
#else
    std::mutex lock_;
#endif
};

class MtsRwLock {
public:
    MtsRwLock() noexcept {
#if defined(__APPLE__)
        pthread_rwlock_init(&lock_, nullptr);
#endif
    }
    ~MtsRwLock() {
#if defined(__APPLE__)
        pthread_rwlock_destroy(&lock_);
#endif
    }
    MtsRwLock(const MtsRwLock&) = delete;
    MtsRwLock& operator=(const MtsRwLock&) = delete;

    void lock_shared() noexcept {
#if defined(_WIN32)
        AcquireSRWLockShared(&lock_);
#elif defined(__APPLE__)
        pthread_rwlock_rdlock(&lock_);
#else
        lock_.lock_shared();
#endif
    }

    void unlock_shared() noexcept {
#if defined(_WIN32)
        ReleaseSRWLockShared(&lock_);
#elif defined(__APPLE__)
        pthread_rwlock_unlock(&lock_);
#else
        lock_.unlock_shared();
#endif
    }

    void lock_exclusive() noexcept {
#if defined(_WIN32)
        AcquireSRWLockExclusive(&lock_);
#elif defined(__APPLE__)
        pthread_rwlock_wrlock(&lock_);
#else
        lock_.lock();
#endif
    }

    void unlock_exclusive() noexcept {
#if defined(_WIN32)
        ReleaseSRWLockExclusive(&lock_);
#elif defined(__APPLE__)
        pthread_rwlock_unlock(&lock_);
#else
        lock_.unlock();
#endif
    }

private:
#if defined(_WIN32)
    SRWLOCK lock_ = SRWLOCK_INIT;
#elif defined(__APPLE__)
    pthread_rwlock_t lock_{};
#else
    std::shared_mutex lock_;
#endif
};

struct MtsUniqueLock {
    explicit MtsUniqueLock(MtsLock& l) noexcept : lock_(l) { lock_.lock(); }
    ~MtsUniqueLock() { lock_.unlock(); }
    MtsLock& lock_;
};

struct MtsSharedGuard {
    explicit MtsSharedGuard(MtsRwLock& l) noexcept : lock_(l) { lock_.lock_shared(); }
    ~MtsSharedGuard() { lock_.unlock_shared(); }
    MtsRwLock& lock_;
};

struct MtsExclusiveGuard {
    explicit MtsExclusiveGuard(MtsRwLock& l) noexcept : lock_(l) { lock_.lock_exclusive(); }
    ~MtsExclusiveGuard() { lock_.unlock_exclusive(); }
    MtsRwLock& lock_;
};

} // namespace mts

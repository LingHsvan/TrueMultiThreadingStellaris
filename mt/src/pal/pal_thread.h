#pragma once

#include "pal_platform.h"

#include <cstdint>

#if defined(__APPLE__)
#include <pthread.h>
#include <pthread/qos.h>
#endif

namespace mts {

enum class MtsThreadRole : uint8_t {
    MainOrRender  = 0,
    ComputeWorker = 1,
    UtilityProbe  = 2,
};

inline bool mts_set_current_thread_qos(MtsThreadRole role) noexcept {
#if defined(__APPLE__)
    qos_class_t qc = QOS_CLASS_USER_INITIATED;
    switch (role) {
        case MtsThreadRole::MainOrRender:  qc = QOS_CLASS_USER_INTERACTIVE; break;
        case MtsThreadRole::ComputeWorker: qc = QOS_CLASS_USER_INITIATED;   break;
        case MtsThreadRole::UtilityProbe:  qc = QOS_CLASS_UTILITY;          break;
    }
    return pthread_set_qos_class_self_np(qc, 0) == 0;
#else
    (void)role;
    return true;
#endif
}

inline uint64_t mts_current_tid() noexcept {
#if defined(_WIN32)
    return static_cast<uint64_t>(GetCurrentThreadId());
#elif defined(__APPLE__)
    uint64_t tid = 0;
    pthread_threadid_np(nullptr, &tid);
    return tid;
#else
    return 0;
#endif
}

class MtsTlsKey {
public:
    MtsTlsKey() noexcept = default;
    ~MtsTlsKey() { destroy(); }

    MtsTlsKey(const MtsTlsKey&) = delete;
    MtsTlsKey& operator=(const MtsTlsKey&) = delete;

    bool init(void (*dtor)(void*) = nullptr) noexcept {
        if (valid_) return true;
#if defined(_WIN32)
        (void)dtor;
        key_ = TlsAlloc();
        valid_ = (key_ != TLS_OUT_OF_INDEXES);
        return valid_;
#elif defined(__APPLE__) || defined(__unix__)
        valid_ = (pthread_key_create(&key_, dtor) == 0);
        return valid_;
#else
        (void)dtor;
        return false;
#endif
    }

    void destroy() noexcept {
        if (!valid_) return;
#if defined(_WIN32)
        TlsFree(key_);
        key_ = TLS_OUT_OF_INDEXES;
#elif defined(__APPLE__) || defined(__unix__)
        pthread_key_delete(key_);
#endif
        valid_ = false;
    }

    void* get() const noexcept {
        if (!valid_) return nullptr;
#if defined(_WIN32)
        return TlsGetValue(key_);
#elif defined(__APPLE__) || defined(__unix__)
        return pthread_getspecific(key_);
#else
        return nullptr;
#endif
    }

    bool set(void* val) noexcept {
        if (!valid_) return false;
#if defined(_WIN32)
        return TlsSetValue(key_, val) != 0;
#elif defined(__APPLE__) || defined(__unix__)
        return pthread_setspecific(key_, val) == 0;
#else
        return false;
#endif
    }

    bool valid() const noexcept { return valid_; }

private:
#if defined(_WIN32)
    DWORD key_ = TLS_OUT_OF_INDEXES;
#elif defined(__APPLE__) || defined(__unix__)
    pthread_key_t key_{};
#endif
    bool valid_ = false;
};

} // namespace mts

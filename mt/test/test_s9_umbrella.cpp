#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "config.h"
#include "opt_s9_combat.h"

#include <atomic>
#include <cctype>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>
#include <windows.h>

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* msg) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::printf("[FAIL] %s\n", msg);
    }
}

// ============================================================================
// Mock Capture Log Function
// ============================================================================

std::vector<std::string> g_captured_logs;

void mock_log_fn(const char* fmt, ...) {
    char buf[512] = {};
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_captured_logs.emplace_back(buf);
}

// ============================================================================
// Configurable Mock State for Submodules s9a..s9d
// ============================================================================

#ifndef MTS_S9_SUBMODULES_LINKED

struct MockSubmoduleConfig {
    mts::OptModuleResult result{};
    std::string          json_payload = "{\"enabled\": true}";
    bool                 emit_empty_json = false;
};

struct MockS9Harness {
    MockSubmoduleConfig        cfg_s9a{};
    MockSubmoduleConfig        cfg_s9b{};
    MockSubmoduleConfig        cfg_s9c{};
    MockSubmoduleConfig        cfg_s9d{};

    std::vector<std::string>   init_order;
    std::vector<std::string>   shutdown_order;
    std::vector<bool>          shutdown_terminating;
    std::vector<uintptr_t>     seen_exe_bases;
    std::atomic<bool>          s9d_midtick_allow{ true };
    std::atomic<uint64_t>      s9d_midtick_calls{ 0 };

    void reset() {
        cfg_s9a = {};
        cfg_s9a.result.name    = "s9a_phase4_fleet";
        cfg_s9a.result.enabled = true;
        cfg_s9a.result.installed = true;
        cfg_s9a.result.hooks_ok = 7;
        cfg_s9a.json_payload   = "{\"enabled\": true, \"hooks_ok\": 7, \"tag\": \"s9a\"}";

        cfg_s9b = {};
        cfg_s9b.result.name    = "s9b_weapon_target";
        cfg_s9b.result.enabled = true;
        cfg_s9b.result.installed = true;
        cfg_s9b.result.hooks_ok = 5;
        cfg_s9b.json_payload   = "{\"enabled\": true, \"hooks_ok\": 5, \"tag\": \"s9b\"}";

        cfg_s9c = {};
        cfg_s9c.result.name    = "s9c_ship_dmgmath";
        cfg_s9c.result.enabled = true;
        cfg_s9c.result.installed = true;
        cfg_s9c.result.hooks_ok = 6;
        cfg_s9c.json_payload   = "{\"enabled\": true, \"hooks_ok\": 6, \"tag\": \"s9c\"}";

        cfg_s9d = {};
        cfg_s9d.result.name    = "s9d_sys3d_render";
        cfg_s9d.result.enabled = true;
        cfg_s9d.result.installed = true;
        cfg_s9d.result.hooks_ok = 3;
        cfg_s9d.json_payload   = "{\"enabled\": true, \"hooks_ok\": 3, \"tag\": \"s9d\"}";

        init_order.clear();
        shutdown_order.clear();
        shutdown_terminating.clear();
        seen_exe_bases.clear();
        s9d_midtick_allow.store(true, std::memory_order_relaxed);
        s9d_midtick_calls.store(0, std::memory_order_relaxed);
    }
};

MockS9Harness g_mock;

#endif // !MTS_S9_SUBMODULES_LINKED

// ============================================================================
// Strict Recursive-Descent JSON Parser & Inspector (Test Helper)
// ============================================================================

struct JsonValue {
    enum class Kind { Null, Bool, Number, String, Array, Object };
    Kind kind = Kind::Null;
    bool bool_val = false;
    double num_val = 0.0;
    uint64_t uint_val = 0;
    std::string str_val;
    std::vector<JsonValue> arr_val;
    std::map<std::string, JsonValue> obj_val;

    const JsonValue* get(const std::string& key) const {
        if (kind != Kind::Object) return nullptr;
        auto it = obj_val.find(key);
        return (it != obj_val.end()) ? &it->second : nullptr;
    }
};

class JsonParser {
public:
    explicit JsonParser(const char* src) : p_(src ? src : "") {}

    bool parse_root(JsonValue& out) {
        skip_ws();
        if (!parse_value(out)) return false;
        skip_ws();
        return *p_ == '\0';
    }

private:
    const char* p_;

    void skip_ws() {
        while (*p_ == ' ' || *p_ == '\t' || *p_ == '\r' || *p_ == '\n') {
            ++p_;
        }
    }

    bool parse_value(JsonValue& out) {
        skip_ws();
        switch (*p_) {
            case '{': return parse_object(out);
            case '[': return parse_array(out);
            case '"': {
                out = JsonValue{};
                out.kind = JsonValue::Kind::String;
                return parse_string(out.str_val);
            }
            case 't':
                if (std::strncmp(p_, "true", 4) == 0) {
                    p_ += 4;
                    out = JsonValue{};
                    out.kind = JsonValue::Kind::Bool;
                    out.bool_val = true;
                    return true;
                }
                return false;
            case 'f':
                if (std::strncmp(p_, "false", 5) == 0) {
                    p_ += 5;
                    out = JsonValue{};
                    out.kind = JsonValue::Kind::Bool;
                    out.bool_val = false;
                    return true;
                }
                return false;
            case 'n':
                if (std::strncmp(p_, "null", 4) == 0) {
                    p_ += 4;
                    out = JsonValue{};
                    out.kind = JsonValue::Kind::Null;
                    return true;
                }
                return false;
            default:
                if (*p_ == '-' || std::isdigit(static_cast<unsigned char>(*p_))) {
                    return parse_number(out);
                }
                return false;
        }
    }

    bool parse_string(std::string& out) {
        if (*p_ != '"') return false;
        ++p_;
        out.clear();
        while (*p_ != '\0' && *p_ != '"') {
            if (*p_ == '\\') {
                ++p_;
                if (*p_ == '\0') return false;
                switch (*p_) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    default: out.push_back(*p_); break;
                }
                ++p_;
            } else {
                out.push_back(*p_++);
            }
        }
        if (*p_ != '"') return false;
        ++p_;
        return true;
    }

    bool parse_number(JsonValue& out) {
        out = JsonValue{};
        out.kind = JsonValue::Kind::Number;
        const char* start = p_;
        if (*p_ == '-') ++p_;
        if (!std::isdigit(static_cast<unsigned char>(*p_))) return false;
        uint64_t uval = 0;
        bool is_uint = (*start != '-');
        while (std::isdigit(static_cast<unsigned char>(*p_))) {
            uval = uval * 10ULL + static_cast<uint64_t>(*p_ - '0');
            ++p_;
        }
        if (*p_ == '.') {
            is_uint = false;
            ++p_;
            if (!std::isdigit(static_cast<unsigned char>(*p_))) return false;
            while (std::isdigit(static_cast<unsigned char>(*p_))) ++p_;
        }
        if (*p_ == 'e' || *p_ == 'E') {
            is_uint = false;
            ++p_;
            if (*p_ == '+' || *p_ == '-') ++p_;
            if (!std::isdigit(static_cast<unsigned char>(*p_))) return false;
            while (std::isdigit(static_cast<unsigned char>(*p_))) ++p_;
        }
        std::string num_str(start, static_cast<size_t>(p_ - start));
        out.num_val = std::strtod(num_str.c_str(), nullptr);
        out.uint_val = is_uint ? uval : 0ULL;
        return true;
    }

    bool parse_array(JsonValue& out) {
        if (*p_ != '[') return false;
        ++p_;
        out = JsonValue{};
        out.kind = JsonValue::Kind::Array;
        skip_ws();
        if (*p_ == ']') {
            ++p_;
            return true;
        }
        for (;;) {
            JsonValue elem;
            if (!parse_value(elem)) return false;
            out.arr_val.push_back(elem);
            skip_ws();
            if (*p_ == ',') {
                ++p_;
                continue;
            }
            if (*p_ == ']') {
                ++p_;
                return true;
            }
            return false;
        }
    }

    bool parse_object(JsonValue& out) {
        if (*p_ != '{') return false;
        ++p_;
        out = JsonValue{};
        out.kind = JsonValue::Kind::Object;
        skip_ws();
        if (*p_ == '}') {
            ++p_;
            return true;
        }
        for (;;) {
            skip_ws();
            std::string key;
            if (!parse_string(key)) return false;
            skip_ws();
            if (*p_ != ':') return false;
            ++p_;
            JsonValue val;
            if (!parse_value(val)) return false;
            out.obj_val[key] = val;
            skip_ws();
            if (*p_ == ',') {
                ++p_;
                continue;
            }
            if (*p_ == '}') {
                ++p_;
                return true;
            }
            return false;
        }
    }
};

mts::MtContext make_test_ctx(uintptr_t exe_base = 0x140000000ULL, mts::MtLogFn log_fn = &mock_log_fn) {
    mts::MtContext ctx{};
    ctx.exe_base           = exe_base;
    ctx.physical_cores     = 8;
    ctx.logical_processors = 16;
    ctx.l3_group_count     = 1;
    ctx.is_amd_cpu         = true;
    ctx.log_fn             = log_fn;
    return ctx;
}

void set_s9_combat_env(const wchar_t* val) {
    SetEnvironmentVariableW(L"MTS_OPT_S9_COMBAT", val);
}

// ============================================================================
// Tests
// ============================================================================

void test_disabled_contract() {
    std::printf("[TEST] test_disabled_contract\n");
#ifndef MTS_S9_SUBMODULES_LINKED
    g_mock.reset();
    g_mock.s9d_midtick_allow.store(false, std::memory_order_relaxed);
#endif
    g_captured_logs.clear();

    // 1) Unset env -> defaults to disabled
    set_s9_combat_env(nullptr);
    mts::MtContext ctx = make_test_ctx();
    mts::OptModuleResult r = mts::init_opt_s9_combat(ctx);

    check(r.name != nullptr && std::strcmp(r.name, "s9_combat") == 0, "disabled unset: name == s9_combat");
    check(!r.enabled, "disabled unset: enabled == false");
    check(!r.installed, "disabled unset: installed == false");
    check(r.hooks_ok == 0u, "disabled unset: hooks_ok == 0");
    check(r.hooks_failed == 0u, "disabled unset: hooks_failed == 0");
    check(std::strcmp(r.summary, "disabled (MTS_OPT_S9_COMBAT=0)") == 0,
          "disabled unset: exact summary");
#ifndef MTS_S9_SUBMODULES_LINKED
    check(g_mock.init_order.empty(), "disabled unset: zero submodule init calls");
#endif
    check(mts::opt_s9_should_allow_midtick_render() == true,
          "disabled unset: midtick render allowed == true");
#ifndef MTS_S9_SUBMODULES_LINKED
    check(g_mock.s9d_midtick_calls.load() == 0u,
          "disabled unset: s9d_should_allow_midtick_render not invoked");
#endif

    char json_buf[512] = {};
    size_t pos = 0;
    mts::append_opt_s9_combat_json(json_buf, sizeof(json_buf), &pos);
    check(pos > 0 && pos < sizeof(json_buf), "disabled unset: json non-empty and bounded");
    JsonValue jv;
    check(JsonParser(json_buf).parse_root(jv), "disabled unset: valid JSON");
    check(jv.get("enabled") && jv.get("enabled")->kind == JsonValue::Kind::Bool && !jv.get("enabled")->bool_val,
          "disabled unset: JSON enabled == false");

    mts::shutdown_opt_s9_combat(false);
#ifndef MTS_S9_SUBMODULES_LINKED
    check(g_mock.shutdown_order.empty(), "disabled unset: shutdown is no-op");
#endif

    // 2) Explicit MTS_OPT_S9_COMBAT=0
    set_s9_combat_env(L"0");
    r = mts::init_opt_s9_combat(ctx);
    check(!r.enabled && !r.installed && r.hooks_ok == 0u && r.hooks_failed == 0u,
          "explicit 0: disabled contract");
    check(std::strcmp(r.summary, "disabled (MTS_OPT_S9_COMBAT=0)") == 0,
          "explicit 0: exact summary");
    check(mts::opt_s9_should_allow_midtick_render() == true,
          "explicit 0: midtick render returns true");
#ifndef MTS_S9_SUBMODULES_LINKED
    check(g_mock.init_order.empty(), "explicit 0: zero submodule init calls");
#endif
    mts::shutdown_opt_s9_combat(true);
    set_s9_combat_env(nullptr);
}

void test_ini_and_env_precedence() {
    std::printf("[TEST] test_ini_and_env_precedence\n");
#ifndef MTS_S9_SUBMODULES_LINKED
    g_mock.reset();
#endif
    // When env is already 0, INI MTS_OPT_S9_COMBAT=1 must NOT override env
    set_s9_combat_env(L"0");
    const char ini_on[] = "MTS_OPT_S9_COMBAT=1\n";
    mts::IniLoadResult ini1 = mts::config_apply_ini_buffer(ini_on, sizeof(ini_on) - 1);
    check(ini1.keys_skipped_env == 1u && ini1.keys_loaded == 0u,
          "ini precedence: env=0 wins over ini=1");

    mts::MtContext ctx = make_test_ctx();
    mts::OptModuleResult r1 = mts::init_opt_s9_combat(ctx);
    check(!r1.enabled, "ini precedence: stays disabled when env=0");

    // When env is unset, INI MTS_OPT_S9_COMBAT=1 loads and enables Stage 9
    set_s9_combat_env(nullptr);
    mts::IniLoadResult ini2 = mts::config_apply_ini_buffer(ini_on, sizeof(ini_on) - 1);
    check(ini2.keys_loaded == 1u && ini2.keys_skipped_env == 0u,
          "ini load: sets MTS_OPT_S9_COMBAT=1 when env unset");

    mts::OptModuleResult r2 = mts::init_opt_s9_combat(ctx);
    check(r2.enabled && r2.installed && r2.hooks_ok == 21u,
          "ini load: Stage 9 enabled from INI");
    mts::shutdown_opt_s9_combat(false);
    set_s9_combat_env(nullptr);
}

void test_enabled_aggregation_and_reverse_shutdown() {
    std::printf("[TEST] test_enabled_aggregation_and_reverse_shutdown\n");
#ifndef MTS_S9_SUBMODULES_LINKED
    g_mock.reset();
#endif
    g_captured_logs.clear();
    set_s9_combat_env(L"1");

    mts::MtContext ctx = make_test_ctx(0x140000123ULL, &mock_log_fn);
    mts::OptModuleResult r = mts::init_opt_s9_combat(ctx);

    check(r.name != nullptr && std::strcmp(r.name, "s9_combat") == 0, "enabled: name == s9_combat");
    check(r.enabled, "enabled: enabled == true");
    check(r.installed, "enabled: installed == true");
    check(r.hooks_ok == 21u, "enabled: hooks_ok == 21 (7+5+6+3)");
    check(r.hooks_failed == 0u, "enabled: hooks_failed == 0");
    check(std::strcmp(r.summary, "s9a=7/7 s9b=5/5 s9c=6/6 s9d=3/3") == 0,
          "enabled: exact summary string");
    check(g_captured_logs.empty(), "enabled: no failure log emitted when hooks_failed == 0");

#ifndef MTS_S9_SUBMODULES_LINKED
    check(g_mock.init_order.size() == 4u &&
          g_mock.init_order[0] == "s9a" &&
          g_mock.init_order[1] == "s9b" &&
          g_mock.init_order[2] == "s9c" &&
          g_mock.init_order[3] == "s9d",
          "enabled: strict forward init order s9a -> s9b -> s9c -> s9d");
    check(g_mock.seen_exe_bases.size() == 4u &&
          g_mock.seen_exe_bases[0] == 0x140000123ULL &&
          g_mock.seen_exe_bases[3] == 0x140000123ULL,
          "enabled: MtContext forwarded to all submodules");
#endif

    // Shutdown with process_terminating = false
    mts::shutdown_opt_s9_combat(false);
#ifndef MTS_S9_SUBMODULES_LINKED
    check(g_mock.shutdown_order.size() == 4u &&
          g_mock.shutdown_order[0] == "s9d" &&
          g_mock.shutdown_order[1] == "s9c" &&
          g_mock.shutdown_order[2] == "s9b" &&
          g_mock.shutdown_order[3] == "s9a",
          "shutdown(false): strict reverse order s9d -> s9c -> s9b -> s9a");
    check(g_mock.shutdown_terminating.size() == 4u &&
          !g_mock.shutdown_terminating[0] &&
          !g_mock.shutdown_terminating[1] &&
          !g_mock.shutdown_terminating[2] &&
          !g_mock.shutdown_terminating[3],
          "shutdown(false): process_terminating == false forwarded");
#endif

    // Idempotent second shutdown must do nothing
    mts::shutdown_opt_s9_combat(false);
#ifndef MTS_S9_SUBMODULES_LINKED
    check(g_mock.shutdown_order.size() == 4u, "second shutdown is idempotent no-op");
#endif

    // Re-init and shutdown with process_terminating = true
#ifndef MTS_S9_SUBMODULES_LINKED
    g_mock.reset();
#endif
    r = mts::init_opt_s9_combat(ctx);
    check(r.enabled && r.hooks_ok == 21u, "re-init succeeds");
    mts::shutdown_opt_s9_combat(true);
#ifndef MTS_S9_SUBMODULES_LINKED
    check(g_mock.shutdown_order.size() == 4u &&
          g_mock.shutdown_order[0] == "s9d" &&
          g_mock.shutdown_order[3] == "s9a",
          "shutdown(true): strict reverse order");
    check(g_mock.shutdown_terminating.size() == 4u &&
          g_mock.shutdown_terminating[0] &&
          g_mock.shutdown_terminating[1] &&
          g_mock.shutdown_terminating[2] &&
          g_mock.shutdown_terminating[3],
          "shutdown(true): process_terminating == true forwarded");
#endif

    set_s9_combat_env(nullptr);
}

void test_partial_submodule_failures_and_all_failed() {
    std::printf("[TEST] test_partial_submodule_failures_and_all_failed\n");
#ifndef MTS_S9_SUBMODULES_LINKED
    g_mock.reset();
    g_mock.cfg_s9a.result.hooks_ok = 5;
    g_mock.cfg_s9a.result.hooks_failed = 2;
    std::snprintf(g_mock.cfg_s9a.result.summary, sizeof(g_mock.cfg_s9a.result.summary), "2 sig mismatches");

    g_mock.cfg_s9b.result.installed = false;
    g_mock.cfg_s9b.result.hooks_ok = 0;
    g_mock.cfg_s9b.result.hooks_failed = 4;
    std::snprintf(g_mock.cfg_s9b.result.summary, sizeof(g_mock.cfg_s9b.result.summary), "all 4 failed");

    g_mock.cfg_s9c.result.enabled = false;
    g_mock.cfg_s9c.result.installed = false;
    g_mock.cfg_s9c.result.hooks_ok = 0;
    g_mock.cfg_s9c.result.hooks_failed = 0;
    std::snprintf(g_mock.cfg_s9c.result.summary, sizeof(g_mock.cfg_s9c.result.summary), "disabled");

    g_mock.cfg_s9d.result.hooks_ok = 2;
    g_mock.cfg_s9d.result.hooks_failed = 1;
    std::snprintf(g_mock.cfg_s9d.result.summary, sizeof(g_mock.cfg_s9d.result.summary), "1 inner skip");
#endif

    g_captured_logs.clear();
    set_s9_combat_env(L"1");
    mts::MtContext ctx = make_test_ctx(0x140000000ULL, &mock_log_fn);
    mts::OptModuleResult r = mts::init_opt_s9_combat(ctx);

    check(r.enabled, "partial failure: enabled == true");
    check(!r.installed, "partial failure: installed == false when hooks_failed > 0");
    check(r.hooks_ok == 7u, "partial failure: hooks_ok == 7 (5+0+0+2)");
    check(r.hooks_failed == 7u, "partial failure: hooks_failed == 7 (2+4+0+1)");
    check(std::strcmp(r.summary, "s9a=5/7 s9b=0/4 s9c=0/0 s9d=2/3") == 0,
          "partial failure: exact summary string");

    check(g_captured_logs.size() == 3u, "partial failure: logged 3 submodules with hooks_failed > 0");
    if (g_captured_logs.size() == 3u) {
        check(g_captured_logs[0].find("s9a_phase4_fleet") != std::string::npos &&
              g_captured_logs[0].find("hooks_failed=2") != std::string::npos &&
              g_captured_logs[0].find("2 sig mismatches") != std::string::npos,
              "partial failure: log 0 describes s9a failure");
        check(g_captured_logs[1].find("s9b_weapon_target") != std::string::npos &&
              g_captured_logs[1].find("hooks_failed=4") != std::string::npos,
              "partial failure: log 1 describes s9b failure");
        check(g_captured_logs[2].find("s9d_sys3d_render") != std::string::npos &&
              g_captured_logs[2].find("hooks_failed=1") != std::string::npos,
              "partial failure: log 2 describes s9d failure");
    }

    mts::shutdown_opt_s9_combat(false);

    // All submodules fail (hooks_ok == 0, hooks_failed > 0) and log_fn == nullptr
#ifndef MTS_S9_SUBMODULES_LINKED
    g_mock.reset();
    g_mock.cfg_s9a.result.installed = false;
    g_mock.cfg_s9a.result.hooks_ok = 0;
    g_mock.cfg_s9a.result.hooks_failed = 3;
    g_mock.cfg_s9b.result.installed = false;
    g_mock.cfg_s9b.result.hooks_ok = 0;
    g_mock.cfg_s9b.result.hooks_failed = 2;
    g_mock.cfg_s9c.result.installed = false;
    g_mock.cfg_s9c.result.hooks_ok = 0;
    g_mock.cfg_s9c.result.hooks_failed = 4;
    g_mock.cfg_s9d.result.installed = false;
    g_mock.cfg_s9d.result.hooks_ok = 0;
    g_mock.cfg_s9d.result.hooks_failed = 1;
    g_mock.cfg_s9d.result.name = nullptr; // exercise nullptr name safety in log check too
#endif
    mts::MtContext null_log_ctx = make_test_ctx(0x140000000ULL, nullptr);
    r = mts::init_opt_s9_combat(null_log_ctx);
    check(r.enabled, "all failed: enabled == true");
    check(!r.installed, "all failed: installed == false when hooks_ok == 0");
    check(r.hooks_ok == 0u && r.hooks_failed == 10u, "all failed: counts 0/10");
    check(std::strcmp(r.summary, "s9a=0/3 s9b=0/2 s9c=0/4 s9d=0/1") == 0,
          "all failed: summary");

    mts::shutdown_opt_s9_combat(false);
    set_s9_combat_env(nullptr);
}

void test_midtick_render_delegation() {
    std::printf("[TEST] test_midtick_render_delegation\n");
#ifndef MTS_S9_SUBMODULES_LINKED
    // Case 1: s9_combat disabled -> always returns true without calling s9d
    g_mock.reset();
    g_mock.s9d_midtick_allow.store(false, std::memory_order_relaxed);
    set_s9_combat_env(L"0");
    mts::init_opt_s9_combat(make_test_ctx());
    check(mts::opt_s9_should_allow_midtick_render() == true,
          "midtick: disabled s9_combat returns true");
    check(g_mock.s9d_midtick_calls.load() == 0u,
          "midtick: disabled s9_combat does not call s9d");

    // Case 2: s9_combat enabled, s9d.enabled == false -> returns true without calling s9d
    g_mock.reset();
    g_mock.cfg_s9d.result.enabled = false;
    g_mock.cfg_s9d.result.installed = false;
    g_mock.cfg_s9d.result.hooks_ok = 0;
    g_mock.s9d_midtick_allow.store(false, std::memory_order_relaxed);
    set_s9_combat_env(L"1");
    mts::init_opt_s9_combat(make_test_ctx());
    check(mts::opt_s9_should_allow_midtick_render() == true,
          "midtick: s9d.enabled=false returns true");
    check(g_mock.s9d_midtick_calls.load() == 0u,
          "midtick: s9d.enabled=false does not call s9d");
    mts::shutdown_opt_s9_combat(false);

    // Case 3: s9_combat enabled, s9d.enabled == true (even with hooks_ok == 0) -> delegates
    g_mock.reset();
    g_mock.cfg_s9d.result.enabled = true;
    g_mock.cfg_s9d.result.installed = false;
    g_mock.cfg_s9d.result.hooks_ok = 0;
    mts::init_opt_s9_combat(make_test_ctx());

    g_mock.s9d_midtick_allow.store(false, std::memory_order_relaxed);
    check(mts::opt_s9_should_allow_midtick_render() == false,
          "midtick: delegates false from s9d");
    check(g_mock.s9d_midtick_calls.load() == 1u,
          "midtick: s9d called once (false)");

    g_mock.s9d_midtick_allow.store(true, std::memory_order_relaxed);
    check(mts::opt_s9_should_allow_midtick_render() == true,
          "midtick: delegates true from s9d");
    check(g_mock.s9d_midtick_calls.load() == 2u,
          "midtick: s9d called twice (true)");

    // Case 4: After shutdown, returns true without calling s9d
    g_mock.s9d_midtick_allow.store(false, std::memory_order_relaxed);
    mts::shutdown_opt_s9_combat(false);
    check(mts::opt_s9_should_allow_midtick_render() == true,
          "midtick: after shutdown returns true");
    check(g_mock.s9d_midtick_calls.load() == 2u,
          "midtick: after shutdown does not call s9d");
#endif
    set_s9_combat_env(nullptr);
}

void test_json_serialization_and_safety() {
    std::printf("[TEST] test_json_serialization_and_safety\n");
#ifndef MTS_S9_SUBMODULES_LINKED
    g_mock.reset();
    g_mock.cfg_s9a.result.hooks_ok = 7;
    g_mock.cfg_s9a.result.hooks_failed = 1;
    g_mock.cfg_s9a.json_payload = "{\"enabled\": true, \"hooks_ok\": 7, \"hooks_failed\": 1, \"cache_hits\": 42}";

    g_mock.cfg_s9b.result.hooks_ok = 5;
    g_mock.cfg_s9b.json_payload = "{\"enabled\": true, \"hooks_ok\": 5, \"lut_entries\": 6302}";

    // Exercise empty-output fallback on s9c
    g_mock.cfg_s9c.result.enabled = false;
    g_mock.cfg_s9c.result.installed = false;
    g_mock.cfg_s9c.result.hooks_ok = 0;
    g_mock.cfg_s9c.emit_empty_json = true;

    g_mock.cfg_s9d.result.hooks_ok = 3;
    g_mock.cfg_s9d.json_payload = "{\"enabled\": true, \"hooks_ok\": 3, \"midtick_skips\": 120}";
#endif

    set_s9_combat_env(L"1");
    mts::init_opt_s9_combat(make_test_ctx());

    char buf[2048] = {};
    size_t pos = 0;
    mts::append_opt_s9_combat_json(buf, sizeof(buf), &pos);
    check(pos > 0 && pos < sizeof(buf) && buf[pos] == '\0',
          "json enabled: non-empty, bounded, NUL-terminated");

    JsonValue root;
    check(JsonParser(buf).parse_root(root), "json enabled: strict JSON parse succeeds");
    check(root.kind == JsonValue::Kind::Object, "json enabled: root is object");

    const JsonValue* v_en = root.get("enabled");
    const JsonValue* v_in = root.get("installed");
    const JsonValue* v_ok = root.get("hooks_ok");
    const JsonValue* v_fl = root.get("hooks_failed");
    const JsonValue* v_9a = root.get("s9a");
    const JsonValue* v_9b = root.get("s9b");
    const JsonValue* v_9c = root.get("s9c");
    const JsonValue* v_9d = root.get("s9d");

    check(v_en && v_en->kind == JsonValue::Kind::Bool && v_en->bool_val == true,
          "json enabled: enabled == true");
    check(v_in && v_in->kind == JsonValue::Kind::Bool && v_in->bool_val == false,
          "json enabled (with hooks_failed == 1): installed == false");
    check(v_ok && v_ok->kind == JsonValue::Kind::Number && v_ok->uint_val == 15u,
          "json enabled: hooks_ok == 15");
    check(v_fl && v_fl->kind == JsonValue::Kind::Number && v_fl->uint_val == 1u,
          "json enabled: hooks_failed == 1");

    check(v_9a && v_9a->kind == JsonValue::Kind::Object &&
          v_9a->get("cache_hits") && v_9a->get("cache_hits")->uint_val == 42u,
          "json enabled: s9a nested object preserved");
    check(v_9b && v_9b->kind == JsonValue::Kind::Object &&
          v_9b->get("lut_entries") && v_9b->get("lut_entries")->uint_val == 6302u,
          "json enabled: s9b nested object preserved");
    check(v_9c && v_9c->kind == JsonValue::Kind::Object &&
          v_9c->get("enabled") && v_9c->get("enabled")->kind == JsonValue::Kind::Bool &&
          !v_9c->get("enabled")->bool_val,
          "json enabled: empty s9c callback falls back to {\"enabled\": false}");
    check(v_9d && v_9d->kind == JsonValue::Kind::Object &&
          v_9d->get("midtick_skips") && v_9d->get("midtick_skips")->uint_val == 120u,
          "json enabled: s9d nested object preserved");

    // Buffer edge cases: null pointers, tiny buffers, nonzero initial offset
    mts::append_opt_s9_combat_json(nullptr, 128, &pos);
    mts::append_opt_s9_combat_json(buf, sizeof(buf), nullptr);

    char zero_buf[4] = { 'X', 'X', 'X', 'X' };
    size_t zero_pos = 0;
    mts::append_opt_s9_combat_json(zero_buf, 0, &zero_pos);
    mts::append_opt_s9_combat_json(zero_buf, 1, &zero_pos);
    check(zero_pos == 0u && zero_buf[0] == 'X', "json safety: cap<=1 does not write");

    char small_buf[32] = {};
    size_t small_pos = 0;
    mts::append_opt_s9_combat_json(small_buf, sizeof(small_buf), &small_pos);
    check(small_pos == sizeof(small_buf) - 1u && small_buf[sizeof(small_buf) - 1u] == '\0',
          "json safety: small buffer truncates safely with NUL terminator");

    char prefixed_buf[512] = "{\"prefix\": ";
    size_t pre_pos = std::strlen(prefixed_buf);
    mts::append_opt_s9_combat_json(prefixed_buf, sizeof(prefixed_buf), &pre_pos);
    // Truncated test on small prefixed_buf should still append cleanly into remaining space
    check(pre_pos > 11u && pre_pos < sizeof(prefixed_buf), "json safety: appends at non-zero *pos");

    mts::shutdown_opt_s9_combat(false);
    set_s9_combat_env(nullptr);
}

} // namespace

// ============================================================================
// Mock Submodule Definitions in namespace mts::s9 (Standalone Umbrella Link)
// ============================================================================
#ifndef MTS_S9_SUBMODULES_LINKED

namespace mts::s9 {

OptModuleResult init_s9a_phase4_fleet(const MtContext& ctx) {
    g_mock.init_order.emplace_back("s9a");
    g_mock.seen_exe_bases.push_back(ctx.exe_base);
    return g_mock.cfg_s9a.result;
}

void shutdown_s9a_phase4_fleet(bool process_terminating) {
    g_mock.shutdown_order.emplace_back("s9a");
    g_mock.shutdown_terminating.push_back(process_terminating);
}

void append_s9a_phase4_fleet_json(char* buf, size_t buf_cap, size_t* pos) {
    if (!g_mock.cfg_s9a.emit_empty_json) {
        mts_json_appendf(buf, buf_cap, pos, "%s", g_mock.cfg_s9a.json_payload.c_str());
    }
}

OptModuleResult init_s9b_weapon_target(const MtContext& ctx) {
    g_mock.init_order.emplace_back("s9b");
    g_mock.seen_exe_bases.push_back(ctx.exe_base);
    return g_mock.cfg_s9b.result;
}

void shutdown_s9b_weapon_target(bool process_terminating) {
    g_mock.shutdown_order.emplace_back("s9b");
    g_mock.shutdown_terminating.push_back(process_terminating);
}

void append_s9b_weapon_target_json(char* buf, size_t buf_cap, size_t* pos) {
    if (!g_mock.cfg_s9b.emit_empty_json) {
        mts_json_appendf(buf, buf_cap, pos, "%s", g_mock.cfg_s9b.json_payload.c_str());
    }
}

OptModuleResult init_s9c_ship_dmgmath(const MtContext& ctx) {
    g_mock.init_order.emplace_back("s9c");
    g_mock.seen_exe_bases.push_back(ctx.exe_base);
    return g_mock.cfg_s9c.result;
}

void shutdown_s9c_ship_dmgmath(bool process_terminating) {
    g_mock.shutdown_order.emplace_back("s9c");
    g_mock.shutdown_terminating.push_back(process_terminating);
}

void append_s9c_ship_dmgmath_json(char* buf, size_t buf_cap, size_t* pos) {
    if (!g_mock.cfg_s9c.emit_empty_json) {
        mts_json_appendf(buf, buf_cap, pos, "%s", g_mock.cfg_s9c.json_payload.c_str());
    }
}

OptModuleResult init_s9d_sys3d_render(const MtContext& ctx) {
    g_mock.init_order.emplace_back("s9d");
    g_mock.seen_exe_bases.push_back(ctx.exe_base);
    return g_mock.cfg_s9d.result;
}

void shutdown_s9d_sys3d_render(bool process_terminating) {
    g_mock.shutdown_order.emplace_back("s9d");
    g_mock.shutdown_terminating.push_back(process_terminating);
}

void append_s9d_sys3d_render_json(char* buf, size_t buf_cap, size_t* pos) {
    if (!g_mock.cfg_s9d.emit_empty_json) {
        mts_json_appendf(buf, buf_cap, pos, "%s", g_mock.cfg_s9d.json_payload.c_str());
    }
}

bool s9d_should_allow_midtick_render() noexcept {
    g_mock.s9d_midtick_calls.fetch_add(1u, std::memory_order_relaxed);
    return g_mock.s9d_midtick_allow.load(std::memory_order_relaxed);
}

} // namespace mts::s9

#endif // !MTS_S9_SUBMODULES_LINKED

int main() {
    std::printf("=== Stage 9 Combat Umbrella Dispatcher Self-Test ===\n");

    test_disabled_contract();
    test_ini_and_env_precedence();
    test_enabled_aggregation_and_reverse_shutdown();
    test_partial_submodule_failures_and_all_failed();
    test_midtick_render_delegation();
    test_json_serialization_and_safety();

    std::printf("\nSummary: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}

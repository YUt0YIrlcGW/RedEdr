#pragma once

#include <string>
#include <vector>
#include "json.hpp"

inline std::string TraceTargetsTrim(const std::string& value) {
    size_t begin = 0;
    size_t end = value.size();
    while (begin < end && (value[begin] == ' ' || value[begin] == '\t' || value[begin] == '\r' || value[begin] == '\n')) {
        ++begin;
    }
    while (end > begin && (value[end - 1] == ' ' || value[end - 1] == '\t' || value[end - 1] == '\r' || value[end - 1] == '\n')) {
        --end;
    }
    return value.substr(begin, end - begin);
}

// BUG-REDEDR-TRACE-API-400-01: parse /api/trace/start payload into validated target names.
inline bool ParseTraceTargetsJson(const nlohmann::json& body, std::vector<std::string>& out, std::string& err) {
    out.clear();
    err.clear();
    if (!body.is_object() || !body.contains("trace")) {
        err = "No 'trace' key provided";
        return false;
    }

    const auto& trace = body["trace"];
    if (trace.is_string()) {
        std::string raw = trace.get<std::string>();
        size_t start = 0;
        while (start <= raw.size()) {
            size_t sep = raw.find_first_of(",;", start);
            std::string part = (sep == std::string::npos) ? raw.substr(start) : raw.substr(start, sep - start);
            std::string trimmed = TraceTargetsTrim(part);
            if (!trimmed.empty()) {
                out.push_back(trimmed);
            }
            if (sep == std::string::npos) {
                break;
            }
            start = sep + 1;
        }
        if (out.empty()) {
            err = "trace target list must not be empty";
            return false;
        }
        return true;
    }

    if (!trace.is_array()) {
        err = "trace must be an array of strings or a comma-separated string";
        return false;
    }
    for (const auto& item : trace) {
        if (!item.is_string()) {
            out.clear();
            err = "trace elements must be strings";
            return false;
        }
        std::string trimmed = TraceTargetsTrim(item.get<std::string>());
        if (trimmed.empty()) {
            out.clear();
            err = "trace elements must be non-empty strings";
            return false;
        }
        out.push_back(trimmed);
    }
    if (out.empty()) {
        err = "trace target list must not be empty";
        return false;
    }
    return true;
}

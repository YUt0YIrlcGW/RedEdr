#pragma once

#include <string>
#include <vector>
#include "json.hpp"

// BUG-REDEDR-TRACE-API-400-01: parse /api/trace/start payload into validated target names.
inline bool ParseTraceTargetsJson(const nlohmann::json& body, std::vector<std::string>& out, std::string& err) {
    out.clear();
    err.clear();
    if (!body.is_object() || !body.contains("trace")) {
        err = "No 'trace' key provided";
        return false;
    }
    if (!body["trace"].is_array()) {
        err = "trace should be an array";
        return false;
    }
    for (const auto& item : body["trace"]) {
        if (!item.is_string() || item.get<std::string>().empty()) {
            out.clear();
            err = "trace elements must be non-empty strings";
            return false;
        }
        out.push_back(item.get<std::string>());
    }
    if (out.empty()) {
        err = "trace target list must not be empty";
        return false;
    }
    return true;
}

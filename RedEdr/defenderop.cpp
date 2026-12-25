#include "defenderop.h"

#include <cstdint>
#include <cstdio>

namespace {

std::string Utf16ToUtf8(const wchar_t* text) {
    if (text == nullptr) {
        return "";
    }
    int needed = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) {
        return "";
    }
    std::vector<char> buf(static_cast<size_t>(needed));
    int written = WideCharToMultiByte(CP_UTF8, 0, text, -1, buf.data(), needed, nullptr, nullptr);
    if (written <= 1) {
        return "";
    }
    return std::string(buf.data(), static_cast<size_t>(written - 1));
}

bool ToUint64(const nlohmann::json& j, uint64_t& out) {
    if (j.is_number_unsigned()) {
        out = j.get<uint64_t>();
        return true;
    }
    if (j.is_number_integer()) {
        int64_t v = j.get<int64_t>();
        if (v < 0) return false;
        out = static_cast<uint64_t>(v);
        return true;
    }
    if (j.is_string()) {
        std::string s = j.get<std::string>();
        if (s.empty()) return false;
        for (char c : s) {
            if (c < '0' || c > '9') return false;
        }
        try {
            out = std::stoull(s);
            return true;
        } catch (...) {
            return false;
        }
    }
    return false;
}

nlohmann::json NumericField(const std::vector<EVT_VARIANT>& values, size_t index) {
    if (index >= values.size()) {
        return nlohmann::json();
    }
    nlohmann::json scalar = VariantToJsonScalar(values[index]);
    uint64_t parsed = 0;
    if (ToUint64(scalar, parsed)) {
        return parsed;
    }
    return scalar;
}

nlohmann::json StringField(const std::vector<EVT_VARIANT>& values, size_t index) {
    if (index >= values.size()) {
        return std::string("");
    }
    nlohmann::json scalar = VariantToJsonScalar(values[index]);
    if (scalar.is_string()) {
        return scalar;
    }
    if (scalar.is_null()) {
        return std::string("");
    }
    return scalar;
}

std::string EventLabelForId(uint32_t event_id) {
    switch (event_id) {
    case 1116: return "Threat detected";
    case 1117: return "Remediation action applied";
    case 1118: return "Remediation non-critical error";
    case 1119: return "Remediation critical error";
    default:   return "Defender Operational event";
    }
}

} // namespace

std::vector<std::wstring> GetDefenderRenderXPaths() {
    return {
        L"Event/System/EventID",
        L"Event/System/EventRecordID",
        L"Event/System/TimeCreated/@SystemTime",
        L"Event/EventData/Data[@Name='Threat Name']",
        L"Event/EventData/Data[@Name='Threat ID']",
        L"Event/EventData/Data[@Name='Severity ID']",
        L"Event/EventData/Data[@Name='Severity Name']",
        L"Event/EventData/Data[@Name='Category ID']",
        L"Event/EventData/Data[@Name='Category Name']",
        L"Event/EventData/Data[@Name='Detection ID']",
        L"Event/EventData/Data[@Name='Source ID']",
        L"Event/EventData/Data[@Name='Source Name']",
        L"Event/EventData/Data[@Name='Process Name']",
        L"Event/EventData/Data[@Name='Path']",
        L"Event/EventData/Data[@Name='Action ID']",
        L"Event/EventData/Data[@Name='Action Name']",
        L"Event/EventData/Data[@Name='Status Code']",
        L"Event/EventData/Data[@Name='State']",
        L"Event/EventData/Data[@Name='Error Code']",
        L"Event/EventData/Data[@Name='Error Description']"
    };
}

nlohmann::json VariantToJsonScalar(const EVT_VARIANT& value) {
    if ((value.Type & 0x80) != 0) {
        return nlohmann::json();
    }
    switch (value.Type & 0x7f) {
    case EvtVarTypeNull:
        return nlohmann::json();
    case EvtVarTypeString:
        return Utf16ToUtf8(value.StringVal);
    case EvtVarTypeAnsiString:
        return value.AnsiStringVal ? std::string(value.AnsiStringVal) : std::string("");
    case EvtVarTypeByte:
        return static_cast<uint32_t>(value.ByteVal);
    case EvtVarTypeUInt16:
        return static_cast<uint32_t>(value.UInt16Val);
    case EvtVarTypeUInt32:
        return static_cast<uint32_t>(value.UInt32Val);
    case EvtVarTypeUInt64:
        return static_cast<uint64_t>(value.UInt64Val);
    case EvtVarTypeInt16:
        return static_cast<int32_t>(value.Int16Val);
    case EvtVarTypeInt32:
        return static_cast<int32_t>(value.Int32Val);
    case EvtVarTypeInt64:
        return static_cast<int64_t>(value.Int64Val);
    case EvtVarTypeBoolean:
        return value.BooleanVal != 0;
    case EvtVarTypeFileTime:
        return static_cast<uint64_t>(value.FileTimeVal.QuadPart);
    case EvtVarTypeHexInt32: {
        char buf[16];
        std::snprintf(buf, sizeof(buf), "0x%08lX", static_cast<unsigned long>(value.UInt32Val));
        return std::string(buf);
    }
    case EvtVarTypeHexInt64: {
        char buf[24];
        std::snprintf(buf, sizeof(buf), "0x%016llX", static_cast<unsigned long long>(value.UInt64Val));
        return std::string(buf);
    }
    default:
        return nlohmann::json();
    }
}

nlohmann::json MapDefenderVariantsToFields(const std::vector<EVT_VARIANT>& values) {
    nlohmann::json f;
    uint64_t tmp = 0;
    if (kDefEventId < values.size() && ToUint64(VariantToJsonScalar(values[kDefEventId]), tmp)) f["event_id"] = tmp;
    else f["event_id"] = static_cast<uint64_t>(0);
    if (kDefRecordId < values.size() && ToUint64(VariantToJsonScalar(values[kDefRecordId]), tmp)) f["record_id"] = tmp;
    else f["record_id"] = static_cast<uint64_t>(0);
    if (kDefEventTime < values.size() && ToUint64(VariantToJsonScalar(values[kDefEventTime]), tmp)) f["event_time"] = tmp;
    else f["event_time"] = static_cast<uint64_t>(0);

    f["threat_name"] = StringField(values, kDefThreatName);
    f["threat_id"] = NumericField(values, kDefThreatId);
    f["severity_id"] = NumericField(values, kDefSeverityId);
    f["severity_name"] = StringField(values, kDefSeverityName);
    f["category_id"] = NumericField(values, kDefCategoryId);
    f["category_name"] = StringField(values, kDefCategoryName);
    f["detection_id"] = StringField(values, kDefDetectionId);
    f["source_id"] = NumericField(values, kDefSourceId);
    f["source_name"] = StringField(values, kDefSourceName);
    f["process_name"] = StringField(values, kDefProcessName);
    f["path"] = StringField(values, kDefPath);
    f["action_id"] = NumericField(values, kDefActionId);
    f["action_name"] = StringField(values, kDefActionName);
    f["status_code"] = NumericField(values, kDefStatusCode);
    f["state"] = NumericField(values, kDefState);
    f["error_code"] = values.size() > kDefErrorCode ? VariantToJsonScalar(values[kDefErrorCode]) : nlohmann::json();
    f["error_description"] = StringField(values, kDefErrorDescription);
    return f;
}

nlohmann::json BuildDefenderOperationalRecord(const nlohmann::json& fields) {
    uint64_t rawEventId = 0;
    if (fields.contains("event_id")) {
        ToUint64(fields["event_id"], rawEventId);
    }
    uint32_t eventId = static_cast<uint32_t>(rawEventId);

    nlohmann::json j;
    j["type"] = "edr_event";
    j["source"] = "defender_operational";
    j["channel"] = "Microsoft-Windows-Windows Defender/Operational";
    j["event_id"] = eventId;
    j["event"] = EventLabelForId(eventId);

    static const char* const kKeys[] = {
        "record_id", "event_time", "threat_name", "threat_id", "severity_id", "severity_name",
        "category_id", "category_name", "detection_id", "source_id", "source_name", "process_name",
        "path", "action_id", "action_name", "status_code", "state", "error_code", "error_description"
    };
    for (const char* key : kKeys) {
        if (fields.contains(key)) {
            j[key] = fields[key];
        }
    }
    return j;
}

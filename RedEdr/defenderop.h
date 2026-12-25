#pragma once

#include <windows.h>
#include <winevt.h>
#include <string>
#include <vector>
#include "json.hpp"

// Indices of XPath queries used with EvtCreateRenderContext(EvtRenderContextValues).
enum DefenderFieldIndex {
    kDefEventId = 0,
    kDefRecordId,
    kDefEventTime,
    kDefThreatName,
    kDefThreatId,
    kDefSeverityId,
    kDefSeverityName,
    kDefCategoryId,
    kDefCategoryName,
    kDefDetectionId,
    kDefSourceId,
    kDefSourceName,
    kDefProcessName,
    kDefPath,
    kDefActionId,
    kDefActionName,
    kDefStatusCode,
    kDefState,
    kDefErrorCode,
    kDefErrorDescription,
    kDefFieldCount
};

std::vector<std::wstring> GetDefenderRenderXPaths();
nlohmann::json VariantToJsonScalar(const EVT_VARIANT& value);
nlohmann::json MapDefenderVariantsToFields(const std::vector<EVT_VARIANT>& values);
nlohmann::json BuildDefenderOperationalRecord(const nlohmann::json& fields);

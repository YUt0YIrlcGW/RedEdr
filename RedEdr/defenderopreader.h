#pragma once

#include <windows.h>
#include <vector>
#include "json.hpp"

BOOL DefenderOpReaderInit(std::vector<HANDLE>& threads);
void DefenderOpReaderShutdown();
nlohmann::json GetDefenderOpStatus();

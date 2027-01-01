#pragma once

#include <string>

namespace monitor {

bool IsValidAgentToken(const std::string& token);

// Resolves the shared agent token from SENTINEL_AGENT_TOKEN, falling back to
// the DPAPI-protected configuration file written by the native launcher.
std::string ResolveAgentToken();

// Convenience wrappers that cache the resolved token.
bool HasAgentToken();
std::string GetAgentToken();

}  // namespace monitor

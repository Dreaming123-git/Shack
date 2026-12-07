// Passphrase input: hidden console read or --password-stdin.
// The passphrase never comes from argv.
#ifndef SHACK_PROMPT_H
#define SHACK_PROMPT_H

#include <string>

namespace shack {

// Read one line from stdin without console echo. Trailing CR/LF and a
// leading UTF-8 BOM (some shells prepend one) are stripped.
bool ReadHiddenLine(const char* promptText, std::string& out);

// Read one line from stdin (pipe mode). Trailing CR/LF and a leading UTF-8
// BOM are stripped, so a piped passphrase matches a file-redirected one.
bool ReadStdinLine(std::string& out);

// Best-effort wipe of a passphrase string's buffer.
void Wipe(std::string& s);

}  // namespace shack

#endif  // SHACK_PROMPT_H

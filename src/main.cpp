#include <windows.h>
#include <tlhelp32.h>
#include <sddl.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include "json.h"

#if HAVE_CAPSTONE
#include <capstone/capstone.h>
#endif

struct ProcessInfo {
  DWORD pid = 0;
  std::wstring name;
};

struct ModuleInfo {
  std::wstring name;
  std::wstring path;
  uint64_t base = 0;
  uint64_t size = 0;
};

struct HelperClient {
  HANDLE pipe = INVALID_HANDLE_VALUE;
  bool connected = false;
  std::string read_buffer;
};

struct PatternByteMask {
  uint8_t value = 0;
  uint8_t mask = 0;
};

struct ServerState {
  HANDLE process = nullptr;
  DWORD pid = 0;
  std::wstring process_name;
  bool is_x64 = true;
  std::vector<ModuleInfo> modules;
  bool use_helper = false;
  HelperClient helper;
};

static bool parse_uint64(const std::string& input, uint64_t& out);
static bool helper_list_modules(HelperClient& helper, std::vector<ModuleInfo>& modules,
                                std::string& error);

static std::string to_utf8(const std::wstring& input) {
  if (input.empty()) return {};
  int len = WideCharToMultiByte(CP_UTF8, 0, input.c_str(),
                                static_cast<int>(input.size()), nullptr, 0, nullptr, nullptr);
  std::string out(len, 0);
  WideCharToMultiByte(CP_UTF8, 0, input.c_str(), static_cast<int>(input.size()),
                      out.data(), len, nullptr, nullptr);
  return out;
}

static std::wstring to_wide(const std::string& input) {
  if (input.empty()) return {};
  int len = MultiByteToWideChar(CP_UTF8, 0, input.c_str(),
                                static_cast<int>(input.size()), nullptr, 0);
  std::wstring out(len, 0);
  MultiByteToWideChar(CP_UTF8, 0, input.c_str(), static_cast<int>(input.size()),
                      out.data(), len);
  return out;
}

static std::wstring to_lower(const std::wstring& input) {
  std::wstring out = input;
  std::transform(out.begin(), out.end(), out.begin(), [](wchar_t c) { return std::towlower(c); });
  return out;
}

static std::wstring get_exe_path() {
  std::wstring path;
  path.resize(MAX_PATH);
  DWORD size = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
  if (size == 0) return L"";
  path.resize(size);
  return path;
}

static std::wstring get_pipe_name() {
  HANDLE token = nullptr;
  std::wstring name = L"\\\\.\\pipe\\mcp_runtime_asm_helper";
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::vector<uint8_t> buffer(size);
    if (GetTokenInformation(token, TokenUser, buffer.data(), size, &size)) {
      auto* user = reinterpret_cast<TOKEN_USER*>(buffer.data());
      LPWSTR sid_string = nullptr;
      if (ConvertSidToStringSidW(user->User.Sid, &sid_string)) {
        name = L"\\\\.\\pipe\\mcp_runtime_asm_helper_";
        name += sid_string;
        LocalFree(sid_string);
      }
    }
    CloseHandle(token);
  }
  return name;
}

static std::vector<ProcessInfo> list_processes() {
  std::vector<ProcessInfo> result;
  HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snapshot == INVALID_HANDLE_VALUE) return result;

  PROCESSENTRY32W entry{};
  entry.dwSize = sizeof(entry);
  if (Process32FirstW(snapshot, &entry)) {
    do {
      result.push_back(ProcessInfo{entry.th32ProcessID, entry.szExeFile});
    } while (Process32NextW(snapshot, &entry));
  }
  CloseHandle(snapshot);
  return result;
}

static std::optional<ProcessInfo> find_process_by_name(const std::wstring& name) {
  auto target = to_lower(name);
  for (const auto& info : list_processes()) {
    if (to_lower(info.name) == target) {
      return info;
    }
  }
  return std::nullopt;
}

static bool refresh_modules(ServerState& state, std::string& error) {
  state.modules.clear();
  if (state.use_helper) {
    return helper_list_modules(state.helper, state.modules, error);
  }
  if (!state.process || !state.pid) {
    error = "Not attached to a process";
    return false;
  }

  HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, state.pid);
  if (snapshot == INVALID_HANDLE_VALUE) {
    error = "CreateToolhelp32Snapshot failed";
    return false;
  }

  MODULEENTRY32W entry{};
  entry.dwSize = sizeof(entry);
  if (Module32FirstW(snapshot, &entry)) {
    do {
      ModuleInfo info;
      info.name = entry.szModule;
      info.path = entry.szExePath;
      info.base = reinterpret_cast<uint64_t>(entry.modBaseAddr);
      info.size = static_cast<uint64_t>(entry.modBaseSize);
      state.modules.push_back(std::move(info));
    } while (Module32NextW(snapshot, &entry));
  }

  CloseHandle(snapshot);
  return true;
}

static std::string format_address(uint64_t addr, const ServerState& state) {
  for (const auto& mod : state.modules) {
    if (addr >= mod.base && addr < mod.base + mod.size) {
      std::ostringstream oss;
      oss << to_utf8(mod.name) << "+0x" << std::hex << std::uppercase << (addr - mod.base);
      return oss.str();
    }
  }
  std::ostringstream oss;
  oss << "0x" << std::hex << std::uppercase << addr;
  return oss.str();
}

static bool format_module_address(uint64_t addr, const ServerState& state, std::string& out) {
  for (const auto& mod : state.modules) {
    if (addr >= mod.base && addr < mod.base + mod.size) {
      out = format_address(addr, state);
      return true;
    }
  }
  return false;
}

static std::string replace_module_targets(const std::string& op_str, const ServerState& state) {
  std::string out;
  out.reserve(op_str.size());
  size_t i = 0;
  while (i < op_str.size()) {
    if (i + 2 < op_str.size() && op_str[i] == '0' && (op_str[i + 1] == 'x' || op_str[i + 1] == 'X')) {
      size_t start = i;
      size_t j = i + 2;
      while (j < op_str.size()) {
        char c = op_str[j];
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
          j++;
        } else {
          break;
        }
      }
      std::string token = op_str.substr(start, j - start);
      uint64_t value = 0;
      if (parse_uint64(token, value)) {
        std::string formatted;
        if (format_module_address(value, state, formatted)) {
          out += formatted;
        } else {
          out += token;
        }
      } else {
        out += token;
      }
      i = j;
    } else {
      out.push_back(op_str[i]);
      i++;
    }
  }
  return out;
}

static bool parse_uint64(const std::string& input, uint64_t& out) {
  std::string s = input;
  s.erase(0, s.find_first_not_of(" \t\r\n"));
  s.erase(s.find_last_not_of(" \t\r\n") + 1);
  int base = 10;
  if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
    base = 16;
    s = s.substr(2);
  }
  if (s.empty()) return false;
  char* endptr = nullptr;
  out = std::strtoull(s.c_str(), &endptr, base);
  return endptr && *endptr == '\0';
}

static bool parse_address(const mcpjson::Value& value, const ServerState& state,
                          uint64_t& out, std::string& error) {
  if (value.is_number()) {
    if (value.number_value < 0) {
      error = "Address must be non-negative";
      return false;
    }
    out = static_cast<uint64_t>(value.number_value);
    return true;
  }
  if (!value.is_string()) {
    error = "Address must be a string or number";
    return false;
  }

  std::string expr = value.string_value;
  auto plus = expr.find('+');
  if (plus == std::string::npos) {
    if (!parse_uint64(expr, out)) {
      error = "Invalid address format";
      return false;
    }
    return true;
  }

  std::string module_name = expr.substr(0, plus);
  std::string offset_str = expr.substr(plus + 1);
  module_name.erase(0, module_name.find_first_not_of(" \t\r\n"));
  module_name.erase(module_name.find_last_not_of(" \t\r\n") + 1);

  uint64_t offset = 0;
  if (!parse_uint64(offset_str, offset)) {
    error = "Invalid offset in address expression";
    return false;
  }

  std::wstring module_w = to_wide(module_name);
  auto target = to_lower(module_w);
  for (const auto& mod : state.modules) {
    if (to_lower(mod.name) == target) {
      out = mod.base + offset;
      return true;
    }
  }

  error = "Module not found in address expression";
  return false;
}

static bool helper_list_modules(HelperClient& helper, std::vector<ModuleInfo>& modules,
                                std::string& error);
static bool helper_read(HelperClient& helper, uint64_t addr, size_t size,
                        std::vector<uint8_t>& out, std::string& error);
static bool helper_query_region_info(HelperClient& helper, uint64_t addr,
                                     mcpjson::Value& info, std::string& error);
static bool helper_search(HelperClient& helper, const std::string& pattern,
                          std::optional<uint64_t> start, std::optional<uint64_t> end,
                          size_t max_results, size_t alignment,
                          std::vector<uint64_t>& hits, bool& truncated, std::string& error);
static bool helper_attach(HelperClient& helper, const ProcessInfo& target, ServerState& state,
                          std::string& error);
static bool helper_detach(HelperClient& helper, std::string& error);

static bool read_memory(ServerState& state, uint64_t addr, size_t size, std::vector<uint8_t>& out,
                        std::string& error) {
  if (state.use_helper) {
    return helper_read(state.helper, addr, size, out, error);
  }
  if (!state.process) {
    error = "Not attached to a process";
    return false;
  }
  out.resize(size);
  SIZE_T bytesRead = 0;
  if (!ReadProcessMemory(state.process, reinterpret_cast<LPCVOID>(addr), out.data(),
                         size, &bytesRead)) {
    error = "ReadProcessMemory failed";
    return false;
  }
  out.resize(bytesRead);
  return true;
}

static std::string hexdump_buffer(uint64_t base, const std::vector<uint8_t>& data) {
  std::ostringstream oss;
  const size_t width = 16;
  for (size_t i = 0; i < data.size(); i += width) {
    oss << std::hex << std::uppercase << std::setw(16) << std::setfill('0') << (base + i) << "  ";
    for (size_t j = 0; j < width; j++) {
      if (i + j < data.size()) {
        oss << std::setw(2) << static_cast<int>(data[i + j]) << ' ';
      } else {
        oss << "   ";
      }
    }
    oss << " ";
    for (size_t j = 0; j < width && i + j < data.size(); j++) {
      unsigned char c = data[i + j];
      oss << (std::isprint(c) ? static_cast<char>(c) : '.');
    }
    oss << "\n";
  }
  return oss.str();
}

static std::string protection_to_string(DWORD protect) {
  if (protect == 0) return "NONE";
  std::ostringstream oss;
  auto append = [&](const std::string& s) {
    if (oss.tellp() > 0) oss << "|";
    oss << s;
  };
  if (protect & PAGE_NOACCESS) append("NOACCESS");
  if (protect & PAGE_READONLY) append("READONLY");
  if (protect & PAGE_READWRITE) append("READWRITE");
  if (protect & PAGE_WRITECOPY) append("WRITECOPY");
  if (protect & PAGE_EXECUTE) append("EXECUTE");
  if (protect & PAGE_EXECUTE_READ) append("EXECUTE_READ");
  if (protect & PAGE_EXECUTE_READWRITE) append("EXECUTE_READWRITE");
  if (protect & PAGE_EXECUTE_WRITECOPY) append("EXECUTE_WRITECOPY");
  if (protect & PAGE_GUARD) append("GUARD");
  if (protect & PAGE_NOCACHE) append("NOCACHE");
  if (protect & PAGE_WRITECOMBINE) append("WRITECOMBINE");
  return oss.str();
}

static std::string bytes_to_hex(const std::vector<uint8_t>& data) {
  std::ostringstream oss;
  for (auto b : data) {
    oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
  }
  return oss.str();
}

static bool hex_to_bytes(const std::string& hex, std::vector<uint8_t>& out) {
  if (hex.size() % 2 != 0) return false;
  out.clear();
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i < hex.size(); i += 2) {
    char h1 = hex[i];
    char h2 = hex[i + 1];
    auto hexval = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return -1;
    };
    int v1 = hexval(h1);
    int v2 = hexval(h2);
    if (v1 < 0 || v2 < 0) return false;
    out.push_back(static_cast<uint8_t>((v1 << 4) | v2));
  }
  return true;
}

static bool parse_pattern_nibble(char c, bool& is_wildcard, uint8_t& value) {
  if (c == '?') {
    is_wildcard = true;
    value = 0;
    return true;
  }
  if (c >= '0' && c <= '9') {
    is_wildcard = false;
    value = static_cast<uint8_t>(c - '0');
    return true;
  }
  if (c >= 'a' && c <= 'f') {
    is_wildcard = false;
    value = static_cast<uint8_t>(c - 'a' + 10);
    return true;
  }
  if (c >= 'A' && c <= 'F') {
    is_wildcard = false;
    value = static_cast<uint8_t>(c - 'A' + 10);
    return true;
  }
  return false;
}

static bool parse_aob_pattern(const std::string& input, std::vector<PatternByteMask>& out,
                              std::string& error) {
  std::string compact;
  compact.reserve(input.size());
  for (char c : input) {
    unsigned char uc = static_cast<unsigned char>(c);
    if (std::isspace(uc) || c == ',') {
      continue;
    }
    if (c == '?' || std::isxdigit(uc)) {
      compact.push_back(c);
      continue;
    }
    error = "Pattern contains invalid characters";
    return false;
  }
  if (compact.empty()) {
    error = "Pattern is empty";
    return false;
  }
  if (compact.size() % 2 != 0) {
    error = "Pattern must contain full bytes";
    return false;
  }

  out.clear();
  out.reserve(compact.size() / 2);
  for (size_t i = 0; i < compact.size(); i += 2) {
    bool high_wild = false;
    bool low_wild = false;
    uint8_t high = 0;
    uint8_t low = 0;
    if (!parse_pattern_nibble(compact[i], high_wild, high) ||
        !parse_pattern_nibble(compact[i + 1], low_wild, low)) {
      error = "Pattern contains invalid hex nibble";
      return false;
    }

    PatternByteMask byte;
    if (high_wild && low_wild) {
      byte.value = 0;
      byte.mask = 0;
    } else if (high_wild) {
      byte.value = low;
      byte.mask = 0x0F;
    } else if (low_wild) {
      byte.value = static_cast<uint8_t>(high << 4);
      byte.mask = 0xF0;
    } else {
      byte.value = static_cast<uint8_t>((high << 4) | low);
      byte.mask = 0xFF;
    }
    out.push_back(byte);
  }
  return true;
}

static bool match_pattern(const std::vector<uint8_t>& data, size_t offset,
                          const std::vector<PatternByteMask>& pattern) {
  if (offset + pattern.size() > data.size()) return false;
  for (size_t i = 0; i < pattern.size(); ++i) {
    if ((data[offset + i] & pattern[i].mask) != pattern[i].value) {
      return false;
    }
  }
  return true;
}

static bool is_region_readable(const MEMORY_BASIC_INFORMATION& mbi) {
  if (mbi.State != MEM_COMMIT) return false;
  if (mbi.Protect & PAGE_GUARD) return false;
  if (mbi.Protect & PAGE_NOACCESS) return false;
  return true;
}

static void get_default_scan_bounds(uint64_t& start, uint64_t& end_exclusive) {
  SYSTEM_INFO si{};
  GetSystemInfo(&si);
  start = reinterpret_cast<uint64_t>(si.lpMinimumApplicationAddress);
  uint64_t max_inclusive = reinterpret_cast<uint64_t>(si.lpMaximumApplicationAddress);
  if (max_inclusive == std::numeric_limits<uint64_t>::max()) {
    end_exclusive = max_inclusive;
  } else {
    end_exclusive = max_inclusive + 1;
  }
}

static bool scan_region_pattern(HANDLE process, uint64_t start, uint64_t end_exclusive,
                                const std::vector<PatternByteMask>& pattern,
                                size_t max_results, size_t alignment,
                                std::vector<uint64_t>& hits) {
  if (start >= end_exclusive) return true;
  if (pattern.empty()) return true;

  constexpr size_t kChunkSize = 1 << 20;
  const size_t tail_keep = pattern.size() > 1 ? (pattern.size() - 1) : 0;
  std::vector<uint8_t> tail;
  std::vector<uint8_t> chunk;

  uint64_t cursor = start;
  uint64_t min_emit_addr = start;
  while (cursor < end_exclusive) {
    uint64_t remain64 = end_exclusive - cursor;
    size_t to_read = static_cast<size_t>(std::min<uint64_t>(remain64, kChunkSize));
    if (to_read == 0) break;

    chunk.resize(to_read);
    SIZE_T bytes_read = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(cursor), chunk.data(), to_read, &bytes_read) ||
        bytes_read == 0) {
      uint64_t step = std::min<uint64_t>(remain64, 0x1000);
      if (step == 0) break;
      cursor += step;
      tail.clear();
      if (cursor > min_emit_addr) {
        min_emit_addr = cursor;
      }
      continue;
    }

    chunk.resize(bytes_read);
    std::vector<uint8_t> combined;
    combined.reserve(tail.size() + chunk.size());
    combined.insert(combined.end(), tail.begin(), tail.end());
    combined.insert(combined.end(), chunk.begin(), chunk.end());

    uint64_t combined_base = cursor - static_cast<uint64_t>(tail.size());
    if (combined.size() >= pattern.size()) {
      size_t max_off = combined.size() - pattern.size();
      for (size_t off = 0; off <= max_off; ++off) {
        uint64_t hit_addr = combined_base + off;
        if (hit_addr < min_emit_addr) continue;
        if (alignment > 1 && (hit_addr % alignment) != 0) continue;
        if (!match_pattern(combined, off, pattern)) continue;
        hits.push_back(hit_addr);
        if (hits.size() >= max_results) {
          return true;
        }
      }
      uint64_t combined_end = cursor + static_cast<uint64_t>(chunk.size());
      uint64_t latest_complete = combined_end - static_cast<uint64_t>(pattern.size());
      if (latest_complete != std::numeric_limits<uint64_t>::max()) {
        uint64_t next_min = latest_complete + 1;
        if (next_min > min_emit_addr) {
          min_emit_addr = next_min;
        }
      }
    }

    if (tail_keep == 0) {
      tail.clear();
    } else {
      size_t keep = std::min(tail_keep, combined.size());
      tail.assign(combined.end() - keep, combined.end());
    }

    cursor += static_cast<uint64_t>(chunk.size());
  }

  return true;
}

static bool scan_process_pattern(HANDLE process, std::optional<uint64_t> start,
                                 std::optional<uint64_t> end_exclusive,
                                 const std::vector<PatternByteMask>& pattern,
                                 size_t max_results, size_t alignment,
                                 std::vector<uint64_t>& hits, std::string& error) {
  if (!process) {
    error = "Not attached to a process";
    return false;
  }
  if (pattern.empty()) {
    error = "Pattern is empty";
    return false;
  }
  if (max_results == 0) {
    error = "max_results must be >= 1";
    return false;
  }
  if (alignment == 0) {
    error = "alignment must be >= 1";
    return false;
  }

  uint64_t scan_start = 0;
  uint64_t scan_end = 0;
  get_default_scan_bounds(scan_start, scan_end);
  if (start.has_value()) scan_start = *start;
  if (end_exclusive.has_value()) scan_end = *end_exclusive;
  if (scan_start >= scan_end) {
    error = "Invalid scan range";
    return false;
  }

  hits.clear();
  uint64_t cursor = scan_start;
  while (cursor < scan_end) {
    MEMORY_BASIC_INFORMATION mbi{};
    SIZE_T queried = VirtualQueryEx(process, reinterpret_cast<LPCVOID>(cursor), &mbi, sizeof(mbi));
    if (queried == 0) {
      uint64_t remain = scan_end - cursor;
      uint64_t step = std::min<uint64_t>(remain, 0x1000);
      if (step == 0) break;
      cursor += step;
      continue;
    }

    uint64_t region_base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
    uint64_t region_size = static_cast<uint64_t>(mbi.RegionSize);
    uint64_t region_end = std::numeric_limits<uint64_t>::max();
    if (region_size <= std::numeric_limits<uint64_t>::max() - region_base) {
      region_end = region_base + region_size;
    }

    uint64_t next = region_end;
    if (next <= cursor) {
      uint64_t remain = scan_end - cursor;
      uint64_t step = std::min<uint64_t>(remain, 0x1000);
      if (step == 0) break;
      cursor += step;
      continue;
    }

    uint64_t region_scan_start = std::max<uint64_t>(scan_start, region_base);
    uint64_t region_scan_end = std::min<uint64_t>(scan_end, region_end);
    if (region_scan_start < region_scan_end && is_region_readable(mbi)) {
      if (!scan_region_pattern(process, region_scan_start, region_scan_end, pattern,
                               max_results, alignment, hits)) {
        error = "Memory scanning failed";
        return false;
      }
      if (hits.size() >= max_results) {
        return true;
      }
    }

    cursor = next;
  }

  return true;
}

static bool parse_scan_common_args(const mcpjson::Value& req,
                                   std::string& pattern,
                                   std::optional<uint64_t>& start,
                                   std::optional<uint64_t>& end_exclusive,
                                   size_t& max_results,
                                   size_t& alignment,
                                   std::string& error) {
  const auto* pattern_val = req.get("pattern");
  if (!pattern_val || !pattern_val->is_string()) {
    error = "Missing pattern";
    return false;
  }
  pattern = pattern_val->string_value;

  const auto* start_val = req.get("start");
  if (start_val && start_val->is_string()) {
    uint64_t parsed = 0;
    if (!parse_uint64(start_val->string_value, parsed)) {
      error = "Invalid start";
      return false;
    }
    start = parsed;
  }

  const auto* end_val = req.get("end");
  if (end_val && end_val->is_string()) {
    uint64_t parsed = 0;
    if (!parse_uint64(end_val->string_value, parsed)) {
      error = "Invalid end";
      return false;
    }
    end_exclusive = parsed;
  }

  max_results = 100;
  const auto* max_val = req.get("max_results");
  if (max_val && max_val->is_number()) {
    if (max_val->number_value < 1) {
      error = "max_results must be >= 1";
      return false;
    }
    max_results = static_cast<size_t>(max_val->number_value);
  }

  alignment = 1;
  const auto* alignment_val = req.get("alignment");
  if (alignment_val && alignment_val->is_number()) {
    if (alignment_val->number_value < 1) {
      error = "alignment must be >= 1";
      return false;
    }
    alignment = static_cast<size_t>(alignment_val->number_value);
  }

  return true;
}

static bool read_line_from_pipe(HANDLE pipe, std::string& buffer, std::string& line) {
  line.clear();
  for (;;) {
    auto pos = buffer.find('\n');
    if (pos != std::string::npos) {
      line = buffer.substr(0, pos);
      buffer.erase(0, pos + 1);
      if (!line.empty() && line.back() == '\r') {
        line.pop_back();
      }
      return true;
    }

    char temp[4096];
    DWORD bytesRead = 0;
    if (!ReadFile(pipe, temp, sizeof(temp), &bytesRead, nullptr) || bytesRead == 0) {
      return false;
    }
    buffer.append(temp, temp + bytesRead);
  }
}

static bool helper_send_request(HelperClient& helper, const mcpjson::Value& request,
                                mcpjson::Value& response, std::string& error) {
  std::string payload = mcpjson::dump(request);
  payload.push_back('\n');
  DWORD bytesWritten = 0;
  if (!WriteFile(helper.pipe, payload.data(), static_cast<DWORD>(payload.size()), &bytesWritten, nullptr)) {
    error = "Failed to write to helper";
    return false;
  }

  std::string line;
  if (!read_line_from_pipe(helper.pipe, helper.read_buffer, line)) {
    error = "Failed to read from helper";
    return false;
  }

  std::string parse_error;
  if (!mcpjson::parse(line, response, parse_error) || !response.is_object()) {
    error = "Invalid helper response";
    return false;
  }
  return true;
}

static bool helper_connect(HelperClient& helper, const std::wstring& exe_path, std::string& error) {
  if (helper.connected && helper.pipe != INVALID_HANDLE_VALUE) {
    return true;
  }

  std::wstring pipe_name = get_pipe_name();
  HANDLE pipe = CreateFileW(pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
  if (pipe == INVALID_HANDLE_VALUE) {
    std::wstring params = L"--helper";
    HINSTANCE res = ShellExecuteW(nullptr, L"runas", exe_path.c_str(), params.c_str(), nullptr, SW_HIDE);
    if (reinterpret_cast<intptr_t>(res) <= 32) {
      error = "Failed to start helper (UAC denied?)";
      return false;
    }

    for (int i = 0; i < 80; i++) {
      if (WaitNamedPipeW(pipe_name.c_str(), 200)) {
        pipe = CreateFileW(pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) {
          break;
        }
      }
      Sleep(100);
    }
  }

  if (pipe == INVALID_HANDLE_VALUE) {
    error = "Unable to connect to helper. Approve the UAC prompt or run \"mcp_runtime_asm.exe --helper\" as admin.";
    return false;
  }

  helper.pipe = pipe;
  helper.connected = true;
  helper.read_buffer.clear();
  return true;
}

static bool helper_attach(HelperClient& helper, const ProcessInfo& target, ServerState& state,
                          std::string& error) {
  if (!helper_connect(helper, get_exe_path(), error)) {
    return false;
  }

  mcpjson::Value req = mcpjson::Value::object({
      {"cmd", mcpjson::Value::string("attach")},
      {"pid", mcpjson::Value::number(target.pid)},
  });
  mcpjson::Value resp;
  if (!helper_send_request(helper, req, resp, error)) {
    return false;
  }
  const auto* ok_val = resp.get("ok");
  if (!ok_val || !ok_val->is_bool() || !ok_val->bool_value) {
    const auto* err_val = resp.get("error");
    error = err_val && err_val->is_string() ? err_val->string_value : "Helper attach failed";
    return false;
  }

  const auto* arch = resp.get("arch");
  state.is_x64 = !arch || !arch->is_string() || arch->string_value == "x64";
  state.pid = target.pid;
  state.process_name = target.name;
  state.process = nullptr;
  state.use_helper = true;
  return true;
}

static bool helper_list_modules(HelperClient& helper, std::vector<ModuleInfo>& modules,
                                std::string& error) {
  if (!helper.connected) {
    if (!helper_connect(helper, get_exe_path(), error)) {
      return false;
    }
  }
  mcpjson::Value req = mcpjson::Value::object({
      {"cmd", mcpjson::Value::string("list_modules")},
  });
  mcpjson::Value resp;
  if (!helper_send_request(helper, req, resp, error)) {
    return false;
  }
  const auto* ok_val = resp.get("ok");
  if (!ok_val || !ok_val->is_bool() || !ok_val->bool_value) {
    const auto* err_val = resp.get("error");
    error = err_val && err_val->is_string() ? err_val->string_value : "Helper list_modules failed";
    return false;
  }
  const auto* mods_val = resp.get("modules");
  if (!mods_val || !mods_val->is_array()) {
    error = "Helper list_modules response invalid";
    return false;
  }
  modules.clear();
  for (const auto& item : mods_val->array_value) {
    if (!item.is_object()) continue;
    const auto* name_val = item.get("name");
    const auto* path_val = item.get("path");
    const auto* base_val = item.get("base");
    const auto* size_val = item.get("size");
    if (!name_val || !name_val->is_string() || !base_val || !base_val->is_string() ||
        !size_val || !size_val->is_string()) {
      continue;
    }
    uint64_t base = 0;
    uint64_t size = 0;
    if (!parse_uint64(base_val->string_value, base) || !parse_uint64(size_val->string_value, size)) {
      continue;
    }
    ModuleInfo info;
    info.name = to_wide(name_val->string_value);
    info.path = path_val && path_val->is_string() ? to_wide(path_val->string_value) : L"";
    info.base = base;
    info.size = size;
    modules.push_back(std::move(info));
  }
  return true;
}

static bool helper_read(HelperClient& helper, uint64_t addr, size_t size,
                        std::vector<uint8_t>& out, std::string& error) {
  if (!helper.connected) {
    if (!helper_connect(helper, get_exe_path(), error)) {
      return false;
    }
  }
  std::ostringstream addr_str;
  addr_str << "0x" << std::hex << std::uppercase << addr;
  mcpjson::Value req = mcpjson::Value::object({
      {"cmd", mcpjson::Value::string("read")},
      {"address", mcpjson::Value::string(addr_str.str())},
      {"size", mcpjson::Value::number(static_cast<double>(size))},
  });
  mcpjson::Value resp;
  if (!helper_send_request(helper, req, resp, error)) {
    return false;
  }
  const auto* ok_val = resp.get("ok");
  if (!ok_val || !ok_val->is_bool() || !ok_val->bool_value) {
    const auto* err_val = resp.get("error");
    error = err_val && err_val->is_string() ? err_val->string_value : "Helper read failed";
    return false;
  }
  const auto* data_val = resp.get("data");
  if (!data_val || !data_val->is_string()) {
    error = "Helper read response invalid";
    return false;
  }
  if (!hex_to_bytes(data_val->string_value, out)) {
    error = "Helper returned invalid hex data";
    return false;
  }
  return true;
}

static bool helper_search(HelperClient& helper, const std::string& pattern,
                          std::optional<uint64_t> start, std::optional<uint64_t> end,
                          size_t max_results, size_t alignment,
                          std::vector<uint64_t>& hits, bool& truncated, std::string& error) {
  if (!helper.connected) {
    if (!helper_connect(helper, get_exe_path(), error)) {
      return false;
    }
  }

  mcpjson::Value req = mcpjson::Value::object({
      {"cmd", mcpjson::Value::string("search")},
      {"pattern", mcpjson::Value::string(pattern)},
      {"max_results", mcpjson::Value::number(static_cast<double>(max_results))},
      {"alignment", mcpjson::Value::number(static_cast<double>(alignment))},
  });

  if (start.has_value()) {
    std::ostringstream ss;
    ss << "0x" << std::hex << std::uppercase << *start;
    req.object_value["start"] = mcpjson::Value::string(ss.str());
  }
  if (end.has_value()) {
    std::ostringstream ss;
    ss << "0x" << std::hex << std::uppercase << *end;
    req.object_value["end"] = mcpjson::Value::string(ss.str());
  }

  mcpjson::Value resp;
  if (!helper_send_request(helper, req, resp, error)) {
    return false;
  }
  const auto* ok_val = resp.get("ok");
  if (!ok_val || !ok_val->is_bool() || !ok_val->bool_value) {
    const auto* err_val = resp.get("error");
    error = err_val && err_val->is_string() ? err_val->string_value : "Helper search failed";
    return false;
  }

  const auto* hits_val = resp.get("hits");
  if (!hits_val || !hits_val->is_array()) {
    error = "Helper search response invalid";
    return false;
  }

  hits.clear();
  for (const auto& hit : hits_val->array_value) {
    if (!hit.is_string()) continue;
    uint64_t addr = 0;
    if (!parse_uint64(hit.string_value, addr)) continue;
    hits.push_back(addr);
  }

  const auto* truncated_val = resp.get("truncated");
  truncated = truncated_val && truncated_val->is_bool() && truncated_val->bool_value;
  return true;
}

static bool helper_query_region_info(HelperClient& helper, uint64_t addr,
                                     mcpjson::Value& info, std::string& error) {
  if (!helper.connected) {
    if (!helper_connect(helper, get_exe_path(), error)) {
      return false;
    }
  }
  std::ostringstream addr_str;
  addr_str << "0x" << std::hex << std::uppercase << addr;
  mcpjson::Value req = mcpjson::Value::object({
      {"cmd", mcpjson::Value::string("query_region")},
      {"address", mcpjson::Value::string(addr_str.str())},
  });
  mcpjson::Value resp;
  if (!helper_send_request(helper, req, resp, error)) {
    return false;
  }
  const auto* ok_val = resp.get("ok");
  if (!ok_val || !ok_val->is_bool() || !ok_val->bool_value) {
    const auto* err_val = resp.get("error");
    error = err_val && err_val->is_string() ? err_val->string_value : "Helper query_region failed";
    return false;
  }
  const auto* base_val = resp.get("base");
  const auto* size_val = resp.get("size");
  const auto* state_val = resp.get("state");
  const auto* protect_val = resp.get("protect");
  const auto* type_val = resp.get("type");
  if (!base_val || !size_val || !base_val->is_string() || !size_val->is_string()) {
    error = "Helper query_region response invalid";
    return false;
  }
  info = mcpjson::Value::object({
      {"base", *base_val},
      {"size", *size_val},
      {"state", state_val && state_val->is_string() ? *state_val : mcpjson::Value::string("UNKNOWN")},
      {"protect", protect_val && protect_val->is_string() ? *protect_val : mcpjson::Value::string("UNKNOWN")},
      {"type", type_val && type_val->is_string() ? *type_val : mcpjson::Value::string("UNKNOWN")},
  });
  return true;
}

static bool helper_detach(HelperClient& helper, std::string& error) {
  if (!helper.connected || helper.pipe == INVALID_HANDLE_VALUE) {
    return true;
  }
  mcpjson::Value req = mcpjson::Value::object({
      {"cmd", mcpjson::Value::string("detach")},
  });
  mcpjson::Value resp;
  helper_send_request(helper, req, resp, error);
  CloseHandle(helper.pipe);
  helper.pipe = INVALID_HANDLE_VALUE;
  helper.connected = false;
  helper.read_buffer.clear();
  return true;
}

struct HelperState {
  HANDLE process = nullptr;
  DWORD pid = 0;
  bool is_x64 = true;
  std::wstring process_name;
  std::vector<ModuleInfo> modules;
};

static bool helper_refresh_modules(HelperState& state, std::string& error) {
  state.modules.clear();
  if (!state.process || !state.pid) {
    error = "Not attached to a process";
    return false;
  }
  HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, state.pid);
  if (snapshot == INVALID_HANDLE_VALUE) {
    error = "CreateToolhelp32Snapshot failed";
    return false;
  }
  MODULEENTRY32W entry{};
  entry.dwSize = sizeof(entry);
  if (Module32FirstW(snapshot, &entry)) {
    do {
      ModuleInfo info;
      info.name = entry.szModule;
      info.path = entry.szExePath;
      info.base = reinterpret_cast<uint64_t>(entry.modBaseAddr);
      info.size = static_cast<uint64_t>(entry.modBaseSize);
      state.modules.push_back(std::move(info));
    } while (Module32NextW(snapshot, &entry));
  }
  CloseHandle(snapshot);
  return true;
}

static bool helper_read_memory(HelperState& state, uint64_t addr, size_t size,
                               std::vector<uint8_t>& out, std::string& error) {
  if (!state.process) {
    error = "Not attached to a process";
    return false;
  }
  out.resize(size);
  SIZE_T bytesRead = 0;
  if (!ReadProcessMemory(state.process, reinterpret_cast<LPCVOID>(addr), out.data(),
                         size, &bytesRead)) {
    error = "ReadProcessMemory failed";
    return false;
  }
  out.resize(bytesRead);
  return true;
}

static void write_pipe_line(HANDLE pipe, const mcpjson::Value& payload) {
  std::string out = mcpjson::dump(payload);
  out.push_back('\n');
  DWORD written = 0;
  WriteFile(pipe, out.data(), static_cast<DWORD>(out.size()), &written, nullptr);
}

static int run_helper() {
  // This mode is intended to run in the background (often via Task Scheduler).
  // Hide/detach the console window to avoid a persistent cmd window on startup.
  if (HWND hwnd = GetConsoleWindow(); hwnd != nullptr) {
    ShowWindow(hwnd, SW_HIDE);
  }
  FreeConsole();

  std::wstring pipe_name = get_pipe_name();
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = FALSE;
  PSECURITY_DESCRIPTOR sd = nullptr;
  if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
          L"D:(A;OICI;GA;;;WD)", SDDL_REVISION_1, &sd, nullptr)) {
    sa.lpSecurityDescriptor = sd;
  }

  HANDLE pipe = CreateNamedPipeW(pipe_name.c_str(), PIPE_ACCESS_DUPLEX,
                                 PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                 1, 1 << 20, 1 << 20, 0, sa.lpSecurityDescriptor ? &sa : nullptr);
  if (pipe == INVALID_HANDLE_VALUE) {
    DWORD err = GetLastError();
    std::ofstream log("F:\\mcp_runtime_asm\\helper_error.txt", std::ios::app);
    if (log.is_open()) {
      log << "CreateNamedPipeW failed: " << err << "\n";
      log.close();
    }
    if (sd) LocalFree(sd);
    return 1;
  }
  if (sd) LocalFree(sd);

  HelperState state;

  for (;;) {
    BOOL connected = ConnectNamedPipe(pipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
    if (!connected) {
      DisconnectNamedPipe(pipe);
      continue;
    }

    std::string buffer;
    std::string line;
    while (read_line_from_pipe(pipe, buffer, line)) {
      if (line.empty()) continue;
      mcpjson::Value req;
      std::string parse_error;
      if (!mcpjson::parse(line, req, parse_error) || !req.is_object()) {
        write_pipe_line(pipe, mcpjson::Value::object({
            {"ok", mcpjson::Value::boolean(false)},
            {"error", mcpjson::Value::string("Invalid request")},
        }));
        continue;
      }
      const auto* cmd = req.get("cmd");
      if (!cmd || !cmd->is_string()) {
        write_pipe_line(pipe, mcpjson::Value::object({
            {"ok", mcpjson::Value::boolean(false)},
            {"error", mcpjson::Value::string("Missing cmd")},
        }));
        continue;
      }

      const std::string& cmd_name = cmd->string_value;
      if (cmd_name == "attach") {
        const auto* pid_val = req.get("pid");
        DWORD pid = 0;
        if (pid_val && pid_val->is_number()) {
          pid = static_cast<DWORD>(pid_val->number_value);
        }
        if (pid == 0) {
          write_pipe_line(pipe, mcpjson::Value::object({
              {"ok", mcpjson::Value::boolean(false)},
              {"error", mcpjson::Value::string("Missing pid")},
          }));
          continue;
        }

        if (state.process) {
          CloseHandle(state.process);
          state.process = nullptr;
        }
        HANDLE handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!handle) {
          write_pipe_line(pipe, mcpjson::Value::object({
              {"ok", mcpjson::Value::boolean(false)},
              {"error", mcpjson::Value::string("OpenProcess failed")},
          }));
          continue;
        }
        state.process = handle;
        state.pid = pid;

        BOOL isWow64 = FALSE;
        state.is_x64 = true;
        if (IsWow64Process(handle, &isWow64)) {
          if (isWow64) state.is_x64 = false;
        }

        std::string err;
        helper_refresh_modules(state, err);
        write_pipe_line(pipe, mcpjson::Value::object({
            {"ok", mcpjson::Value::boolean(true)},
            {"pid", mcpjson::Value::number(state.pid)},
            {"arch", mcpjson::Value::string(state.is_x64 ? "x64" : "x86")},
        }));
        continue;
      }

      if (cmd_name == "detach") {
        if (state.process) {
          CloseHandle(state.process);
          state.process = nullptr;
        }
        state.pid = 0;
        state.modules.clear();
        write_pipe_line(pipe, mcpjson::Value::object({
            {"ok", mcpjson::Value::boolean(true)},
        }));
        continue;
      }

      if (cmd_name == "list_modules") {
        std::string err;
        if (!helper_refresh_modules(state, err)) {
          write_pipe_line(pipe, mcpjson::Value::object({
              {"ok", mcpjson::Value::boolean(false)},
              {"error", mcpjson::Value::string(err)},
          }));
          continue;
        }
        std::vector<mcpjson::Value> mods;
        for (const auto& mod : state.modules) {
          std::ostringstream base, size;
          base << "0x" << std::hex << std::uppercase << mod.base;
          size << "0x" << std::hex << std::uppercase << mod.size;
          mods.push_back(mcpjson::Value::object({
              {"name", mcpjson::Value::string(to_utf8(mod.name))},
              {"path", mcpjson::Value::string(to_utf8(mod.path))},
              {"base", mcpjson::Value::string(base.str())},
              {"size", mcpjson::Value::string(size.str())},
          }));
        }
        write_pipe_line(pipe, mcpjson::Value::object({
            {"ok", mcpjson::Value::boolean(true)},
            {"modules", mcpjson::Value::array(std::move(mods))},
        }));
        continue;
      }

      if (cmd_name == "read") {
        const auto* addr_val = req.get("address");
        const auto* size_val = req.get("size");
        if (!addr_val || !addr_val->is_string() || !size_val || !size_val->is_number()) {
          write_pipe_line(pipe, mcpjson::Value::object({
              {"ok", mcpjson::Value::boolean(false)},
              {"error", mcpjson::Value::string("Missing address or size")},
          }));
          continue;
        }
        uint64_t addr = 0;
        if (!parse_uint64(addr_val->string_value, addr)) {
          write_pipe_line(pipe, mcpjson::Value::object({
              {"ok", mcpjson::Value::boolean(false)},
              {"error", mcpjson::Value::string("Invalid address")},
          }));
          continue;
        }
        size_t size = static_cast<size_t>(size_val->number_value);
        std::vector<uint8_t> data;
        std::string err;
        if (!helper_read_memory(state, addr, size, data, err)) {
          write_pipe_line(pipe, mcpjson::Value::object({
              {"ok", mcpjson::Value::boolean(false)},
              {"error", mcpjson::Value::string(err)},
          }));
          continue;
        }
        write_pipe_line(pipe, mcpjson::Value::object({
            {"ok", mcpjson::Value::boolean(true)},
            {"data", mcpjson::Value::string(bytes_to_hex(data))},
        }));
        continue;
      }

      if (cmd_name == "query_region") {
        const auto* addr_val = req.get("address");
        if (!addr_val || !addr_val->is_string()) {
          write_pipe_line(pipe, mcpjson::Value::object({
              {"ok", mcpjson::Value::boolean(false)},
              {"error", mcpjson::Value::string("Missing address")},
          }));
          continue;
        }
        uint64_t addr = 0;
        if (!parse_uint64(addr_val->string_value, addr)) {
          write_pipe_line(pipe, mcpjson::Value::object({
              {"ok", mcpjson::Value::boolean(false)},
              {"error", mcpjson::Value::string("Invalid address")},
          }));
          continue;
        }
        if (!state.process) {
          write_pipe_line(pipe, mcpjson::Value::object({
              {"ok", mcpjson::Value::boolean(false)},
              {"error", mcpjson::Value::string("Not attached to a process")},
          }));
          continue;
        }
        MEMORY_BASIC_INFORMATION mbi{};
        SIZE_T res = VirtualQueryEx(state.process, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi));
        if (res == 0) {
          write_pipe_line(pipe, mcpjson::Value::object({
              {"ok", mcpjson::Value::boolean(false)},
              {"error", mcpjson::Value::string("VirtualQueryEx failed")},
          }));
          continue;
        }
        std::ostringstream base, size;
        base << "0x" << std::hex << std::uppercase << reinterpret_cast<uint64_t>(mbi.BaseAddress);
        size << "0x" << std::hex << std::uppercase << static_cast<uint64_t>(mbi.RegionSize);
        std::string state_str =
            (mbi.State == MEM_COMMIT) ? "MEM_COMMIT" :
            (mbi.State == MEM_RESERVE) ? "MEM_RESERVE" :
            (mbi.State == MEM_FREE) ? "MEM_FREE" : "UNKNOWN";
        std::string type_str =
            (mbi.Type == MEM_IMAGE) ? "MEM_IMAGE" :
            (mbi.Type == MEM_MAPPED) ? "MEM_MAPPED" :
            (mbi.Type == MEM_PRIVATE) ? "MEM_PRIVATE" : "UNKNOWN";
        write_pipe_line(pipe, mcpjson::Value::object({
            {"ok", mcpjson::Value::boolean(true)},
            {"base", mcpjson::Value::string(base.str())},
            {"size", mcpjson::Value::string(size.str())},
            {"state", mcpjson::Value::string(state_str)},
            {"protect", mcpjson::Value::string(protection_to_string(mbi.Protect))},
            {"type", mcpjson::Value::string(type_str)},
        }));
        continue;
      }

      if (cmd_name == "search") {
        std::string pattern_text;
        std::optional<uint64_t> start;
        std::optional<uint64_t> end;
        size_t max_results = 100;
        size_t alignment = 1;
        std::string arg_err;
        if (!parse_scan_common_args(req, pattern_text, start, end, max_results, alignment, arg_err)) {
          write_pipe_line(pipe, mcpjson::Value::object({
              {"ok", mcpjson::Value::boolean(false)},
              {"error", mcpjson::Value::string(arg_err)},
          }));
          continue;
        }

        std::vector<PatternByteMask> pattern;
        std::string parse_err;
        if (!parse_aob_pattern(pattern_text, pattern, parse_err)) {
          write_pipe_line(pipe, mcpjson::Value::object({
              {"ok", mcpjson::Value::boolean(false)},
              {"error", mcpjson::Value::string(parse_err)},
          }));
          continue;
        }

        std::vector<uint64_t> hits;
        std::string scan_err;
        if (!scan_process_pattern(state.process, start, end, pattern, max_results, alignment,
                                  hits, scan_err)) {
          write_pipe_line(pipe, mcpjson::Value::object({
              {"ok", mcpjson::Value::boolean(false)},
              {"error", mcpjson::Value::string(scan_err)},
          }));
          continue;
        }

        std::vector<mcpjson::Value> hit_values;
        hit_values.reserve(hits.size());
        for (uint64_t addr : hits) {
          std::ostringstream ss;
          ss << "0x" << std::hex << std::uppercase << addr;
          hit_values.push_back(mcpjson::Value::string(ss.str()));
        }

        write_pipe_line(pipe, mcpjson::Value::object({
            {"ok", mcpjson::Value::boolean(true)},
            {"hits", mcpjson::Value::array(std::move(hit_values))},
            {"truncated", mcpjson::Value::boolean(hits.size() >= max_results)},
        }));
        continue;
      }

      write_pipe_line(pipe, mcpjson::Value::object({
          {"ok", mcpjson::Value::boolean(false)},
          {"error", mcpjson::Value::string("Unknown cmd")},
      }));
    }

    DisconnectNamedPipe(pipe);
  }
}

#if HAVE_CAPSTONE
static bool disassemble(const ServerState& state, uint64_t addr, size_t count,
                        std::string& output, std::string& error) {
  if (!state.process && !state.use_helper) {
    error = "Not attached to a process";
    return false;
  }

  size_t read_size = std::max<size_t>(count * 16, 64);
  std::vector<uint8_t> buffer;
  if (!read_memory(const_cast<ServerState&>(state), addr, read_size, buffer, error)) {
    return false;
  }

  csh handle = 0;
  cs_mode mode = state.is_x64 ? CS_MODE_64 : CS_MODE_32;
  if (cs_open(CS_ARCH_X86, mode, &handle) != CS_ERR_OK) {
    error = "Capstone initialization failed";
    return false;
  }
  cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF);

  cs_insn* insn = nullptr;
  size_t insn_count = cs_disasm(handle, buffer.data(), buffer.size(), addr, count, &insn);
  if (insn_count == 0) {
    cs_close(&handle);
    error = "Disassembly failed";
    return false;
  }

  std::ostringstream oss;
  for (size_t i = 0; i < insn_count; i++) {
    const auto& inst = insn[i];
    oss << format_address(inst.address, state) << ": ";
    std::ostringstream bytes;
    for (size_t b = 0; b < inst.size; b++) {
      bytes << std::hex << std::setw(2) << std::setfill('0')
            << static_cast<int>(inst.bytes[b]) << " ";
    }
    oss << std::left << std::setw(24) << bytes.str();
    oss << inst.mnemonic;
    std::string ops = inst.op_str ? inst.op_str : "";
    if (!ops.empty()) {
      ops = replace_module_targets(ops, state);
      oss << " " << ops;
    }
    oss << "\n";
  }

  cs_free(insn, insn_count);
  cs_close(&handle);
  output = oss.str();
  return true;
}
#else
static bool disassemble(const ServerState&, uint64_t, size_t, std::string&, std::string& error) {
  error = "Capstone not available. Install Capstone and rebuild.";
  return false;
}
#endif

static mcpjson::Value make_object(std::initializer_list<std::pair<std::string, mcpjson::Value>> items) {
  std::map<std::string, mcpjson::Value> out;
  for (const auto& kv : items) {
    out.emplace(kv.first, kv.second);
  }
  return mcpjson::Value::object(std::move(out));
}

static mcpjson::Value make_text_result(const std::string& text, bool is_error = false) {
  mcpjson::Value content = mcpjson::Value::array({
      make_object({{"type", mcpjson::Value::string("text")},
                   {"text", mcpjson::Value::string(text)}}),
  });
  if (is_error) {
    return make_object({{"content", content}, {"isError", mcpjson::Value::boolean(true)}});
  }
  return make_object({{"content", content}});
}

static void send_response(const mcpjson::Value& id, const mcpjson::Value& result) {
  mcpjson::Value response = make_object({
      {"jsonrpc", mcpjson::Value::string("2.0")},
      {"id", id},
      {"result", result},
  });
  std::cout << mcpjson::dump(response) << "\n" << std::flush;
}

static void send_error(const mcpjson::Value& id, int code, const std::string& message) {
  mcpjson::Value error = make_object({
      {"code", mcpjson::Value::number(code)},
      {"message", mcpjson::Value::string(message)},
  });
  mcpjson::Value response = make_object({
      {"jsonrpc", mcpjson::Value::string("2.0")},
      {"id", id},
      {"error", error},
  });
  std::cout << mcpjson::dump(response) << "\n" << std::flush;
}

static mcpjson::Value tool_schema(const std::string& name, const std::string& desc,
                                  const mcpjson::Value& input_schema) {
  return make_object({
      {"name", mcpjson::Value::string(name)},
      {"description", mcpjson::Value::string(desc)},
      {"inputSchema", input_schema},
  });
}

static mcpjson::Value tool_list_schema() {
  auto empty_object = make_object({{"type", mcpjson::Value::string("object")},
                                   {"properties", mcpjson::Value::object({})},
                                   {"additionalProperties", mcpjson::Value::boolean(false)}});

  std::vector<mcpjson::Value> tools;
  tools.push_back(tool_schema(
      "list_processes", "List running processes",
      empty_object));

  tools.push_back(tool_schema(
      "attach", "Attach to process by pid or name",
      make_object({
          {"type", mcpjson::Value::string("object")},
          {"properties", make_object({
              {"pid", make_object({{"type", mcpjson::Value::string("number")}})},
              {"name", make_object({{"type", mcpjson::Value::string("string")}})},
          })},
          {"additionalProperties", mcpjson::Value::boolean(false)},
      })));

  tools.push_back(tool_schema(
      "detach", "Detach from current process",
      empty_object));

  tools.push_back(tool_schema(
      "list_modules", "List modules of attached process",
      empty_object));

  tools.push_back(tool_schema(
      "read", "Read memory: u8/u16/u32/u64/i32/i64/float/double/bytes",
      make_object({
          {"type", mcpjson::Value::string("object")},
          {"properties", make_object({
              {"address", make_object({{"type", mcpjson::Value::string("string")}})},
              {"type", make_object({{"type", mcpjson::Value::string("string")}})},
              {"count", make_object({{"type", mcpjson::Value::string("number")}})},
          })},
          {"additionalProperties", mcpjson::Value::boolean(false)},
      })));

  tools.push_back(tool_schema(
      "hexdump", "Hexdump memory at address",
      make_object({
          {"type", mcpjson::Value::string("object")},
          {"properties", make_object({
              {"address", make_object({{"type", mcpjson::Value::string("string")}})},
              {"size", make_object({{"type", mcpjson::Value::string("number")}})},
          })},
          {"additionalProperties", mcpjson::Value::boolean(false)},
      })));

  tools.push_back(tool_schema(
      "query_region", "Query memory region information",
      make_object({
          {"type", mcpjson::Value::string("object")},
          {"properties", make_object({
              {"address", make_object({{"type", mcpjson::Value::string("string")}})},
          })},
          {"additionalProperties", mcpjson::Value::boolean(false)},
      })));

  tools.push_back(tool_schema(
      "search_memory", "Search process memory by AOB pattern (supports wildcards)",
      make_object({
          {"type", mcpjson::Value::string("object")},
          {"properties", make_object({
              {"pattern", make_object({{"type", mcpjson::Value::string("string")}})},
              {"start", make_object({{"type", mcpjson::Value::string("string")}})},
              {"end", make_object({{"type", mcpjson::Value::string("string")}})},
              {"max_results", make_object({{"type", mcpjson::Value::string("number")}})},
              {"alignment", make_object({{"type", mcpjson::Value::string("number")}})},
          })},
          {"additionalProperties", mcpjson::Value::boolean(false)},
      })));

  tools.push_back(tool_schema(
      "disasm", "Disassemble instructions at address",
      make_object({
          {"type", mcpjson::Value::string("object")},
          {"properties", make_object({
              {"address", make_object({{"type", mcpjson::Value::string("string")}})},
              {"count", make_object({{"type", mcpjson::Value::string("number")}})},
          })},
          {"additionalProperties", mcpjson::Value::boolean(false)},
      })));

  return mcpjson::Value::array(std::move(tools));
}

class StdInReader {
 public:
  StdInReader() : handle_(GetStdHandle(STD_INPUT_HANDLE)) {}

  bool read_line(std::string& out) {
    out.clear();
    for (;;) {
      if (encoding_decided_) {
        if (is_utf16_) {
          if (extract_utf16_line(out)) return true;
        } else {
          if (extract_utf8_line(out)) return true;
        }
      } else {
        if (buffer_.size() >= 4) decide_encoding();
      }

      uint8_t temp[4096];
      DWORD bytesRead = 0;
      if (!ReadFile(handle_, temp, sizeof(temp), &bytesRead, nullptr) || bytesRead == 0) {
        return false;
      }
      buffer_.insert(buffer_.end(), temp, temp + bytesRead);
      if (!encoding_decided_ && buffer_.size() >= 4) decide_encoding();
    }
  }

 private:
  HANDLE handle_;
  std::vector<uint8_t> buffer_;
  bool encoding_decided_ = false;
  bool is_utf16_ = false;

  void decide_encoding() {
    if (buffer_.size() < 4) return;
    size_t odd_total = 0;
    size_t odd_zero = 0;
    for (size_t i = 1; i < buffer_.size(); i += 2) {
      odd_total++;
      if (buffer_[i] == 0) odd_zero++;
    }
    if (odd_total > 0 && (odd_zero * 100 / odd_total) > 40) {
      is_utf16_ = true;
    } else {
      is_utf16_ = false;
    }
    encoding_decided_ = true;
  }

  bool extract_utf8_line(std::string& out) {
    auto pos = std::find(buffer_.begin(), buffer_.end(), '\n');
    if (pos == buffer_.end()) return false;
    size_t len = static_cast<size_t>(pos - buffer_.begin());
    out.assign(reinterpret_cast<const char*>(buffer_.data()), len);
    buffer_.erase(buffer_.begin(), pos + 1);
    if (!out.empty() && out.back() == '\r') out.pop_back();
    return true;
  }

  bool extract_utf16_line(std::string& out) {
    size_t pos = std::string::npos;
    for (size_t i = 0; i + 1 < buffer_.size(); i += 2) {
      if (buffer_[i] == 0x0A && buffer_[i + 1] == 0x00) {
        pos = i;
        break;
      }
    }
    if (pos == std::string::npos) return false;
    size_t len = pos;
    if (len % 2 != 0) len -= 1;
    std::wstring wline;
    wline.reserve(len / 2);
    for (size_t i = 0; i + 1 < len; i += 2) {
      wchar_t ch = static_cast<wchar_t>(buffer_[i] | (buffer_[i + 1] << 8));
      wline.push_back(ch);
    }
    if (!wline.empty() && wline.back() == L'\r') {
      wline.pop_back();
    }
    out = to_utf8(wline);
    buffer_.erase(buffer_.begin(), buffer_.begin() + pos + 2);
    return true;
  }
};

static void strip_utf8_bom(std::string& s) {
  // Some Windows stdio pipes may deliver UTF-16LE with a BOM. We decode to UTF-8,
  // but the leading BOM becomes the UTF-8 bytes EF BB BF, which breaks JSON parsing.
  if (s.size() >= 3 && static_cast<uint8_t>(s[0]) == 0xEF &&
      static_cast<uint8_t>(s[1]) == 0xBB && static_cast<uint8_t>(s[2]) == 0xBF) {
    s.erase(0, 3);
  }
}

int main() {
  if (__argc > 1 && std::string(__argv[1]) == "--helper") {
    return run_helper();
  }
  ServerState state;

  StdInReader reader;
  std::string line;
  while (reader.read_line(line)) {
    strip_utf8_bom(line);
    if (line.empty()) continue;

    mcpjson::Value request;
    std::string parse_error;
    if (!mcpjson::parse(line, request, parse_error) || !request.is_object()) {
      send_error(mcpjson::Value::null(), -32600, "Invalid JSON request");
      continue;
    }

    const mcpjson::Value* id = request.get("id");
    if (!id) {
      continue;
    }

    const mcpjson::Value* method = request.get("method");
    if (!method || !method->is_string()) {
      send_error(*id, -32600, "Missing method");
      continue;
    }

    const std::string& method_name = method->string_value;
    if (method_name == "initialize") {
      std::string protocol_version = "2024-11-05";
      const mcpjson::Value* params = request.get("params");
      if (params && params->is_object()) {
        const mcpjson::Value* client_protocol = params->get("protocolVersion");
        if (client_protocol && client_protocol->is_string() && !client_protocol->string_value.empty()) {
          protocol_version = client_protocol->string_value;
        }
      }

      mcpjson::Value capabilities = make_object({
          {"tools", make_object({{"listChanged", mcpjson::Value::boolean(false)}})},
      });
      mcpjson::Value server_info = make_object({
          {"name", mcpjson::Value::string("mcp-runtime-asm")},
          {"version", mcpjson::Value::string("0.1.0")},
      });
      mcpjson::Value result = make_object({
          {"protocolVersion", mcpjson::Value::string(protocol_version)},
          {"capabilities", capabilities},
          {"serverInfo", server_info},
      });
      send_response(*id, result);
      continue;
    }

    if (method_name == "tools/list") {
      mcpjson::Value result = make_object({
          {"tools", tool_list_schema()},
      });
      send_response(*id, result);
      continue;
    }

    if (method_name == "tools/call") {
      const mcpjson::Value* params = request.get("params");
      if (!params || !params->is_object()) {
        send_response(*id, make_text_result("Missing params", true));
        continue;
      }
      const mcpjson::Value* name_val = params->get("name");
      if (!name_val || !name_val->is_string()) {
        send_response(*id, make_text_result("Missing tool name", true));
        continue;
      }
      const auto* args = params->get("arguments");
      mcpjson::Value empty_args = mcpjson::Value::object({});
      if (!args || !args->is_object()) {
        args = &empty_args;
      }

      const std::string& tool = name_val->string_value;
      if (tool == "list_processes") {
        std::vector<mcpjson::Value> items;
        for (const auto& proc : list_processes()) {
          items.push_back(make_object({
              {"pid", mcpjson::Value::number(proc.pid)},
              {"name", mcpjson::Value::string(to_utf8(proc.name))},
          }));
        }
        mcpjson::Value arr = mcpjson::Value::array(std::move(items));
        send_response(*id, make_text_result(mcpjson::dump(arr)));
        continue;
      }

      if (tool == "attach") {
        const mcpjson::Value* pid_val = args->get("pid");
        const mcpjson::Value* name_val_arg = args->get("name");
        std::optional<ProcessInfo> target;

        if (pid_val && pid_val->is_number()) {
          DWORD pid = static_cast<DWORD>(pid_val->number_value);
          for (const auto& proc : list_processes()) {
            if (proc.pid == pid) {
              target = proc;
              break;
            }
          }
        } else if (name_val_arg && name_val_arg->is_string()) {
          target = find_process_by_name(to_wide(name_val_arg->string_value));
        }

        if (!target) {
          send_response(*id, make_text_result("Process not found", true));
          continue;
        }

        if (state.process) {
          CloseHandle(state.process);
          state.process = nullptr;
        }
        if (state.use_helper) {
          std::string detach_err;
          helper_detach(state.helper, detach_err);
          state.use_helper = false;
        }

        HANDLE handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, target->pid);
        if (!handle) {
          std::string helper_err;
          if (helper_attach(state.helper, *target, state, helper_err)) {
            std::string err;
            refresh_modules(state, err);
            mcpjson::Value result = make_object({
                {"pid", mcpjson::Value::number(state.pid)},
                {"name", mcpjson::Value::string(to_utf8(state.process_name))},
                {"arch", mcpjson::Value::string(state.is_x64 ? "x64" : "x86")},
                {"mode", mcpjson::Value::string("helper")},
            });
            send_response(*id, make_text_result(mcpjson::dump(result)));
            continue;
          }
          send_response(*id, make_text_result(helper_err.empty() ? "OpenProcess failed" : helper_err, true));
          continue;
        }

        state.process = handle;
        state.pid = target->pid;
        state.process_name = target->name;
        state.use_helper = false;

        BOOL isWow64 = FALSE;
        state.is_x64 = true;
        if (IsWow64Process(handle, &isWow64)) {
          if (isWow64) state.is_x64 = false;
        }

        std::string err;
        refresh_modules(state, err);

        mcpjson::Value result = make_object({
            {"pid", mcpjson::Value::number(state.pid)},
            {"name", mcpjson::Value::string(to_utf8(state.process_name))},
            {"arch", mcpjson::Value::string(state.is_x64 ? "x64" : "x86")},
            {"mode", mcpjson::Value::string("direct")},
        });
        send_response(*id, make_text_result(mcpjson::dump(result)));
        continue;
      }

      if (tool == "detach") {
        std::string detach_err;
        helper_detach(state.helper, detach_err);
        if (state.process) {
          CloseHandle(state.process);
        }
        state = ServerState{};
        send_response(*id, make_text_result("ok"));
        continue;
      }

      if (tool == "list_modules") {
        std::string err;
        if (!refresh_modules(state, err)) {
          send_response(*id, make_text_result(err, true));
          continue;
        }
        std::vector<mcpjson::Value> mods;
        for (const auto& mod : state.modules) {
          std::ostringstream base, size;
          base << "0x" << std::hex << std::uppercase << mod.base;
          size << "0x" << std::hex << std::uppercase << mod.size;
          mods.push_back(make_object({
              {"name", mcpjson::Value::string(to_utf8(mod.name))},
              {"base", mcpjson::Value::string(base.str())},
              {"size", mcpjson::Value::string(size.str())},
              {"path", mcpjson::Value::string(to_utf8(mod.path))},
          }));
        }
        mcpjson::Value arr = mcpjson::Value::array(std::move(mods));
        send_response(*id, make_text_result(mcpjson::dump(arr)));
        continue;
      }

      if (tool == "read") {
        const mcpjson::Value* addr_val = args->get("address");
        const mcpjson::Value* type_val = args->get("type");
        const mcpjson::Value* count_val = args->get("count");
        if (!addr_val || !type_val || !type_val->is_string()) {
          send_response(*id, make_text_result("Missing address or type", true));
          continue;
        }
        uint64_t addr = 0;
        std::string err;
        if (!parse_address(*addr_val, state, addr, err)) {
          send_response(*id, make_text_result(err, true));
          continue;
        }
        size_t count = 1;
        if (count_val && count_val->is_number()) {
          count = static_cast<size_t>(count_val->number_value);
          if (count == 0) count = 1;
        }
        std::string type = type_val->string_value;
        std::vector<uint8_t> buffer;
        size_t elem_size = 0;

        if (type == "u8" || type == "i8") elem_size = 1;
        else if (type == "u16" || type == "i16") elem_size = 2;
        else if (type == "u32" || type == "i32" || type == "float") elem_size = 4;
        else if (type == "u64" || type == "i64" || type == "double") elem_size = 8;
        else if (type == "bytes") elem_size = 1;
        else {
          send_response(*id, make_text_result("Unsupported type", true));
          continue;
        }

        if (!read_memory(state, addr, count * elem_size, buffer, err)) {
          send_response(*id, make_text_result(err, true));
          continue;
        }

        if (type == "bytes") {
          std::ostringstream hex;
          for (auto b : buffer) {
            hex << std::hex << std::setw(2) << std::setfill('0') << (int)b << " ";
          }
          send_response(*id, make_text_result(hex.str()));
          continue;
        }

        std::vector<mcpjson::Value> values;
        for (size_t i = 0; i + elem_size <= buffer.size(); i += elem_size) {
          if (type == "u8") {
            values.push_back(mcpjson::Value::number(buffer[i]));
          } else if (type == "i8") {
            values.push_back(mcpjson::Value::number(static_cast<int8_t>(buffer[i])));
          } else if (type == "u16") {
            uint16_t v = 0;
            std::memcpy(&v, buffer.data() + i, sizeof(v));
            values.push_back(mcpjson::Value::number(v));
          } else if (type == "i16") {
            int16_t v = 0;
            std::memcpy(&v, buffer.data() + i, sizeof(v));
            values.push_back(mcpjson::Value::number(v));
          } else if (type == "u32") {
            uint32_t v = 0;
            std::memcpy(&v, buffer.data() + i, sizeof(v));
            values.push_back(mcpjson::Value::number(static_cast<double>(v)));
          } else if (type == "i32") {
            int32_t v = 0;
            std::memcpy(&v, buffer.data() + i, sizeof(v));
            values.push_back(mcpjson::Value::number(static_cast<double>(v)));
          } else if (type == "u64") {
            uint64_t v = 0;
            std::memcpy(&v, buffer.data() + i, sizeof(v));
            values.push_back(mcpjson::Value::string(std::to_string(v)));
          } else if (type == "i64") {
            int64_t v = 0;
            std::memcpy(&v, buffer.data() + i, sizeof(v));
            values.push_back(mcpjson::Value::string(std::to_string(v)));
          } else if (type == "float") {
            float v = 0.0f;
            std::memcpy(&v, buffer.data() + i, sizeof(v));
            values.push_back(mcpjson::Value::number(v));
          } else if (type == "double") {
            double v = 0.0;
            std::memcpy(&v, buffer.data() + i, sizeof(v));
            values.push_back(mcpjson::Value::number(v));
          }
        }

        mcpjson::Value arr = mcpjson::Value::array(std::move(values));
        send_response(*id, make_text_result(mcpjson::dump(arr)));
        continue;
      }

      if (tool == "hexdump") {
        const mcpjson::Value* addr_val = args->get("address");
        const mcpjson::Value* size_val = args->get("size");
        if (!addr_val || !size_val || !size_val->is_number()) {
          send_response(*id, make_text_result("Missing address or size", true));
          continue;
        }
        uint64_t addr = 0;
        std::string err;
        if (!parse_address(*addr_val, state, addr, err)) {
          send_response(*id, make_text_result(err, true));
          continue;
        }
        size_t size = static_cast<size_t>(size_val->number_value);
        std::vector<uint8_t> buffer;
        if (!read_memory(state, addr, size, buffer, err)) {
          send_response(*id, make_text_result(err, true));
          continue;
        }
        send_response(*id, make_text_result(hexdump_buffer(addr, buffer)));
        continue;
      }

      if (tool == "query_region") {
        const mcpjson::Value* addr_val = args->get("address");
        if (!addr_val) {
          send_response(*id, make_text_result("Missing address", true));
          continue;
        }
        uint64_t addr = 0;
        std::string err;
        if (!parse_address(*addr_val, state, addr, err)) {
          send_response(*id, make_text_result(err, true));
          continue;
        }
        if (state.use_helper) {
          mcpjson::Value info;
          if (!helper_query_region_info(state.helper, addr, info, err)) {
            send_response(*id, make_text_result(err, true));
            continue;
          }
          send_response(*id, make_text_result(mcpjson::dump(info)));
          continue;
        }
        if (!state.process) {
          send_response(*id, make_text_result("Not attached to a process", true));
          continue;
        }
        MEMORY_BASIC_INFORMATION mbi{};
        SIZE_T res = VirtualQueryEx(state.process, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi));
        if (res == 0) {
          send_response(*id, make_text_result("VirtualQueryEx failed", true));
          continue;
        }
        std::ostringstream base, size;
        base << "0x" << std::hex << std::uppercase << reinterpret_cast<uint64_t>(mbi.BaseAddress);
        size << "0x" << std::hex << std::uppercase << static_cast<uint64_t>(mbi.RegionSize);
        std::string state_str =
            (mbi.State == MEM_COMMIT) ? "MEM_COMMIT" :
            (mbi.State == MEM_RESERVE) ? "MEM_RESERVE" :
            (mbi.State == MEM_FREE) ? "MEM_FREE" : "UNKNOWN";
        std::string type_str =
            (mbi.Type == MEM_IMAGE) ? "MEM_IMAGE" :
            (mbi.Type == MEM_MAPPED) ? "MEM_MAPPED" :
            (mbi.Type == MEM_PRIVATE) ? "MEM_PRIVATE" : "UNKNOWN";

        mcpjson::Value info = make_object({
            {"base", mcpjson::Value::string(base.str())},
            {"size", mcpjson::Value::string(size.str())},
            {"state", mcpjson::Value::string(state_str)},
            {"protect", mcpjson::Value::string(protection_to_string(mbi.Protect))},
            {"type", mcpjson::Value::string(type_str)},
        });
        send_response(*id, make_text_result(mcpjson::dump(info)));
        continue;
      }

      if (tool == "search_memory") {
        std::string pattern_text;
        std::optional<uint64_t> start;
        std::optional<uint64_t> end;
        size_t max_results = 100;
        size_t alignment = 1;
        std::string arg_err;
        if (!parse_scan_common_args(*args, pattern_text, start, end, max_results, alignment, arg_err)) {
          send_response(*id, make_text_result(arg_err, true));
          continue;
        }

        std::vector<PatternByteMask> pattern;
        std::string parse_err;
        if (!parse_aob_pattern(pattern_text, pattern, parse_err)) {
          send_response(*id, make_text_result(parse_err, true));
          continue;
        }

        std::vector<uint64_t> hits;
        bool truncated = false;
        std::string err;
        if (state.use_helper) {
          if (!helper_search(state.helper, pattern_text, start, end, max_results, alignment,
                             hits, truncated, err)) {
            send_response(*id, make_text_result(err, true));
            continue;
          }
        } else {
          if (!scan_process_pattern(state.process, start, end, pattern, max_results, alignment,
                                    hits, err)) {
            send_response(*id, make_text_result(err, true));
            continue;
          }
          truncated = hits.size() >= max_results;
        }

        std::vector<mcpjson::Value> arr_vals;
        arr_vals.reserve(hits.size());
        for (uint64_t addr : hits) {
          std::ostringstream ss;
          ss << "0x" << std::hex << std::uppercase << addr;
          arr_vals.push_back(mcpjson::Value::string(ss.str()));
        }

        mcpjson::Value result = make_object({
            {"hits", mcpjson::Value::array(std::move(arr_vals))},
            {"count", mcpjson::Value::number(static_cast<double>(hits.size()))},
            {"truncated", mcpjson::Value::boolean(truncated)},
        });
        send_response(*id, make_text_result(mcpjson::dump(result)));
        continue;
      }

      if (tool == "disasm") {
        const mcpjson::Value* addr_val = args->get("address");
        const mcpjson::Value* count_val = args->get("count");
        if (!addr_val) {
          send_response(*id, make_text_result("Missing address", true));
          continue;
        }
        uint64_t addr = 0;
        std::string err;
        if (!parse_address(*addr_val, state, addr, err)) {
          send_response(*id, make_text_result(err, true));
          continue;
        }
        size_t count = 20;
        if (count_val && count_val->is_number()) {
          count = static_cast<size_t>(count_val->number_value);
          if (count == 0) count = 20;
        }
        std::string output;
        if (!disassemble(state, addr, count, output, err)) {
          send_response(*id, make_text_result(err, true));
          continue;
        }
        send_response(*id, make_text_result(output));
        continue;
      }

      send_response(*id, make_text_result("Unknown tool name", true));
      continue;
    }

    send_error(*id, -32601, "Method not found");
  }

  if (state.process) {
    CloseHandle(state.process);
  }
  return 0;
}

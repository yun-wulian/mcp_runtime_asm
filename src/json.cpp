#include "json.h"

#include <cctype>
#include <charconv>
#include <sstream>
#include <stdexcept>

namespace mcpjson {

namespace {

struct Parser {
  const std::string& input;
  size_t pos = 0;
  std::string error;

  explicit Parser(const std::string& in) : input(in) {}

  void skip_ws() {
    while (pos < input.size() && std::isspace(static_cast<unsigned char>(input[pos]))) {
      pos++;
    }
  }

  bool consume(char ch) {
    skip_ws();
    if (pos < input.size() && input[pos] == ch) {
      pos++;
      return true;
    }
    return false;
  }

  bool eof() {
    skip_ws();
    return pos >= input.size();
  }

  Value parse_value() {
    skip_ws();
    if (pos >= input.size()) {
      throw std::runtime_error("Unexpected end of input");
    }

    char ch = input[pos];
    if (ch == 'n') return parse_null();
    if (ch == 't' || ch == 'f') return parse_bool();
    if (ch == '"') return parse_string();
    if (ch == '[') return parse_array();
    if (ch == '{') return parse_object();
    if (ch == '-' || std::isdigit(static_cast<unsigned char>(ch))) return parse_number();

    throw std::runtime_error("Unexpected character");
  }

  Value parse_null() {
    if (input.compare(pos, 4, "null") == 0) {
      pos += 4;
      return Value::null();
    }
    throw std::runtime_error("Invalid token (null)");
  }

  Value parse_bool() {
    if (input.compare(pos, 4, "true") == 0) {
      pos += 4;
      return Value::boolean(true);
    }
    if (input.compare(pos, 5, "false") == 0) {
      pos += 5;
      return Value::boolean(false);
    }
    throw std::runtime_error("Invalid token (bool)");
  }

  static void append_utf8(std::string& out, uint32_t codepoint) {
    if (codepoint <= 0x7F) {
      out.push_back(static_cast<char>(codepoint));
    } else if (codepoint <= 0x7FF) {
      out.push_back(static_cast<char>(0xC0 | ((codepoint >> 6) & 0x1F)));
      out.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
    } else if (codepoint <= 0xFFFF) {
      out.push_back(static_cast<char>(0xE0 | ((codepoint >> 12) & 0x0F)));
      out.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
    } else {
      out.push_back(static_cast<char>(0xF0 | ((codepoint >> 18) & 0x07)));
      out.push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
    }
  }

  static uint32_t hex4(const std::string& s, size_t start) {
    uint32_t value = 0;
    for (size_t i = 0; i < 4; i++) {
      char c = s[start + i];
      value <<= 4;
      if (c >= '0' && c <= '9') value |= (c - '0');
      else if (c >= 'a' && c <= 'f') value |= (c - 'a' + 10);
      else if (c >= 'A' && c <= 'F') value |= (c - 'A' + 10);
      else throw std::runtime_error("Invalid hex digit in \\u escape");
    }
    return value;
  }

  Value parse_string() {
    if (input[pos] != '"') throw std::runtime_error("Expected string");
    pos++;
    std::string out;

    while (pos < input.size()) {
      char ch = input[pos++];
      if (ch == '"') {
        return Value::string(out);
      }
      if (ch == '\\') {
        if (pos >= input.size()) throw std::runtime_error("Invalid escape");
        char esc = input[pos++];
        switch (esc) {
          case '"': out.push_back('"'); break;
          case '\\': out.push_back('\\'); break;
          case '/': out.push_back('/'); break;
          case 'b': out.push_back('\b'); break;
          case 'f': out.push_back('\f'); break;
          case 'n': out.push_back('\n'); break;
          case 'r': out.push_back('\r'); break;
          case 't': out.push_back('\t'); break;
          case 'u': {
            if (pos + 4 > input.size()) throw std::runtime_error("Invalid \\u escape");
            uint32_t code = hex4(input, pos);
            pos += 4;
            if (code >= 0xD800 && code <= 0xDBFF) {
              if (pos + 6 > input.size() || input[pos] != '\\' || input[pos + 1] != 'u') {
                throw std::runtime_error("Invalid surrogate pair");
              }
              pos += 2;
              uint32_t low = hex4(input, pos);
              pos += 4;
              if (low < 0xDC00 || low > 0xDFFF) {
                throw std::runtime_error("Invalid surrogate pair");
              }
              uint32_t full = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
              append_utf8(out, full);
            } else {
              append_utf8(out, code);
            }
            break;
          }
          default:
            throw std::runtime_error("Invalid escape sequence");
        }
      } else {
        out.push_back(ch);
      }
    }
    throw std::runtime_error("Unterminated string");
  }

  Value parse_number() {
    size_t start = pos;
    if (input[pos] == '-') pos++;
    while (pos < input.size() && std::isdigit(static_cast<unsigned char>(input[pos]))) pos++;
    if (pos < input.size() && input[pos] == '.') {
      pos++;
      while (pos < input.size() && std::isdigit(static_cast<unsigned char>(input[pos]))) pos++;
    }
    if (pos < input.size() && (input[pos] == 'e' || input[pos] == 'E')) {
      pos++;
      if (pos < input.size() && (input[pos] == '+' || input[pos] == '-')) pos++;
      while (pos < input.size() && std::isdigit(static_cast<unsigned char>(input[pos]))) pos++;
    }

    double value = 0.0;
    auto str = input.substr(start, pos - start);
    try {
      value = std::stod(str);
    } catch (const std::exception&) {
      throw std::runtime_error("Invalid number");
    }
    return Value::number(value);
  }

  Value parse_array() {
    if (!consume('[')) throw std::runtime_error("Expected '['");
    std::vector<Value> items;
    skip_ws();
    if (consume(']')) return Value::array(std::move(items));

    while (true) {
      items.push_back(parse_value());
      skip_ws();
      if (consume(']')) break;
      if (!consume(',')) throw std::runtime_error("Expected ',' in array");
    }
    return Value::array(std::move(items));
  }

  Value parse_object() {
    if (!consume('{')) throw std::runtime_error("Expected '{'");
    std::map<std::string, Value> items;
    skip_ws();
    if (consume('}')) return Value::object(std::move(items));

    while (true) {
      skip_ws();
      Value key = parse_string();
      skip_ws();
      if (!consume(':')) throw std::runtime_error("Expected ':' in object");
      Value val = parse_value();
      items.emplace(std::move(key.string_value), std::move(val));
      skip_ws();
      if (consume('}')) break;
      if (!consume(',')) throw std::runtime_error("Expected ',' in object");
    }
    return Value::object(std::move(items));
  }
};

std::string escape_string(const std::string& input) {
  std::string out;
  out.reserve(input.size() + 8);
  for (char c : input) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (static_cast<unsigned char>(c) < 0x20) {
          std::ostringstream oss;
          oss << "\\u" << std::hex << std::uppercase << (int)(unsigned char)c;
          out += oss.str();
        } else {
          out.push_back(c);
        }
    }
  }
  return out;
}

}  // namespace

Value Value::null() {
  Value v;
  v.type = Type::Null;
  return v;
}

Value Value::boolean(bool value) {
  Value v;
  v.type = Type::Bool;
  v.bool_value = value;
  return v;
}

Value Value::number(double value) {
  Value v;
  v.type = Type::Number;
  v.number_value = value;
  return v;
}

Value Value::string(std::string value) {
  Value v;
  v.type = Type::String;
  v.string_value = std::move(value);
  return v;
}

Value Value::array(std::vector<Value> value) {
  Value v;
  v.type = Type::Array;
  v.array_value = std::move(value);
  return v;
}

Value Value::object(std::map<std::string, Value> value) {
  Value v;
  v.type = Type::Object;
  v.object_value = std::move(value);
  return v;
}

const Value* Value::get(const std::string& key) const {
  if (type != Type::Object) return nullptr;
  auto it = object_value.find(key);
  if (it == object_value.end()) return nullptr;
  return &it->second;
}

Value* Value::get_mutable(const std::string& key) {
  if (type != Type::Object) return nullptr;
  auto it = object_value.find(key);
  if (it == object_value.end()) return nullptr;
  return &it->second;
}

bool parse(const std::string& input, Value& out, std::string& error) {
  try {
    Parser parser(input);
    out = parser.parse_value();
    if (!parser.eof()) {
      error = "Trailing characters";
      return false;
    }
    return true;
  } catch (const std::exception& ex) {
    error = ex.what();
    return false;
  }
}

std::string dump(const Value& value) {
  switch (value.type) {
    case Type::Null:
      return "null";
    case Type::Bool:
      return value.bool_value ? "true" : "false";
    case Type::Number: {
      std::ostringstream oss;
      oss.setf(std::ios::fixed);
      oss.precision(12);
      oss << value.number_value;
      std::string s = oss.str();
      s.erase(s.find_last_not_of('0') + 1);
      if (!s.empty() && s.back() == '.') s.pop_back();
      if (s.empty()) s = "0";
      return s;
    }
    case Type::String:
      return "\"" + escape_string(value.string_value) + "\"";
    case Type::Array: {
      std::string out = "[";
      bool first = true;
      for (const auto& item : value.array_value) {
        if (!first) out += ",";
        first = false;
        out += dump(item);
      }
      out += "]";
      return out;
    }
    case Type::Object: {
      std::string out = "{";
      bool first = true;
      for (const auto& kv : value.object_value) {
        if (!first) out += ",";
        first = false;
        out += "\"" + escape_string(kv.first) + "\":" + dump(kv.second);
      }
      out += "}";
      return out;
    }
  }
  return "null";
}

}  // namespace mcpjson

#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace mcpjson {

enum class Type {
  Null,
  Bool,
  Number,
  String,
  Array,
  Object
};

struct Value {
  Type type = Type::Null;
  bool bool_value = false;
  double number_value = 0.0;
  std::string string_value;
  std::vector<Value> array_value;
  std::map<std::string, Value> object_value;

  static Value null();
  static Value boolean(bool value);
  static Value number(double value);
  static Value string(std::string value);
  static Value array(std::vector<Value> value);
  static Value object(std::map<std::string, Value> value);

  bool is_null() const { return type == Type::Null; }
  bool is_bool() const { return type == Type::Bool; }
  bool is_number() const { return type == Type::Number; }
  bool is_string() const { return type == Type::String; }
  bool is_array() const { return type == Type::Array; }
  bool is_object() const { return type == Type::Object; }

  const Value* get(const std::string& key) const;
  Value* get_mutable(const std::string& key);
};

bool parse(const std::string& input, Value& out, std::string& error);
std::string dump(const Value& value);

}  // namespace mcpjson

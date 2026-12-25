// Incast Governor tools - shared command line parsing helpers.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#ifndef INCAST_TOOLS_COMMAND_LINE_HPP
#define INCAST_TOOLS_COMMAND_LINE_HPP

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "incast/core.hpp"
#include "incast/ids.hpp"

namespace incast::tools {

// The largest value an option read with i64() can carry.
inline constexpr std::uint64_t kMaxSigned =
    static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());

// The largest number of milliseconds that can still be added to a clock in nanoseconds.
inline constexpr std::uint64_t kMaxMilliseconds = kMaxSigned / 1'000'000 / 2;

// Split command line flags of the form --name value and --flag.
struct Arguments {
    std::vector<std::string> tokens{};

    [[nodiscard]] bool has(std::string_view name) const {
        for (const auto& token : tokens) {
            if (token == name) return true;
        }
        return false;
    }

    [[nodiscard]] std::optional<std::string> value(std::string_view name) const {
        for (std::size_t index = 0; index + 1 < tokens.size(); ++index) {
            if (tokens[index] == name) return tokens[index + 1];
        }
        return std::nullopt;
    }

    [[nodiscard]] std::uint64_t u64(std::string_view name, std::uint64_t fallback) const {
        const auto raw = value(name);
        if (!raw) return fallback;
        const auto parsed = parse_u64(*raw);
        return parsed ? *parsed : fallback;
    }

    [[nodiscard]] std::int64_t i64(std::string_view name, std::int64_t fallback) const {
        const auto raw = value(name);
        if (!raw) return fallback;
        const auto parsed = parse_i64(*raw);
        return parsed ? *parsed : fallback;
    }
};

// One option a program knows: a switch, a text, or a whole number inside its bounds.
struct Option {
    enum class Kind { Switch, Text, Number };
    std::string_view name{};
    Kind kind = Kind::Switch;
    std::uint64_t minimum = 0;
    std::uint64_t maximum = 0;
};

[[nodiscard]] constexpr Option flag(std::string_view name) { return Option{name, Option::Kind::Switch, 0, 0}; }

[[nodiscard]] constexpr Option text(std::string_view name) { return Option{name, Option::Kind::Text, 0, 0}; }

[[nodiscard]] constexpr Option number(std::string_view name, std::uint64_t minimum, std::uint64_t maximum) {
    return Option{name, Option::Kind::Number, minimum, maximum};
}

// Compares a command line with the options of a program and collects the words that belong to no
// option. Returns what is wrong with it, or an empty text. After an empty text every number the
// program reads is the one that was written, and it lies inside its bounds.
[[nodiscard]] inline std::string check_arguments(const Arguments& arguments, const std::vector<Option>& options,
                                                 std::size_t most_words, std::vector<std::string>& words) {
    const auto find = [&options](const std::string& token) {
        return std::find_if(options.begin(), options.end(),
                            [&token](const Option& option) { return token == option.name; });
    };
    words.clear();
    std::vector<std::string_view> seen;
    for (std::size_t index = 0; index < arguments.tokens.size(); ++index) {
        const std::string& token = arguments.tokens[index];
        if (token.rfind("--", 0) != 0) {
            if (words.size() == most_words) return "unexpected word \"" + token + "\"";
            words.push_back(token);
            continue;
        }
        const auto option = find(token);
        if (option == options.end()) return "unknown option " + token;
        if (std::find(seen.begin(), seen.end(), option->name) != seen.end()) {
            return token + " is given more than once";
        }
        seen.push_back(option->name);
        if (option->kind == Option::Kind::Switch) continue;
        index += 1;
        if (index == arguments.tokens.size() || arguments.tokens[index].empty() ||
            find(arguments.tokens[index]) != options.end()) {
            return token + " needs a value";
        }
        if (option->kind != Option::Kind::Number) continue;
        const std::string& raw = arguments.tokens[index];
        const auto parsed = parse_u64(raw);
        if (!parsed || *parsed < option->minimum || *parsed > option->maximum) {
            return token + " expects a whole number from " + std::to_string(option->minimum) + " to " +
                   std::to_string(option->maximum) + ", not \"" + raw + "\"";
        }
    }
    return {};
}

[[nodiscard]] inline Arguments parse_arguments(int argc, char** argv, int first_index = 1) {
    Arguments arguments{};
    for (int index = first_index; index < argc; ++index) {
        arguments.tokens.emplace_back(argv[index]);
    }
    return arguments;
}

// True once everything printed so far has left the program: a full disk or a closed pipe only
// shows here.
[[nodiscard]] inline bool output_written() { return std::fflush(stdout) == 0 && std::ferror(stdout) == 0; }

}  // namespace incast::tools

#endif  // INCAST_TOOLS_COMMAND_LINE_HPP

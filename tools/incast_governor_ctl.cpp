// Incast Governor control client: status, epoch advance, revoke and shutdown.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include <cstdio>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "command_line.hpp"
#include "incast/coordinator.hpp"

namespace {

std::optional<incast::ControlOpcode> parse_command(std::string_view text) {
    using incast::ControlOpcode;
    if (text == "status") return ControlOpcode::Status;
    if (text == "advance-epoch") return ControlOpcode::AdvanceEpoch;
    if (text == "revoke-all") return ControlOpcode::RevokeAll;
    if (text == "shutdown") return ControlOpcode::Shutdown;
    return std::nullopt;
}

}  // namespace

// Exit codes: 0 done, 1 wrong command line, 2 no answer, 3 refused, 4 answered, but the answer could
// not be written.
int main(int argc, char** argv) {
    using namespace incast;
    const tools::Arguments arguments = tools::parse_arguments(argc, argv);
    const std::vector<tools::Option> options{
        tools::number("--port", 1, 65'535), tools::text("--token"), tools::text("--reason"),
        tools::flag("--help")};
    // The command and its reason.
    std::vector<std::string> words;
    const std::string problem = tools::check_arguments(arguments, options, 2, words);
    if (!problem.empty()) {
        std::fprintf(stderr, "incast-governor-ctl: %s\n", problem.c_str());
        return 1;
    }
    if (arguments.has("--help") || !arguments.has("--port")) {
        std::puts("incast-governor-ctl --port N [--token T] <status|advance-epoch|revoke-all|shutdown> [reason]");
        return arguments.has("--help") && tools::output_written() ? 0 : 1;
    }

    ControlRequest request{};
    request.token = arguments.value("--token").value_or("incast-control");
    request.argument = arguments.value("--reason").value_or("control");

    if (words.empty()) {
        std::fprintf(stderr, "missing control command\n");
        return 1;
    }
    const auto opcode = parse_command(words.front());
    if (!opcode) {
        std::fprintf(stderr, "unknown control command: %s\n", words.front().c_str());
        return 1;
    }
    request.opcode = *opcode;
    if (words.size() > 1) {
        // Status takes no reason, and a second command is not one.
        if (*opcode == ControlOpcode::Status || parse_command(words[1]) || arguments.has("--reason")) {
            std::fprintf(stderr, "unexpected word after %s: %s\n", words.front().c_str(), words[1].c_str());
            return 1;
        }
        request.argument = words[1];
    }

    auto response = send_control(static_cast<std::uint16_t>(arguments.u64("--port", 0)), request);
    if (!response) {
        std::fprintf(stderr, "control request failed: %s\n", response.error().detail.c_str());
        return 2;
    }
    std::printf("ok=%s epoch=%llu leases=%llu accepted=%llu rejected=%llu detail=%s\n",
                response.value().ok ? "true" : "false",
                static_cast<unsigned long long>(response.value().epoch.value()),
                static_cast<unsigned long long>(response.value().lease_count),
                static_cast<unsigned long long>(response.value().decisions_accepted),
                static_cast<unsigned long long>(response.value().decisions_rejected),
                response.value().detail.c_str());
    if (!tools::output_written()) {
        std::fprintf(stderr, "the answer (ok=%s) could not be written\n", response.value().ok ? "true" : "false");
        return 4;
    }
    return response.value().ok ? 0 : 3;
}

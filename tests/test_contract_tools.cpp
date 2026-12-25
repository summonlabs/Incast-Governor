// Incast Governor - the programs and the synthetic evidence keep their documented promises.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#if defined(_WIN32) && !defined(NOMINMAX)
#define NOMINMAX
#endif

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "incast/core.hpp"
#include "incast/detect.hpp"
#include "incast/durable.hpp"
#include "incast/model.hpp"
#include "incast/policy.hpp"
#include "incast/synthetic.hpp"
#include "incast/transport.hpp"
#include "process_harness.hpp"
#include "test_framework.hpp"

#if !defined(_WIN32)
#include <fcntl.h>
#endif

namespace {

using namespace incast;

[[nodiscard]] FanInMetrics metrics_of(const synthetic::FanInSpec& spec) {
    const auto bundle = synthetic::build(spec);
    return classify(bundle, make_default_policy(), detect_collisions(bundle)).metrics;
}

}  // namespace

// ---------------------------------------------------------------------------
// Synthetic evidence.
// ---------------------------------------------------------------------------

IG_TEST(contract_tools, synthetic_queue_pressure_is_the_requested_one) {
    for (const std::uint64_t capacity : {std::uint64_t{10'000}, std::uint64_t{4u << 20}, std::uint64_t{999'999'937}}) {
        for (std::uint32_t requested = 0; requested <= 10'000; requested += 25) {
            auto spec = synthetic::synchronized_burst(16);
            spec.queue_capacity = Bytes{capacity};
            spec.queue_pressure_bp = requested;
            IG_CHECK_EQ(metrics_of(spec).queue_pressure_bp.value(), requested);
        }
    }
}

IG_TEST(contract_tools, synthetic_pressure_of_a_very_large_queue_is_not_lost) {
    auto spec = synthetic::synchronized_burst(16);
    spec.queue_capacity = Bytes{std::uint64_t{1} << 62};
    spec.queue_pressure_bp = 5'000;
    const auto bundle = synthetic::build(spec);
    IG_REQUIRE(bundle.queues.size() == 1);
    IG_CHECK(bundle.queues.front().occupancy.count() == std::uint64_t{1} << 61);
}

IG_TEST(contract_tools, synthetic_spread_is_the_requested_one) {
    for (const std::uint32_t senders : {3u, 64u, 256u, 1'000u}) {
        for (const std::int64_t requested : {std::int64_t{20'000}, std::int64_t{50'000}, std::int64_t{900'000}}) {
            for (const bool ascending : {true, false}) {
                auto spec = synthetic::synchronized_burst(senders);
                spec.arrival_spread = Duration{requested};
                spec.arrivals_ascending = ascending;
                IG_CHECK_EQ(metrics_of(spec).arrival_spread.nanos(), requested);
            }
        }
    }
}

IG_TEST(contract_tools, synthetic_bytes_follow_the_window) {
    for (const std::int64_t width : {std::int64_t{100'000}, std::int64_t{1'000'000}, std::int64_t{10'000'000}}) {
        auto spec = synthetic::synchronized_burst(8);
        spec.window_width = Duration{width};
        const auto bundle = synthetic::build(spec);
        IG_REQUIRE(bundle.senders.size() == 8);
        // One byte per nanosecond.
        IG_CHECK_EQ(bundle.senders.front().transferred.count(), static_cast<std::uint64_t>(width));
    }
}

IG_TEST(contract_tools, synthetic_saturation_holds_without_senders) {
    synthetic::FanInSpec spec{};
    spec.senders = 0;
    spec.mark_population_saturated = true;
    IG_CHECK(synthetic::build(spec).fan_in_stamp.truncated);
}

IG_TEST(contract_tools, synthetic_future_evidence_is_in_the_future_for_an_empty_window) {
    synthetic::FanInSpec spec{};
    spec.window_width = Duration{0};
    spec.evidence_from_future = true;
    const auto bundle = synthetic::build(spec);
    IG_CHECK(bundle.fan_in_stamp.observed_at > bundle.now);
}

IG_TEST(contract_tools, synthetic_times_do_not_wrap_around) {
    synthetic::FanInSpec spec{};
    spec.window_width = Duration{std::numeric_limits<std::int64_t>::max()};
    spec.arrival_spread = Duration{std::numeric_limits<std::int64_t>::max() / 2};
    const auto bundle = synthetic::build(spec);
    IG_CHECK(bundle.fan_in_stamp.valid_until >= bundle.now);
    IG_REQUIRE(bundle.senders.size() == spec.senders);
    for (std::size_t index = 1; index < bundle.senders.size(); ++index) {
        IG_CHECK(bundle.senders[index].first_arrival > bundle.senders[index - 1].first_arrival);
    }
}

#if defined(INCAST_CLI_EXE) && defined(INCAST_COORDINATOR_EXE) && defined(INCAST_WORKER_EXE) && \
    defined(INCAST_CTL_EXE)

namespace {

const std::string kToken = "contract-token";

struct Result {
    int code = -1;
    std::vector<std::string> lines{};

    [[nodiscard]] bool contains(const std::string& text) const {
        return std::any_of(lines.begin(), lines.end(),
                           [&text](const std::string& line) { return line.find(text) != std::string::npos; });
    }
};

// Runs a program that ends by itself and collects both of its outputs.
[[nodiscard]] Result run(const std::string& executable, const std::vector<std::string>& arguments) {
    Result result{};
    igprocess::ChildProcess process;
    IG_REQUIRE(process.start(executable, arguments));
    std::string line;
    while (process.read_line(line) == igprocess::ReadResult::Line) result.lines.push_back(line);
    result.code = process.wait();
    return result;
}

[[nodiscard]] std::string value_of(const std::string& line, const std::string& key) {
    const std::size_t position = line.find(key);
    if (position == std::string::npos) return {};
    const std::size_t start = position + key.size();
    return line.substr(start, line.find(' ', start) - start);
}

// A folder of its own for one case of one process.
class Scratch {
public:
    explicit Scratch(const std::string& name) {
#if defined(_WIN32)
        const auto process = static_cast<unsigned long long>(GetCurrentProcessId());
#else
        const auto process = static_cast<unsigned long long>(getpid());
#endif
        path_ = std::filesystem::temp_directory_path() / ("incast-tools-" + std::to_string(process) + "-" + name);
        std::error_code error;
        std::filesystem::remove_all(path_, error);
        std::filesystem::create_directories(path_, error);
    }
    ~Scratch() {
        std::error_code error;
        std::filesystem::remove_all(path_, error);
    }
    Scratch(const Scratch&) = delete;
    Scratch& operator=(const Scratch&) = delete;

    [[nodiscard]] const std::filesystem::path& path() const { return path_; }

private:
    std::filesystem::path path_{};
};

// A coordinator process that is shut down over its control plane at the end of the case.
class CoordinatorProcess {
public:
    explicit CoordinatorProcess(const std::vector<std::string>& more = {}) {
        std::vector<std::string> arguments{"--port", "0", "--token", kToken};
        arguments.insert(arguments.end(), more.begin(), more.end());
        std::string line;
        if (!process_.start(INCAST_COORDINATOR_EXE, arguments)) return;
        if (process_.read_line(line) != igprocess::ReadResult::Line || line.rfind("ready ", 0) != 0) return;
        port_ = value_of(line, "port=");
    }
    ~CoordinatorProcess() {
        if (port_.empty()) return;
        igprocess::ChildProcess client;
        if (client.start(INCAST_CTL_EXE, {"--port", port_, "--token", kToken, "shutdown"}) && client.wait() == 0) {
            static_cast<void>(process_.wait());
        }
    }
    CoordinatorProcess(const CoordinatorProcess&) = delete;
    CoordinatorProcess& operator=(const CoordinatorProcess&) = delete;

    [[nodiscard]] bool ready() const { return !port_.empty(); }
    [[nodiscard]] const std::string& port() const { return port_; }

    [[nodiscard]] Result control(const std::vector<std::string>& words) const {
        std::vector<std::string> arguments{"--port", port_, "--token", kToken};
        arguments.insert(arguments.end(), words.begin(), words.end());
        return run(INCAST_CTL_EXE, arguments);
    }

    [[nodiscard]] std::string epoch() const {
        const Result status = control({"status"});
        return status.lines.empty() ? std::string() : value_of(status.lines.front(), "epoch=");
    }

    [[nodiscard]] std::vector<std::string> worker(const std::vector<std::string>& more) const {
        std::vector<std::string> arguments{"--port", port_};
        arguments.insert(arguments.end(), more.begin(), more.end());
        return arguments;
    }

private:
    igprocess::ChildProcess process_{};
    std::string port_{};
};

// A program whose standard output accepts nothing: a file opened for reading, or a full device.
class MuteProcess {
public:
    MuteProcess(const std::string& executable, const std::vector<std::string>& arguments) {
#if defined(_WIN32)
        SECURITY_ATTRIBUTES attributes{};
        attributes.nLength = sizeof(attributes);
        attributes.bInheritHandle = TRUE;
        HANDLE output = CreateFileA(executable.c_str(), GENERIC_READ, FILE_SHARE_READ, &attributes, OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL, nullptr);
        HANDLE errors = CreateFileA("NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &attributes,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        std::string command = igprocess::detail::quote_argument(executable);
        for (const auto& argument : arguments) command += " " + igprocess::detail::quote_argument(argument);
        std::vector<char> text(command.begin(), command.end());
        text.push_back('\0');
        STARTUPINFOA startup{};
        startup.cb = sizeof(startup);
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdOutput = output;
        startup.hStdError = errors;
        startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        PROCESS_INFORMATION information{};
        if (output != INVALID_HANDLE_VALUE && errors != INVALID_HANDLE_VALUE &&
            CreateProcessA(nullptr, text.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &startup,
                           &information) != FALSE) {
            CloseHandle(information.hThread);
            process_ = information.hProcess;
        }
        if (output != INVALID_HANDLE_VALUE) CloseHandle(output);
        if (errors != INVALID_HANDLE_VALUE) CloseHandle(errors);
#else
        std::vector<std::string> storage{executable};
        storage.insert(storage.end(), arguments.begin(), arguments.end());
        std::vector<char*> argv;
        for (auto& item : storage) argv.push_back(item.data());
        argv.push_back(nullptr);
        posix_spawn_file_actions_t actions;
        posix_spawn_file_actions_init(&actions);
        posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/full", O_WRONLY, 0);
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
        if (posix_spawn(&process_, executable.c_str(), &actions, nullptr, argv.data(), environ) != 0) process_ = -1;
        posix_spawn_file_actions_destroy(&actions);
#endif
    }
    ~MuteProcess() {
#if defined(_WIN32)
        if (process_ != nullptr) CloseHandle(process_);
#endif
    }
    MuteProcess(const MuteProcess&) = delete;
    MuteProcess& operator=(const MuteProcess&) = delete;

    // Whether the program has ended; blocks until it has when asked to.
    [[nodiscard]] bool ended(bool block) {
        if (ended_) return true;
#if defined(_WIN32)
        if (process_ != nullptr) {
            if (WaitForSingleObject(process_, block ? INFINITE : 0) != WAIT_OBJECT_0) return false;
            DWORD code = 0;
            GetExitCodeProcess(process_, &code);
            code_ = static_cast<int>(code);
        }
#else
        if (process_ > 0) {
            int status = 0;
            if (waitpid(process_, &status, block ? 0 : WNOHANG) != process_) return false;
            code_ = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        }
#endif
        ended_ = true;
        return true;
    }

    [[nodiscard]] int code() {
        static_cast<void>(ended(true));
        return code_;
    }

private:
#if defined(_WIN32)
    HANDLE process_ = nullptr;
#else
    pid_t process_ = -1;
#endif
    bool ended_ = false;
    int code_ = -1;
};

[[nodiscard]] int mute_code(const std::string& executable, const std::vector<std::string>& arguments) {
    MuteProcess process(executable, arguments);
    return process.code();
}

// Starts a coordinator that has to refuse its command line. One that serves all the same is shut
// down again.
[[nodiscard]] bool coordinator_refuses(const std::vector<std::string>& arguments) {
    igprocess::ChildProcess process;
    IG_REQUIRE(process.start(INCAST_COORDINATOR_EXE, arguments));
    std::string line;
    IG_REQUIRE(process.read_line(line) == igprocess::ReadResult::Line);
    if (line.rfind("ready ", 0) == 0) {
        static_cast<void>(run(INCAST_CTL_EXE, {"--port", value_of(line, "port="), "--token", kToken, "shutdown"}));
        static_cast<void>(process.wait());
        return false;
    }
    return process.wait() == 1;
}

}  // namespace

// ---------------------------------------------------------------------------
// incast-governor
// ---------------------------------------------------------------------------

IG_TEST(contract_tools, evaluate_answers_the_documented_example) {
    const Result result = run(INCAST_CLI_EXE, {"evaluate", "--senders", "256", "--spread-ns", "20000", "--service-bps",
                                               "40000000000", "--queue-pressure-bp", "9200", "--drops", "16", "--json"});
    IG_CHECK_EQ(result.code, 0);
    IG_REQUIRE(!result.lines.empty());
    IG_CHECK(result.lines.front().rfind("{", 0) == 0);
    IG_CHECK(result.contains("\"queue_pressure_bp\":9200"));
    IG_CHECK(result.contains("\"arrival_spread_ns\":20000"));
}

IG_TEST(contract_tools, evaluate_refuses_numbers_it_cannot_use) {
    const std::vector<std::pair<std::string, std::string>> wrong{
        {"--senders", "1x"},       {"--senders", "-1"},       {"--senders", "4294967297"},
        {"--senders", "8193"},     {"--spread-ns", "-5"},     {"--window-ns", "9223372036854775808"},
        {"--drops", "1.5"},        {"--service-bps", "0x10"}, {"--queue-pressure-bp", "10001"},
        {"--seed", "18446744073709551616"}};
    for (const auto& [option, value] : wrong) {
        const Result result = run(INCAST_CLI_EXE, {"evaluate", option, value});
        IG_CHECK_EQ(result.code, 1);
        IG_CHECK(result.contains(option));
    }
}

IG_TEST(contract_tools, evaluate_refuses_names_it_does_not_know) {
    const Result service = run(INCAST_CLI_EXE, {"evaluate", "--protected-class", "Foo"});
    IG_CHECK_EQ(service.code, 1);
    const Result state = run(INCAST_CLI_EXE, {"evaluate", "--fan-in-state", "Foo"});
    IG_CHECK_EQ(state.code, 1);
    const Result known = run(INCAST_CLI_EXE, {"evaluate", "--fan-in-state", "Stale"});
    IG_CHECK_EQ(known.code, 4);
}

IG_TEST(contract_tools, command_line_leaves_nothing_unread) {
    const std::vector<std::vector<std::string>> wrong{
        {"evaluate", "--sender", "5"},
        {"evaluate", "--senders"},
        {"evaluate", "--senders", "--json"},
        {"evaluate", "--senders", "5", "--senders", "6"},
        {"evaluate", "selftest"},
        {"version", "--json"},
        {"selftest", "--senders", "3"}};
    for (const auto& arguments : wrong) {
        const Result result = run(INCAST_CLI_EXE, arguments);
        IG_CHECK_EQ(result.code, 1);
    }
}

IG_TEST(contract_tools, help_is_not_a_failure) {
    const Result governor = run(INCAST_CLI_EXE, {"--help"});
    IG_CHECK_EQ(governor.code, 0);
    const Result control = run(INCAST_CTL_EXE, {"--help"});
    IG_CHECK_EQ(control.code, 0);
}

IG_TEST(contract_tools, output_that_cannot_be_written_is_a_failure) {
    const int version = mute_code(INCAST_CLI_EXE, {"version"});
    IG_CHECK_EQ(version, 1);
    const int selftest = mute_code(INCAST_CLI_EXE, {"selftest"});
    IG_CHECK_EQ(selftest, 1);
    const int evaluated = mute_code(INCAST_CLI_EXE, {"evaluate", "--json"});
    IG_CHECK_EQ(evaluated, 1);
}

// ---------------------------------------------------------------------------
// incast-governor-bench
// ---------------------------------------------------------------------------

#if defined(INCAST_BENCH_EXE)

IG_TEST(contract_tools, benchmark_refuses_options_it_cannot_use) {
    const std::vector<std::vector<std::string>> wrong{
        {"--events", "0"},     {"--events", "1048577"}, {"--events", "2x"},
        {"--senders", "8193"}, {"--repeats", "0"},      {"--evnts", "1"}};
    for (auto arguments : wrong) {
        // Small, should the program run all the same.
        const std::string option = arguments.front();
        if (option != "--events") arguments.insert(arguments.end(), {"--events", "1"});
        if (option != "--senders") arguments.insert(arguments.end(), {"--senders", "1"});
        const Result result = run(INCAST_BENCH_EXE, arguments);
        IG_CHECK_EQ(result.code, 1);
    }
}

IG_TEST(contract_tools, benchmark_repeats_every_combination) {
    // Three window widths and four service rates.
    const Result result = run(INCAST_BENCH_EXE, {"--events", "3", "--senders", "8", "--repeats", "4"});
    IG_CHECK_EQ(result.code, 0);
    IG_CHECK(result.contains("aggregate: 144 completed decisions"));
}

IG_TEST(contract_tools, benchmark_output_that_cannot_be_written_is_a_failure) {
    const int code = mute_code(INCAST_BENCH_EXE, {"--events", "1", "--senders", "1"});
    IG_CHECK_EQ(code, 1);
}

#if defined(NDEBUG) && !defined(__SANITIZE_ADDRESS__)
// Over a million decisions: a matter of seconds only in an optimised build without a sanitizer.
IG_TEST(contract_tools, benchmark_lease_covers_every_event) {
    const Result result = run(INCAST_BENCH_EXE, {"--events", "100200", "--senders", "1"});
    IG_CHECK_EQ(result.code, 0);
    std::size_t rows = 0;
    for (const auto& line : result.lines) {
        if (line.rfind("1 ", 0) != 0) continue;
        rows += 1;
        // The last column counts the refused decisions.
        const std::size_t end = line.find_last_not_of(' ');
        const std::size_t start = line.find_last_of(' ', end) + 1;
        IG_CHECK(line.substr(start, end - start + 1) == "0");
    }
    IG_CHECK_EQ(rows, std::size_t{12});
}
#endif

#endif  // INCAST_BENCH_EXE

// ---------------------------------------------------------------------------
// incast-governor-coordinator
// ---------------------------------------------------------------------------

IG_TEST(contract_tools, coordinator_refuses_options_it_cannot_use) {
    const std::vector<std::vector<std::string>> wrong{{"--port", "70000"},
                                                      {"--port", "1x"},
                                                      {"--port", "-1"},
                                                      {"--lease-ms", "0"},
                                                      {"--lease-ms", "-5"},
                                                      {"--lease-ms", "9223372036854775807"},
                                                      {"--max-connections", "0"},
                                                      {"--max-connections", "99999999999"},
                                                      {"--port", "0", "--port", "0"},
                                                      {"extra"}};
    for (auto arguments : wrong) {
        arguments.insert(arguments.end(), {"--token", kToken});
        IG_CHECK(coordinator_refuses(arguments));
    }
}

IG_TEST(contract_tools, coordinator_never_serves_without_the_ledger_it_was_given) {
    // Without its ledger a restarted coordinator hands out the same epochs again.
    IG_CHECK(coordinator_refuses({"--token", kToken, "--state-dir"}));
    IG_CHECK(coordinator_refuses({"--token", kToken, "--state-dirr", "somewhere"}));
}

IG_TEST(contract_tools, coordinator_that_cannot_report_its_port_does_not_serve) {
    std::string port;
    {
        IG_REQUIRE(static_cast<bool>(net::initialize()));
        net::Listener listener;
        IG_REQUIRE(static_cast<bool>(listener.bind_loopback(0)));
        port = std::to_string(listener.bound_port());
        listener.close();
    }
    MuteProcess process(INCAST_COORDINATOR_EXE, {"--port", port, "--token", kToken});
    // One that serves all the same is shut down, whenever it starts to listen.
    while (!process.ended(false)) {
        static_cast<void>(run(INCAST_CTL_EXE, {"--port", port, "--token", kToken, "shutdown"}));
    }
    IG_CHECK_EQ(process.code(), 1);
}

// ---------------------------------------------------------------------------
// incast-governor-ctl
// ---------------------------------------------------------------------------

IG_TEST(contract_tools, control_client_refuses_what_it_does_not_understand) {
    const CoordinatorProcess coordinator;
    IG_REQUIRE(coordinator.ready());
    const std::vector<std::vector<std::string>> wrong{{"status", "shutdown"},
                                                      {"status", "--tokn", "x"},
                                                      {"status", "--reason"},
                                                      {"status", "--token", kToken}};
    for (const auto& words : wrong) {
        const Result result = coordinator.control(words);
        IG_CHECK_EQ(result.code, 1);
    }
    const Result status = coordinator.control({"status"});
    IG_CHECK_EQ(status.code, 0);
    // The documented place of the reason.
    const Result advanced = coordinator.control({"advance-epoch", "maintenance"});
    IG_CHECK_EQ(advanced.code, 0);
}

IG_TEST(contract_tools, control_client_reports_an_answer_it_cannot_write) {
    const CoordinatorProcess coordinator;
    IG_REQUIRE(coordinator.ready());
    const int code = mute_code(INCAST_CTL_EXE, {"--port", coordinator.port(), "--token", kToken, "status"});
    IG_CHECK_EQ(code, 4);
}

// ---------------------------------------------------------------------------
// incast-governor-worker
// ---------------------------------------------------------------------------

IG_TEST(contract_tools, worker_scenario_keeps_the_given_options) {
    const CoordinatorProcess coordinator({"--lease-ms", "600000"});
    IG_REQUIRE(coordinator.ready());
    const std::string before = coordinator.epoch();
    IG_CHECK(!before.empty());

    const Result first = run(INCAST_WORKER_EXE,
                             coordinator.worker({"--name", "one", "--scenario", "unsynchronized", "--destination", "7",
                                                 "--cycles", "1", "--spread-ns", "20000", "--queue-pressure-bp", "9200",
                                                 "--drops", "16"}));
    IG_CHECK_EQ(first.code, 0);
    IG_CHECK(first.contains("kind=ActiveIncast"));

    // Destination 1 belongs to nobody, so its lease supersedes nothing.
    const Result second = run(INCAST_WORKER_EXE, coordinator.worker({"--name", "two", "--scenario", "unsynchronized",
                                                                     "--destination", "1", "--cycles", "1"}));
    IG_CHECK_EQ(second.code, 0);
    IG_CHECK(second.contains("kind=OrdinaryManyToOne"));
    IG_CHECK_EQ(coordinator.epoch(), before);
}

IG_TEST(contract_tools, worker_refuses_a_command_line_it_cannot_follow) {
    const CoordinatorProcess coordinator;
    IG_REQUIRE(coordinator.ready());
    const std::vector<std::vector<std::string>> wrong{{"--scenario", "synchronised-burst"},
                                                      {"--cycles", "1x"},
                                                      {"--senders", "4294967297"},
                                                      {"--destination", "-3"},
                                                      {"--state-dirr", "x"},
                                                      {"--state-dir"},
                                                      {"extra"}};
    for (const auto& arguments : wrong) {
        const Result result = run(INCAST_WORKER_EXE, coordinator.worker(arguments));
        IG_CHECK_EQ(result.code, 1);
        IG_CHECK(!result.contains("ready "));
    }
}

IG_TEST(contract_tools, worker_names_the_reason_of_a_denied_lease) {
    const CoordinatorProcess coordinator({"--lease-ms", "600000"});
    IG_REQUIRE(coordinator.ready());
    const Result holder = run(INCAST_WORKER_EXE, coordinator.worker({"--name", "one", "--destination", "5", "--cycles",
                                                                     "1", "--destination-generation", "3"}));
    IG_CHECK_EQ(holder.code, 0);
    const Result denied = run(INCAST_WORKER_EXE, coordinator.worker({"--name", "two", "--destination", "5", "--cycles",
                                                                     "1", "--destination-generation", "2"}));
    IG_CHECK_EQ(denied.code, 2);
    IG_CHECK(denied.contains("lease=denied reason=StaleEvidence"));
}

IG_TEST(contract_tools, worker_keeps_its_lease_through_a_long_sleep) {
    const CoordinatorProcess coordinator({"--lease-ms", "4000"});
    IG_REQUIRE(coordinator.ready());
    const Result result =
        run(INCAST_WORKER_EXE, coordinator.worker({"--name", "sleeper", "--cycles", "1", "--sleep-ms", "5000"}));
    IG_CHECK_EQ(result.code, 0);
    IG_CHECK(result.contains("accepted=true"));
}

IG_TEST(contract_tools, worker_journals_accepted_decisions_only) {
    const Scratch scratch("journal");
    const CoordinatorProcess coordinator({"--lease-ms", "600000"});
    IG_REQUIRE(coordinator.ready());

    igprocess::ChildProcess worker;
    IG_REQUIRE(worker.start(INCAST_WORKER_EXE,
                            coordinator.worker({"--name", "journal", "--cycles", "1000000", "--sleep-ms", "20",
                                                "--state-dir", scratch.path().string()})));
    std::string line;
    IG_REQUIRE(worker.read_line(line) == igprocess::ReadResult::Line);
    IG_REQUIRE(worker.read_line(line) == igprocess::ReadResult::Line);
    const Result revoked = coordinator.control({"revoke-all"});
    IG_CHECK_EQ(revoked.code, 0);

    std::uint64_t accepted = 0;
    while (line.find("accepted=true") != std::string::npos) {
        accepted += 1;
        IG_REQUIRE(worker.read_line(line) == igprocess::ReadResult::Line);
    }
    IG_CHECK(line.find("accepted=false") != std::string::npos);
    // The refused cycle is over once the line behind it is there.
    IG_REQUIRE(worker.read_line(line) == igprocess::ReadResult::Line);
    const bool fenced = line.rfind("fenced ", 0) == 0;
    IG_CHECK(fenced);
    if (!fenced) worker.terminate();
    IG_CHECK_EQ(worker.wait(), 3);

    DurableStore store;
    DurableConfig config{};
    config.directory = scratch.path();
    IG_REQUIRE(static_cast<bool>(store.open(config)));
    const auto report = store.recover();
    IG_REQUIRE(static_cast<bool>(report));
    IG_CHECK_EQ(report.value().state.evaluation_count, accepted);
}

IG_TEST(contract_tools, worker_reads_its_state_before_it_takes_the_lease) {
    const Scratch scratch("unusable");
    const std::filesystem::path file = scratch.path() / "file";
    {
        std::ofstream stream(file, std::ios::binary);
        stream << "not a directory";
    }
    const std::filesystem::path damaged = scratch.path() / "damaged";
    std::filesystem::create_directories(damaged);
    {
        std::ofstream stream(damaged / "governor.snapshot", std::ios::binary);
        stream << "not a snapshot";
    }

    const CoordinatorProcess coordinator({"--lease-ms", "600000"});
    IG_REQUIRE(coordinator.ready());
    const Result holder = run(INCAST_WORKER_EXE, coordinator.worker({"--name", "holder", "--cycles", "1"}));
    IG_CHECK_EQ(holder.code, 0);
    const std::string before = coordinator.epoch();
    IG_CHECK(!before.empty());
    for (const auto& directory : {file, damaged}) {
        const Result result = run(INCAST_WORKER_EXE, coordinator.worker({"--name", "claimant", "--cycles", "1",
                                                                         "--state-dir", directory.string()}));
        IG_CHECK_EQ(result.code, 1);
        IG_CHECK(!result.contains("ready "));
        // The holder of the destination was not superseded.
        IG_CHECK_EQ(coordinator.epoch(), before);
    }
}

#endif  // the programs are built

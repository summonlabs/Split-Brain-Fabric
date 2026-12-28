// Contract cases of the command line tools and the example.
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include "contract_fabric.hpp"
#include "process.hpp"
#include "sbf/net.hpp"

using namespace sbf;
using namespace sbf::test;

#if defined(SBF_CTL_EXE) && defined(SBF_EXAMPLE_EXE)
namespace {

struct Run {
  bool served = false;  // it announced itself and went on; it was then ended
  int code = -1;
  std::string output;
};

std::string text_of(const std::filesystem::path& path) {
  std::ifstream file(path, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(file), {});
}

// Runs a tool until it ends or announces that it serves.
Run run(const std::string& executable, std::vector<std::string> arguments,
        const std::filesystem::path& root, bool service = false) {
  static int counter = 0;
  const auto log = root / ("out-" + std::to_string(++counter));
  const auto announced = root / ("announce-" + std::to_string(counter));
  if (service) arguments.push_back("--announce=" + announced.string());
  Run result;
  Process process;
  CHECK(process.start(executable, arguments, log.string()));
  while (!process.exited()) {
    if (service && std::filesystem::exists(announced)) {
      result.served = true;
      process.kill();
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  if (!result.served) result.code = process.wait();
  result.output = text_of(log);
  return result;
}

}  // namespace

SBF_TEST(contract_tools, a_threshold_beyond_its_field_is_no_smaller_quorum) {
  const auto root = fresh_directory("threshold");
  const Run result = run(SBF_REGISTRY_EXE,
                         {"--dir=" + (root / "store").string(), "--witness=w0:rack-a@127.0.0.1:9",
                          "--quorum=threshold:4294967297"},
                         root, true);
  CHECK(!result.served);
  CHECK_EQ(result.code, 2);
}

SBF_TEST(contract_tools, a_number_that_is_none_is_refused) {
  const auto root = fresh_directory("numbers");
  for (const std::string option : {"--horizon=1x", "--port=70000", "--max-subjects=4294967297"}) {
    const Run result = run(SBF_WITNESS_EXE, {option}, root, true);
    CHECK(!result.served);
    CHECK_EQ(result.code, 2);
  }
}

SBF_TEST(contract_tools, an_unknown_or_repeated_option_is_refused) {
  const auto root = fresh_directory("options");
  const std::vector<std::vector<std::string>> lines{{"--horizn=50"}, {"--id=w1", "--id=w2"}};
  for (const auto& line : lines) {
    const Run result = run(SBF_WITNESS_EXE, line, root, true);
    CHECK(!result.served);
    CHECK_EQ(result.code, 2);
  }
}

SBF_TEST(contract_tools, a_mistyped_switch_does_not_drop_the_quorum) {
  Fabric fabric("mistyped");
  fabric.start();
  fabric.define("domain-a", "p1");
  const Run result = run(SBF_COORDINATOR_EXE,
                         {"--domain=domain-a", "--scope=p1", "--require-quorum=True",
                          "--registry=" + fabric.registry->endpoint().to_string()},
                         fabric.root);
  CHECK_EQ(result.code, 2);
}

SBF_TEST(contract_tools, a_start_without_its_port_leaves_the_store_unchanged) {
  const auto root = fresh_directory("port");
  net::Listener taken;
  CHECK_OK(net::Listener::listen(net::Endpoint{"127.0.0.1", 0}, taken, 4));
  const Run result = run(SBF_REGISTRY_EXE,
                         {"--dir=" + (root / "store").string(), "--witness=w0:rack-a@127.0.0.1:9",
                          "--quorum=threshold:1", "--port=" + std::to_string(taken.port())},
                         root, true);
  CHECK(!result.served);
  CHECK(result.code != 0);
  CHECK(!std::filesystem::exists(root / "store" / "sbf.journal"));
}

SBF_TEST(contract_tools, an_audit_leaves_the_store_as_it_is) {
  Fabric fabric("audit");
  fabric.start();
  fabric.define("domain-a", "p1");
  {
    Coordinator coordinator(fabric.coordinator("domain-a", "p1"));
    CHECK_OK(coordinator.connect(hello_of(ClientKind::Coordinator)));
    CoordinatorReport report;
    CHECK_OK(coordinator.mutate("switch-port", 2, report));
  }
  fabric.stop_registry();
  const auto store = fabric.root / "registry";
  std::ofstream(store / "sbf.journal", std::ios::binary | std::ios::app) << std::string("\x30\0\0\0\1", 5);
  std::ofstream(store / "sbf.fabric", std::ios::binary | std::ios::app) << std::string("\x30\0\0\0\1", 5);
  const std::string journal = text_of(store / "sbf.journal");
  const std::string effects = text_of(store / "sbf.fabric");
  const Run result = run(SBF_CTL_EXE, {"audit", "--dir=" + store.string(), "--store=contract-store"}, fabric.root);
  CHECK_EQ(result.code, 0);
  CHECK(result.output.find("AUDIT OK") != std::string::npos);
  CHECK(result.output.find("torn_tail=1") != std::string::npos);
  CHECK(text_of(store / "sbf.journal") == journal);
  CHECK(text_of(store / "sbf.fabric") == effects);
}

SBF_TEST(contract_tools, the_example_deletes_nothing_that_is_not_its_own) {
  const auto root = fresh_directory("example");
  const auto temporary = root / "tmp";
  std::filesystem::create_directories(temporary / "sbf-example");
  std::ofstream(temporary / "sbf-example" / "mine.txt") << "mine";
#ifdef _WIN32
  _putenv_s("TMP", temporary.string().c_str());
  _putenv_s("TEMP", temporary.string().c_str());
#else
  ::setenv("TMPDIR", temporary.string().c_str(), 1);
#endif
  const Run result = run(SBF_EXAMPLE_EXE, {}, root);
  CHECK_EQ(result.code, 0);
  CHECK(std::filesystem::exists(temporary / "sbf-example" / "mine.txt"));
  std::size_t entries = 0;
  for (const auto& entry : std::filesystem::directory_iterator(temporary)) {
    (void)entry;
    ++entries;
  }
  CHECK_EQ(entries, std::size_t{1});
  std::error_code ec;
  std::filesystem::remove_all(root, ec);
}
#endif
SBF_TEST_MAIN

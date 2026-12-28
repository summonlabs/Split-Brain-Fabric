#pragma once
// A registry and its witnesses in this process, shared by the contract suites.

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "fixtures.hpp"
#include "sbf/coordinator.hpp"
#include "sbf/registry.hpp"
#include "sbf/witness.hpp"
#include "test_harness.hpp"

namespace sbf::test {

inline std::filesystem::path fresh_directory(const std::string& name) {
  const auto path = temp_root() / name;
  std::error_code ec;
  std::filesystem::remove_all(path, ec);
  std::filesystem::create_directories(path, ec);
  return path;
}

inline RegistryConfig registry_config(std::uint32_t threshold = 1, std::size_t witnesses = 2) {
  RegistryConfig config;
  config.store_id = StoreId::make("contract-store");
  config.node = NodeId::make("registry-1");
  config.lease_horizon_steps = Step{100000};
  config.policy = policy_of(witnesses, QuorumMode::ThresholdDistinctWitnesses, threshold);
  return config;
}

struct Fabric {
  std::filesystem::path root;
  std::vector<std::unique_ptr<WitnessService>> witnesses;
  std::unique_ptr<RegistryService> registry;
  RegistryConfig config = registry_config();
  std::uint64_t witness_horizon = 100000;

  explicit Fabric(const std::string& name) : root(fresh_directory(name)) {}
  Fabric(const Fabric&) = delete;
  Fabric& operator=(const Fabric&) = delete;

  ~Fabric() {
    stop_registry();
    for (auto& witness : witnesses) {
      witness->stop();
      witness->join();
    }
  }

  bool start_registry() {
    registry = std::make_unique<RegistryService>();
    StoreRecoveryReport report;
    CHECK_OK(registry->open(config, root / "registry", report));
    CHECK_OK(registry->bind(net::Endpoint{"127.0.0.1", 0}));
    registry->start();
    return registry->endpoint().port != 0;
  }

  void stop_registry() {
    if (!registry) return;
    registry->stop();
    registry->join();
    registry.reset();
  }

  void start() {
    for (const auto& slot : config.policy.quorum.witnesses) {
      WitnessConfig witness;
      witness.witness = slot.witness;
      witness.fault_domain = slot.fault_domain;
      witness.attestation_horizon_steps = witness_horizon;
      auto service = std::make_unique<WitnessService>();
      CHECK_OK(service->configure(witness));
      CHECK_OK(service->bind(net::Endpoint{"127.0.0.1", 0}));
      service->start();
      witnesses.push_back(std::move(service));
    }
    CHECK(start_registry());
  }

  void define(std::string_view domain, std::string_view csv) {
    DomainDefinition definition;
    definition.domain = DomainId::make(domain);
    definition.node = NodeId::make("coordinator");
    definition.policy = config.policy.policy;
    definition.scope = Scope::try_parse(csv).value_or(Scope{});
    CHECK_OK(registry->define_domain(definition));
  }

  CoordinatorConfig coordinator(std::string_view domain, std::string_view csv) const {
    CoordinatorConfig out;
    out.node = NodeId::make("coordinator");
    out.domain = DomainId::make(domain);
    out.scope = Scope::try_parse(csv).value_or(Scope{});
    out.registry = registry->endpoint();
    for (std::size_t i = 0; i < witnesses.size(); ++i) {
      out.witnesses.emplace_back(config.policy.quorum.witnesses[i].witness,
                                 config.policy.quorum.witnesses[i].fault_domain,
                                 witnesses[i]->endpoint());
    }
    return out;
  }
};

inline HelloRequest hello_of(ClientKind kind) {
  HelloRequest hello;
  hello.node = NodeId::make("client");
  hello.kind = kind;
  hello.client_protocol = kFrameVersion;
  return hello;
}

}  // namespace sbf::test

// Contract cases of the coordinator and of the client side of both protocols.
#include <string>
#include <thread>
#include <vector>

#include "contract_fabric.hpp"
#include "sbf/net.hpp"
#include "sbf/protocol.hpp"

using namespace sbf;
using namespace sbf::test;

SBF_TEST(contract_coordinator, a_long_run_keeps_its_authority) {
  Fabric fabric("long-run");
  fabric.witness_horizon = 40;  // far fewer steps than the run takes
  fabric.start();
  fabric.define("domain-a", "p1");
  Coordinator coordinator(fabric.coordinator("domain-a", "p1"));
  CHECK_OK(coordinator.connect(hello_of(ClientKind::Coordinator)));
  CoordinatorReport report;
  CHECK_OK(coordinator.mutate("switch-port", 100, report));
  CHECK_EQ(report.applied, std::uint64_t{100});
  CHECK(report.holds_authority);
}

SBF_TEST(contract_coordinator, a_refused_acquisition_is_not_reported_as_unreachable) {
  Fabric fabric("refused");
  fabric.start();
  Coordinator coordinator(fabric.coordinator("domain-nobody-defined", "p1"));
  CHECK_OK(coordinator.connect(hello_of(ClientKind::Coordinator)));
  CoordinatorReport report;
  CHECK(!coordinator.mutate("switch-port", 1, report).is_ok());
  CHECK_EQ(report.unreachable, std::uint64_t{0});
  CHECK_EQ(report.refused, std::uint64_t{1});
}

SBF_TEST(contract_coordinator, an_answer_to_another_request_is_not_taken) {
  net::Listener listener;
  CHECK_OK(net::Listener::listen(net::Endpoint{"127.0.0.1", 0}, listener, 4));
  std::thread server([&listener]() {
    net::Socket peer;
    if (!listener.accept(peer).is_ok()) return;
    FrameDecoder decoder;
    std::vector<Frame> frames;
    for (int answered = 0; answered < 2;) {
      std::string chunk;
      std::size_t read = 0;
      if (!peer.read_some(chunk, 65536, read).is_ok() || read == 0) return;
      if (!decoder.push(chunk, frames).is_ok()) return;
      for (const Frame& frame : frames) {
        Frame reply;
        reply.header.request_id = frame.header.request_id;
        if (frame.header.type == MessageType::HelloRequest) {
          HelloResponse response;
          response.status = Status::ok();
          response.session = SessionId{1};
          response.boot = BootId{1};
          response.incarnation = IncarnationId{2};
          response.server_protocol = kFrameVersion;
          response.server_identity = "server";
          response.first_request = RequestId{1};
          reply.header.type = MessageType::HelloResponse;
          reply.payload = encode(response);
        } else {
          InspectResponse response;
          response.status = Status::ok();
          response.report = "an older report";
          reply.header.type = MessageType::InspectResponse;
          reply.header.request_id = RequestId{frame.header.request_id.value() + 7};
          reply.payload = encode(response);
        }
        if (!peer.write_all(encode_frame(reply)).is_ok()) return;
        ++answered;
      }
      frames.clear();
    }
    std::string rest;
    std::size_t read = 0;
    (void)peer.read_some(rest, 1, read);
  });
  {
    RegistryClient client;
    CHECK_OK(client.connect(listener.endpoint(), hello_of(ClientKind::Operator)));
    InspectResponse response;
    CHECK(!client.inspect(DomainId::make("d"), Scope::try_parse("p1").value(), IncarnationId{}, response).is_ok());
    CHECK(!client.connected());
  }
  server.join();
}

SBF_TEST(contract_coordinator, the_bound_of_requests_counts_within_one_session) {
  Fabric fabric("reconnect");
  fabric.start();
  RegistryClient client;
  for (int session = 0; session < 3; ++session) {
    CHECK_OK(client.connect(fabric.registry->endpoint(), hello_of(ClientKind::Operator)));
    InspectResponse response;
    CHECK_OK(client.inspect(DomainId::make("d"), Scope::try_parse("p1").value(), IncarnationId{}, response));
    CHECK_EQ(client.requests_sent(), std::uint64_t{1});
  }
}
SBF_TEST_MAIN

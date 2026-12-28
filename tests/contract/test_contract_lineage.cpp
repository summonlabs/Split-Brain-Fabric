// Contract cases of the lineage, the reconciliation, the fence table and the audit.
#include <string>
#include <vector>

#include "fixtures.hpp"
#include "sbf/audit.hpp"
#include "sbf/fabric_store.hpp"
#include "sbf/fence.hpp"
#include "sbf/lineage.hpp"
#include "test_harness.hpp"

using namespace sbf;
using namespace sbf::test;

namespace {

EpochGrant grant_of(std::uint64_t id, std::string_view domain, std::uint64_t epoch,
                    std::uint64_t incarnation) {
  EpochGrant grant;
  grant.id = GrantId{id};
  grant.domain = DomainId::make(domain);
  grant.extents = Scope::try_parse("p1").value_or(Scope{});
  grant.scope = grant.extents.digest();
  grant.epoch = Epoch{epoch};
  grant.incarnation = IncarnationId{incarnation};
  grant.boot = BootId{incarnation};
  grant.fence_token = FenceToken{id};
  grant.opened_at = Step{id};
  grant.registry_sequence = Sequence{id};
  return grant;
}

Scope numbered(std::size_t first, std::size_t count) {
  std::vector<ExtentId> extents;
  for (std::size_t i = 0; i < count; ++i) {
    extents.push_back(ExtentId::make("x" + std::to_string(first + i)));
  }
  Scope scope;
  CHECK_OK(Scope::make(extents, scope));
  return scope;
}

MutationRecord effect(std::uint64_t sequence, std::string_view domain, std::uint64_t epoch,
                      std::uint64_t incarnation, std::uint64_t token) {
  MutationRecord record;
  record.store_sequence = Sequence{sequence};
  record.domain = DomainId::make(domain);
  record.scope = Scope::try_parse("p1").value_or(Scope{});
  record.epoch = Epoch{epoch};
  record.incarnation = IncarnationId{incarnation};
  record.grant = GrantId{token};
  record.fence_token = FenceToken{token};
  record.committed_at = Step{sequence};
  record.operation = "switch-port";
  record.record_digest = compute_record_digest(record);
  return record;
}

}  // namespace

SBF_TEST(contract_lineage, the_epoch_of_a_quiet_domain_is_never_forgotten) {
  LineageTable lineage;
  CHECK_OK(lineage.open_grant(grant_of(1, "quiet", 5, 2)));
  CHECK_OK(lineage.close_grant(GrantId{1}, GrantState::Closed, Reason::None, Step{2}));
  for (std::uint64_t i = 2; i < limits::kMaxLineageEntries + 20; ++i) {
    if (!lineage.open_grant(grant_of(i, "busy", i, i)).is_ok()) CHECK(false);
    if (!lineage.close_grant(GrantId{i}, GrantState::Closed, Reason::None, Step{i}).is_ok()) CHECK(false);
  }
  CHECK_EQ(lineage.max_epoch(DomainId::make("quiet")).value(), std::uint64_t{5});
  CHECK(lineage.grants().size() <= limits::kMaxLineageEntries);
}

SBF_TEST(contract_lineage, a_closed_epoch_is_never_opened_again) {
  LineageTable lineage;
  CHECK_OK(lineage.open_grant(grant_of(1, "d", 3, 2)));
  CHECK_OK(lineage.close_grant(GrantId{1}, GrantState::Fenced, Reason::ExtentFenced, Step{2}));
  CHECK_OUTCOME(lineage.open_grant(grant_of(2, "d", 3, 8)), Outcome::Stale);
}

SBF_TEST(contract_lineage, two_holders_of_one_epoch_are_a_conflict_of_the_histories) {
  const ReconciliationResult result =
      reconcile({grant_of(5, "d", 3, 7)}, {grant_of(6, "d", 3, 9)});
  CHECK(result.outcome == Outcome::Conflict);
  CHECK(result.requires_operator);
  CHECK_EQ(result.merged_history.size(), std::size_t{2});
}

SBF_TEST(contract_lineage, an_ended_grant_stays_ended_in_the_merged_history) {
  const EpochGrant open = grant_of(5, "d", 3, 7);
  EpochGrant fenced = open;
  fenced.state = GrantState::Fenced;
  fenced.closed_at = Step{9};
  const ReconciliationResult result = reconcile({open}, {fenced});
  CHECK_EQ(result.merged_history.size(), std::size_t{1});
  CHECK(result.merged_history.front().state == GrantState::Fenced);
}

SBF_TEST(contract_lineage, a_full_fence_table_still_fences_what_it_holds) {
  FenceTable table;
  for (std::size_t i = 0; i < 16; ++i) {
    CHECK_OK(table.adopt(numbered(i * 256, 256), FenceToken{i + 1}, Epoch{1}, IncarnationId{2},
                         GrantId{i + 1}, Step{1}));
  }
  FenceRecord record;
  record.token = FenceToken{100};
  record.domain = DomainId::make("d");
  record.fenced_epoch = Epoch{1};
  record.fenced_incarnation = IncarnationId{2};
  record.issued_at = Step{2};
  CHECK_OK(table.apply(record, numbered(0, 256)));
  CHECK_EQ(table.high_water(ExtentId::make("x0")).value(), std::uint64_t{100});
  CHECK_OK(table.adopt(numbered(0, 256), FenceToken{101}, Epoch{2}, IncarnationId{3}, GrantId{99},
                       Step{3}));
}

SBF_TEST(contract_lineage, every_fenced_incarnation_is_remembered) {
  FenceTable table;
  const Scope scope = numbered(0, 1);
  const std::uint64_t count = limits::kMaxFenceRecords + 10;
  for (std::uint64_t i = 1; i <= count; ++i) {
    FenceRecord record;
    record.token = FenceToken{i};
    record.domain = DomainId::make("d");
    record.fenced_epoch = Epoch{i};
    record.fenced_incarnation = IncarnationId{i};
    record.issued_at = Step{i};
    if (!table.apply(record, scope).is_ok()) CHECK(false);
  }
  CHECK(table.incarnation_fenced(IncarnationId{1}));
  CHECK(table.incarnation_fenced(IncarnationId{count}));
  CHECK(table.epoch_fenced(DomainId::make("d"), Epoch{count}));
}

SBF_TEST(contract_lineage, a_handover_to_another_domain_is_no_fence_escape) {
  const AuditReport report =
      audit_fabric_history({effect(1, "domain-a", 5, 2, 1), effect(2, "domain-b", 1, 3, 2)});
  CHECK_EQ(report.fence_escapes, std::uint64_t{0});
  CHECK_EQ(report.findings_total, std::uint64_t{0});
  CHECK(report.mutually_exclusive_effect_history);
}

SBF_TEST(contract_lineage, a_damaged_effect_record_is_no_clean_audit) {
  MutationRecord damaged = effect(1, "domain-a", 1, 2, 1);
  damaged.operation = "another-port";
  const AuditReport report = audit_fabric_history({damaged});
  CHECK_EQ(report.findings_total, std::uint64_t{1});
  CHECK(!report.status.is_ok());
}
SBF_TEST_MAIN

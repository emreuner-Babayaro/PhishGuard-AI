# Phase 11 v1.1 response to AI-assisted review (2026-12-30)

The reviewer (Claude) examined only the initial five-file patch, stated no
real data or models had been used, and returned a BLOCK recommendation.
This is not independent peer review or evidence of real-data performance.
This amendment was prepared before any Phase 11 real-data run.

- B1: The exact previous phase10.py was examined. Its fit_and_freeze
  receives only fit/calibration frames and writes exactly one
  freeze_before_tests.json before returning its models, freeze and
  calibration table. The same file had been overwritten in v1.0, so no
  unexpected extra file is produced by that unchanged helper. Nevertheless,
  v1.1 isolates its output in development_replay, checks the expected
  inventory and returned record before inference, preserves unexpected
  files and transfers only the duplicate freeze's content and hash to the
  final freeze. After verification only the known duplicate is removed.
- B2: v1.1 captures and verifies code/protocol/review-pin hashes before
  loading data; records them in the partial freeze before fitting; checks
  them before fit, before target scoring, before manifest creation and
  finalization. Separately generated review-pin JSON is shipped alongside
  the source and protocol. This is an integrity/reproducibility record,
  not proof of peer review or tamper-proof registration.
- Added class-specific single-row domain count and anonymous largest-1%
  class-row share alongside error-volume concentration; clarified the
  separate ranking denominators. No named domains or row-level values.
- Added synthetic orchestration, tamper, retry, acknowledgement and
  concentration checks. The real project requires the unchanged pinned
  Python/numerical environment; local synthetic checks do not establish
  real Phase 11 execution or Windows behavior.

Supporting prior helper identities (unchanged):
- phase10.py: 3f03a57c8ce5a47f4b8cda0c69331b88434de8a6a5f325fdd8b2400c9eccb419
- phase9_evaluate.py: 280261597bd1f87d46da3cd08508a37c9226655dd078d00c9f4a57d3b767a0db
- phase5.py: 6f042d18e77e0ffe3cfc8465a2fe44c71c695a33c46f52060b8e4f68df0960e2
- phase6.py: 4f1e62ed2306574d98c4d018721e516bd8f4b02bc9432fafd9826d147ce93b21

The previous phase9_evaluate.load_reviewed checks prior code/protocol,
pinned versions, release identity and all reconstructed cohort aggregates
and test memberships against the original audit. The previous phase5
fit_weights uses only given development labels/sources; forest() sets the
fixed model parameters. The previous phase6.threshold_for_cap uses only
benign calibration scores, nextafter tie exclusion, and its measurements
uses the same score >= threshold decision convention. These observations
are from source inspection, not independent model reproduction.

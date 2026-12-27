# Correlate defensive fixture and detection evidence

`defense.soc_purple_review.correlate_fixture` joins one reviewed W47 step to the same scenario in threat-control coverage, an asset's mapped signal and detection, and one catalogued positive or negative synthetic replay case. Supply the plan and input digests through trusted fixture configuration. Use only synthetic coverage and event inputs. The rule model is evaluated by the existing local Sigma replay harness.

The outcome lists telemetry and detection mapping gaps, unsupported replay conditions and expectation mismatches. A successful result establishes the fixture linkage and local replay result. Target SIEM behavior, live detection coverage and mitigation effectiveness require independent operational evidence.

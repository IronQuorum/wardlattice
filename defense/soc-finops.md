# SOC economics and FinOps

`defense.soc_finops.assess_period` estimates cost from a tenant-selected rate card and typed metering inputs. Add rates for individual resources and aggregate usage by cost center and meter for the period. The usage record binds the rate card digest. Rates, costs and budget use integer millionths of one currency. The supported units cover compute, storage, requests, tokens and analyst time.

Provide separately metered usage and forecast usage. The result shows the row counts and calculated cost for each, with budget comparison and source digests. Review the completeness of metering independently. The report is an offline estimate and performs no currency conversion, billing or resource changes.

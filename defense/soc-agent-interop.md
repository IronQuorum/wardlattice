# Offline SOC agent interoperability

The local adapter accepts one case-read or review-recommendation operation as a plain API envelope, an [MCP 2025-06-18](https://modelcontextprotocol.io/specification/2025-06-18/server/tools) tools/call request, or an [A2A 0.3](https://a2a-protocol.org/v0.3.0/specification/) message/send carrying one data part. All shapes feed the existing signed capability and autonomy gates. Results contain the decision, capability and receipt digest without case evidence or credentials.

Use `scripts/review_soc_interop.py --protocol mcp --envelope REQUEST --cases CASE_DB --participants PARTICIPANT_DB --capability-policy CAPABILITY --autonomy-policy AUTONOMY --tenant TENANT --at TIMESTAMP`. The tests show the exact supported shapes. This is a bounded local adapter for one operation. Session negotiation, authentication transport, streaming and complete protocol conformance are deployment work.

# Portable fixture validation evidence

`defense.soc_validation_exchange.export_sarif` converts the synthetic lab result into a small SARIF 2.1.0 document. The adapter emits a run and two named check types. Results include fixture counts and evidence hashes. Keep timestamps, internal identifiers, paths and journal contents in the source report under internal evidence custody.

`verify_sarif_readback` compares the consumer's returned document to a fresh projection of the trusted source report. Keep the source anchored independently before using the readback. Authenticate the consumer separately. This adapter supports one location-free SARIF export shape. Verify any target importer or code-scanning integration separately.

[OASIS SARIF 2.1.0 specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html)

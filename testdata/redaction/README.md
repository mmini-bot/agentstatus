# Redaction corpus

This directory holds the known-bad and known-good redaction corpus described
in DESIGN-v2 section 8. All entries are synthetic and contain no real secrets.

- `bad/` contains secrets in every supported format plus split-line,
  URL-encoded, base64-wrapped, zero-width-padded and mixed-case variants. Each
  file must be rejected as a whole field.
- `good/` contains realistic summaries that must be accepted. The file
  `good/baseline.txt` records the accepted baseline; dropping below it fails
  the corpus test.

Any vendor-shaped sample uses obviously invalid checksums or synthetic
placeholder characters. A redaction bug report should add an entry here before
the fix is merged.

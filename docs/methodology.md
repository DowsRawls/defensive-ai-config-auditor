# Evaluation protocol

The benchmark contains 174 synthetic cases across nine formats. The default development split combines 12 original scenarios and 144 paired regression examples. Each policy has a positive and a neutral example in the regression split. The holdout split contains 18 separately authored multi-setting and formatting scenarios. Keep it separate from implementation regression tests. Its labels are public and have not undergone independent expert review. All scores measure agreement with this corpus only.

```bash
da-config-audit validate benchmark
da-config-audit benchmark --split development
da-config-audit benchmark --split holdout
da-config-audit benchmark --split control
da-config-audit benchmark --split all --predictions examples/predictions.json
da-config-audit benchmark --split holdout --limit 2 --ollama-model llama3.2:latest --ollama-model qwen3:8b
```

The benchmark accepts an optional directory and repeated prediction paths. Each file stem names a run. Provide only IDs from the selected split. The bundled example is deliberately incomplete. A run records the selected case hash, package and rule versions, prompt version, sampling settings, UTC timestamp, model IDs, structured predictions and per-case timing. Freeze exact model builds separately when tags may change. Repeating an inference run need not produce identical responses.

## Counting

Within each case the evaluator compares sets of rule IDs. A rule repeated for multiple services counts once for this metric. CLI reports retain distinct targets. Precision is TP/(TP+FP), recall is TP/(TP+FN) and F1 is 2TP/(2TP+FP+FN). Undefined ratios are null. Domain tables use the same definitions.

Reviewed cases divided by all cases gives coverage. Missing predictions, explicit abstentions and provider errors are counted separately. They do not earn true positives and count as misses for labeled issues. False-positive rate uses reviewed controls with any finding divided by reviewed controls. Review control coverage alongside this rate. Elapsed time and token totals are reported where available. Unknown cost remains null.

The evaluator accepts optional human or isolated-test assessment in `remediation_valid`. Validity uses the assessed subset. Assessment coverage divides that subset by reviewed cases. Review context, syntax, policy, regression tests and rollback in an isolated environment before accepting changes. Never infer validity from generated prose. The dashboard accepts up to five prediction sets and does not initiate inference when scoring them.

## Further research

Use independent labelers, document disagreements and create a larger blinded holdout before making comparisons beyond these scenarios. Add confidence intervals where sample size permits. Record exclusions, input projection, client version and failure details without sensitive content.

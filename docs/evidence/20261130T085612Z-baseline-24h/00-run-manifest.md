# Evidence: 24-hour baseline (false-positive check)

- **Started:** 2026-11-30 08:56:12 UTC (epoch 1796028972)
- **Expected finish:** 2026-12-01 08:56:12 UTC
- **Config:** `CG_BASELINE_SECONDS=86400 scripts/baseline.sh`, detect mode (policies Audit, Active Response off)
- **Repo commit:** 5465f29 (includes rule 100205 fix 5465f29)
- **Cluster:** cipherguard-eks, 2 nodes · **Wazuh manager:** i-0bd1867be86cf78a8
- **PASS criterion:** 0 CipherGuard alerts at level >= 12 over the window.
- **What generates activity:** app HTTP via port-forward (/ and /healthz), plus operator `kubectl get pods` / `logs` every 15 s.

## Files
- 00-run-manifest.md       this file
- 01-deploy-summary.txt     deploy-detect tail + smoke result (redacted)
- 02-policies-state.txt     Kyverno policies ready, nodes, demo pod at start
- 03-alerts-at-start.tsv    Wazuh CipherGuard alerts seen by the start snapshot (should be ~none critical)
- 10-baseline-result.log    baseline.sh stdout (PASS/FAIL + crit count)  [added at finish]
- 11-alerts-full-window.tsv all CipherGuard alerts over the window         [added at finish]
- 12-collect-evidence/      cluster state, policy reports, manager logs    [added at finish]

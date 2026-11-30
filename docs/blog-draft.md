# Detecting an encrypted data heist you can't read: CipherGuard v2.0

> Draft blog post for the project. Audience: engineers and hiring managers
> reading a DevSecOps portfolio. Fill the `[measure]` placeholders with real
> numbers from `make measure` and add screenshots where marked.

## The problem

Content inspection fails the moment an attacker encrypts what they steal. If a
compromised pod reads your data, wraps it in AES-256-GCM, and ships it out over
HTTPS, a tool that looks *inside* the traffic sees noise. CipherGuard v2.0 is a
small lab that proves you can still catch the heist — by watching *behaviour*
instead of content — while every stage of the delivery pipeline is locked down.

It runs end to end on AWS (EKS in Singapore), is built entirely from code, and
is created and destroyed per session to keep the bill near zero.

## The shape of it

Security lives at all four stages of a container's life:

- **Code** — infrastructure, Helm charts, Kyverno policies and detection rules
  all live in Git and are scanned on every pull request.
- **Build** — GitHub Actions authenticates to AWS with OIDC (no static keys),
  Trivy gates on vulnerabilities, Syft produces an SBOM, and Cosign signs the
  image keyless.
- **Deploy** — EKS runs only images signed by the main-branch workflow; Kyverno
  enforces Pod Security, a default-deny NetworkPolicy and least-privilege RBAC.
- **Operate** — Falco watches syscalls, the EKS audit log and CloudTrail feed
  Wazuh, and rules map each step to MITRE ATT&CK.

## The attack

From an assumed-breach shell in a pod, the chain walks through: foothold
(`kubectl exec`), discovery (reading tokens, hitting the API), IMDS credential
theft, privilege escalation, container-escape attempts, defense evasion, and
finally exfiltration — read `/data`, encrypt it, POST it to the attacker host.

Two runs, one switch:

- **Detect-only** — policies in Audit, open egress. The attack reaches the end,
  and Wazuh must alert on every step.
- **Prevent** — policies enforced. The attack stops at escalation or
  exfiltration, alerts still fire, and Active Response isolates the pod's
  container (not the node, so the node keeps reporting).

## Why every rung matters

The chain is a kill chain, and each rung makes the next one cheaper. A poisoned
image (stage 0) is remote code execution from the moment you deploy. Reading the
pod's IRSA token (stage 2) lets the attacker impersonate the workload to AWS. A
container escape (stage B) reaches the host node and every other pod's secrets
on it. Binding `cluster-admin` to a ServiceAccount (stage 3b) is game over for
the whole cluster. Killing the agent or wiping logs (stage G) doesn't steal
anything — it just makes everything after it invisible, turning an afternoon's
dwell time into months. And the exfil itself (stage 4) is the customer data
walking out the door.

No single layer has to be perfect, because the attacker has to beat all of them
in a row. That's the whole argument for defence in depth: raise the cost of the
*chain*, not just the links.

## Why the exfil is still caught

The exfil script encrypts the body with AES-256-GCM and wraps the key with
RSA-OAEP. Wazuh never sees the plaintext. It does not need to: a Falco rule
fires when a non-application process reads `/data`, another fires on an outbound
connection to a port the app never uses, and a correlation rule ties the two
together when they happen in the same container within two minutes. The content
is opaque; the behaviour is not.

```
CipherGuard Sensitive Data Read   (T1005)  ─┐
                                            ├─►  Likely exfiltration (T1041, level 14)
CipherGuard Unexpected Outbound   (T1041)  ─┘   same container, < 2 min
```

## What I'd call out to a reviewer

A few things only showed up because every rule and gate has a test:

- **Kyverno 1.20 dropped the legacy `ClusterPolicy` executor.** The policies had
  to be rewritten in CEL. A `kyverno test` suite caught this before any deploy.
- **A registry allowlist pattern (`repo*`) let `repo-evil` through.** The test
  that a Docker Hub image is rejected turned into the test that caught it.
- **A negative-test job proves each scanner blocks a known-bad change** — a
  planted AWS key, a root Dockerfile, a public S3 bucket, a vulnerable base
  image. That job found a config bug that silently skipped Checkov on charts.
- **Detection rules are replayed through a real `wazuh-analysisd`** — 26 sample
  events, each asserting a rule id and MITRE technique, including benign events
  that must *not* alert.

## When the defenses are the vulnerability

The most interesting bugs weren't in the attack — they were in the automated
*response*, and they only surfaced on a real cluster. Automated defense has its
own attack surface, and getting it slightly wrong hurts as much as the threat it
guards against:

- The auto-fix Lambda's "disable a leaked access key" path had no scope guard.
  A single high-severity GuardDuty finding — including a false positive or
  GuardDuty's own sample finding — naming *any* IAM user would have deactivated
  that user's key, **including the operator's own**. A tool meant to contain an
  attacker was one bad finding away from locking me out of my own account.
- The Active Response rule for IMDS access matched the VPC CNI (`aws-node`), so
  the "isolate the container" action started killing a system pod — roughly a
  thousand times in half an hour. The safety mechanism was taking down the
  cluster's networking.
- The isolation script read its input with `cat`, which waits for an EOF that
  `wazuh-execd` never sends. It hung, the agent blocked behind it, and alerts
  were silently lost. A separate bug sent `SIGTERM` to a PID-1 process that
  ignores it — so the script logged "stopped" while the attacker's container
  kept running. Blind *and* falsely confident, which is worse than no defense.

The fixes are all guardrails: the Lambda only ever touches `cipherguard-*`
principals and never the operator roles; Active Response acts only inside an
allowlisted namespace; the script reads one line and sends `SIGKILL`. The
lesson that generalises: give any auto-remediation a hard blast-radius limit and
a dry-run mode, and never trust it until it has run against production traffic.

## Results

[measure] Falco-sourced steps alerted in ~N seconds; audit-sourced steps in
~N seconds; all within target. Baseline: [measure] no critical false positives
over 24 hours.

![Wazuh showing the correlated exfiltration alert](screenshot-placeholder.png)

## Takeaway

Encryption defeats inspection, not detection. Put the controls in code, test the
rules like code, and watch what the workload *does* — then an encrypted heist is
still a heist you can see.

*Code: github.com/22127378/CipherGuard · built with Terraform, EKS, Kyverno,
Falco and Wazuh.*

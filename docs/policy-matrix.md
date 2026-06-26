# Policy Matrix

The source repositories contain more policies than this default deployment. That is intentional.

| Disposition | Policy Pattern | Decision | Why |
|---|---|---|---|
| Deploy | Global MFA | Default | Required baseline for active password spray and credential stuffing. |
| Deploy | Phishing-resistant MFA for admins | Default | Admin AiTM resistance matters more than broad MFA alone. |
| Deploy | Admin sign-in frequency and no persistent browser | Default | Reduces privileged token lifetime and browser persistence. |
| Deploy | Legacy authentication and Exchange ActiveSync block | Default | Removes non-MFA capable protocols. |
| Deploy | Device code flow and authentication transfer block | Default | Common abuse path during phishing and token theft. |
| Deploy | High sign-in risk block | Default | Strong containment when Identity Protection has high confidence. |
| Deploy | Medium sign-in risk MFA every time | Default | Step-up without hard lockout for medium-confidence events. |
| Deploy | High user risk block | Default | Stops known compromised accounts. |
| Deploy | Medium user risk MFA plus password change | Default | Remediation path for likely compromise. |
| Deploy | Windows compliant or hybrid joined | Default, internal group scoped | Strong control against unmanaged desktop token replay. |
| Deploy | macOS compliant device | Default, internal group scoped | Keeps Mac access managed without pretending hybrid join applies. |
| Deploy | Unknown platform block | Default, internal group scoped | Stops platform spoofing and unsupported clients. |
| Deploy | iOS/Android app protection or compliant device | Default | Mobile data protection without requiring full MDM everywhere. |
| Deploy | Windows MAM via Edge | Default, pilot scoped | Useful unmanaged Windows path while keeping native clients blocked. |
| Deploy | Block unmanaged native desktop clients | Default | Forces unmanaged Win/Mac toward controlled browser paths. |
| Deploy | App-enforced restrictions | Default | No download/sync/print posture for unmanaged browser sessions. |
| Deploy | Defender for Cloud Apps session proxy | Default | Session DLP and monitoring for unmanaged browser access. |
| Deploy | Token Protection | Default, pilot scoped | High value against token replay, but still scoped because app support varies. |
| Deploy | Workload identity risk block | Default | Covers service principal compromise signals. |
| Deploy | Agent identity risk block | Default | Covers high-risk agent identities from newer CA capabilities. |
| Deploy | Guest MFA, session lifetime, admin portal block, app allow-list | Default | Treats guests as high-risk external access. |
| Deploy | Security info and device registration MFA | Default | Reduces attacker registration and device join abuse. |
| Defer | Critical service principals only from known IPs | Tenant-specific | Needs confirmed service principal object IDs and named location IDs. Included in `policies/tenant-specific`. |
| Defer | Country allow/block lists | Tenant-specific | Dangerous during active compromise if attackers use domestic infrastructure or VPNs; only use after business travel and egress analysis. |
| Defer | Service account location-only policies | Tenant-specific | Must be built after service account inventory; service accounts should be moved to workload identities where possible. |
| Defer | Linux compliant access | Tenant-specific | Only valid if Linux compliance and app support are actually deployed. |
| Reject | Broad trusted-location MFA bypass | Do not deploy | Trusted networks are not trustworthy enough during active compromise. |
| Reject | Licensed-only access blocks | Do not deploy by default | Licensing is not a security boundary and can cause noisy lockouts. |
| Reject | Terms of Use as a security control | Do not deploy in security baseline | Useful for legal/compliance, weak as active-attack control. |
| Reject | Duplicate admin MFA policies when phishing-resistant admin MFA exists | Do not duplicate | Reduces policy collision and operator confusion. |
| Reject | Defender for Cloud Apps on every app by default | Do not deploy by default | Can break apps and create avoidable latency; scope to selected cloud apps first. |
| Reject | Tenant-wide Token Protection immediately enforced | Do not deploy by default | Still app and platform dependent; pilot first, then expand after report-only evidence. |


# Research: summary

The question: would it be hard to write a minimal, OWASP CRS-compatible WAF in Rust, small, simple and fast? The answer, and where each part is argued:

- **Feasible, and not very hard to do *mostly*. The last few percent are hard.** CRS v4 uses a small, closed slice of SecLang: 5 directives, 19 operators, 20 transformations, 33 variables, about 23 actions and 6 `ctl:` forms. An engine that implements only that slice is a few thousand lines of Rust. See [`crs-inventory.md`](crs-inventory.md).
- **Regex, the classic blocker, is a non-issue.** CRS has an explicit RE2 compatibility policy, enforced because of Coraza. All 336 CRS `@rx` patterns compile unchanged with the Rust `regex` crate; in the same naive benchmark, matching was about 65x faster than Go's `regexp`. See [`regex.md`](regex.md).
- **Prior art exists and sets the expectation.** Two pure-Rust engines appeared in 2026: `parapet` (crate `barbacane-waf`, about 5k lines, 96.4% on CRS 4.9) and `zentinel-modsec` (about 17k lines, 97.7% on CRS 4.31). Both reached about 95% quickly and stalled on the long tail: multipart strictness, response phases, HTTP edge cases, decoding quirks. Coraza is at 100%, after years. See [`prior-art.md`](prior-art.md).
- **"Minimal" is achievable if it means a CRS profile, not SecLang.** Implement exactly what CRS and its documented exclusion and tuning mechanisms use, reject everything else at load time. No persistent collections, no audit-log subsystem. See `docs/decisions/engine.md` (D2).
- **libinjection need not be C.** The pure-Rust port `barbacane-libinjection` showed 0 differences against C v4.0.3 on 2.3M inputs, but is about 3x slower on SQLi. See [`libinjection.md`](libinjection.md).
- **HAProxy integration is an SPOE agent**, the only isolated option without a second HTTP hop. Production runs HAProxy 2.8 through n42-gateway 0.16.4, which already has a Coraza SPOA hook: speaking coraza-spoa's wire contract makes it config only. One agent covers 2.8, 3.0 and 3.1+. On 2.8, an oversized message stalls 1 s and then the request passes. See [`haproxy-spoe.md`](haproxy-spoe.md) and [`haproxy-2.8-n42.md`](haproxy-2.8-n42.md).
- **Effort:** agent-assisted, a prototype passing most of the suite in 2–3 weeks, an enforcing deployment in 2–3 months; review, not typing, is the bottleneck. See [`../roadmap.md`](../roadmap.md).

The choices that follow from this are recorded in [`../decisions/README.md`](../decisions/README.md); what is still open is in [`../TODECIDE.md`](../TODECIDE.md).

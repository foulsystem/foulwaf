# Research: summary

Status: background, no decision.

The question: would it be hard to write a minimal, OWASP CRS-compatible WAF in Rust, small, simple and fast? The answer, and where each part is argued:

- **Feasible, and not very hard to do *mostly*. The last few percent are hard.** CRS v4 uses a small, closed slice of SecLang. An engine that implements only that slice is about 6–9k lines of Rust ([`../roadmap.md`](../roadmap.md)). See [`crs-inventory.md`](crs-inventory.md).
- **Regex, the classic blocker, is a non-issue.** CRS has an explicit RE2 compatibility policy, enforced because of Coraza. All 335 `@rx` operators of CRS v4.31.0 compile with the Rust `regex` crate in byte mode after one mechanical rewrite (`\x{HH}` to `\xHH`); in a naive benchmark, matching was far faster than Go's `regexp`. See [`regex.md`](regex.md).
- **Prior art exists and sets the expectation.** Two pure-Rust engines appeared in 2026: `parapet` (crate `barbacane-waf`, about 5k lines, 95.9% of the stages on CRS 4.9) and `zentinel-modsec` (about 17k lines, 97.7% on CRS 4.31). parapet reached about 94% in days and stalled; zentinel took about 11 months for 97.7%. Both stall on the long tail: multipart strictness, response phases, HTTP edge cases, decoding quirks. Coraza is at 100%, after years. See [`prior-art.md`](prior-art.md).
- **"Minimal" is achievable if it means a CRS profile, not SecLang.** Implement exactly what CRS and its documented exclusion and tuning mechanisms use, reject everything else at load time. No persistent collections, no ModSecurity-format audit log. See `docs/decisions/engine.md` (D2).
- **libinjection need not be C.** The pure-Rust port `barbacane-libinjection` showed 0 differences against C v4.0.3 on 2.3M inputs, but is about 4x slower on SQLi (3x with one patch). See [`libinjection.md`](libinjection.md).
- **HAProxy integration is an SPOE agent**, the only isolated option without a second HTTP hop. n42-gateway already has a Coraza SPOA hook, so speaking coraza-spoa's wire contract makes a detect-mode rollout config only; deny mode waits for D20. The agent targets HAProxy 3.2+ (D16); production moves to n42-gateway v0.17 with an external HAProxy 3.2 (D19). See [`haproxy-spoe.md`](haproxy-spoe.md) and [`haproxy-2.8-n42.md`](haproxy-2.8-n42.md).
- **Effort:** agent-assisted, a prototype passing most of the suite in 2–3 weeks, an enforcing deployment in 2–3 months; review, not typing, is the bottleneck. See [`../roadmap.md`](../roadmap.md).

The choices that follow are recorded in [`../decisions/README.md`](../decisions/README.md); new open questions go to [`../TODECIDE.md`](../TODECIDE.md).

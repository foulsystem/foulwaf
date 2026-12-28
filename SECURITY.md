# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/foulsystem/foulwaf/security/advisories/new). Do not open a public issue.

Include the version or commit, the HAProxy version, the CRS version and paranoia level, and the request or rule file that triggers the problem. You will get a reply on the advisory, and credit in it unless you ask otherwise.

In scope:

- a request that Coraza with the same CRS version, configuration and paranoia level detects, and foulwaf does not: a decoding, parsing or evaluation difference is a bypass, except the documented differences (D4 response phases, D35 truncated bodies);
- a request whose body is larger than what HAProxy sends the agent (a payload placed past the window that the headers leave) and that the reference configuration of D224 does not deny: a body the guard rule 10001 and `haproxy.cfg`'s end-of-message test miss. A deployment that removed the rule, or whose HAProxy config lacks the lines, is not in scope: it chose the limit D224 names (a cut body is inspected as far as it goes, and what follows is not);
- a request that crashes the agent, hangs it, or makes its memory or CPU use grow out of proportion to the request;
- a multipart body of more parts or header lines than its limits allow (D225) that the rules of `coraza.conf-recommended` do not deny: such a body is a body error, and it is denied only by a rule on `REQBODY_ERROR` or `MULTIPART_STRICT_ERROR`, which are rules 200002 and 200003 of that file. A deployment that loads neither, nor a rule of its own on one of the two variables, is not in scope: it chose to have the parts before the cap inspected and the rest of the body not;
- a multipart body of more files than `SecUploadFileLimit` (D225) that the rules of `coraza.conf-recommended` do not deny: the files past the limit are not stored, so their file names and part headers are not inspected, where Coraza inspects them. Such a body sets `MULTIPART_FILE_LIMIT_EXCEEDED` and `MULTIPART_STRICT_ERROR`, and it is denied only by a rule on one of the two, which is rule 200003 of that file (it tests `MULTIPART_STRICT_ERROR`). A deployment that does not load it, nor a rule of its own on one of the two variables, is not in scope: it chose to have the files within the limit inspected and the others not;
- a rule file that loads without error but is not evaluated as written (D2 makes unsupported features a load error);
- a way to read request data that the audit log or a capture should not contain: a value `audit_redact` or `audit_redact_args` covers, or a cookie, appearing unredacted where D79, D80 and D151 say it is hidden;
- a request that gets past a `deny`, or takes an `allow` or a route, whose conditions as written do not say so (D239, D240, D250);
- a downloaded list or a GeoIP database that crashes or hangs the agent, or grows its memory or CPU use past what its size limit and its format explain: both are untrusted input, like requests (D243, D247);
- once CrowdSec is built (planned): a CrowdSec LAPI answer that crashes or hangs the agent, or grows its memory or CPU use: LAPI answers are untrusted input, like requests (D41).

Out of scope: a payload that CRS itself misses, in Coraza and ModSecurity as well; report it to the [Core Rule Set](https://github.com/coreruleset/coreruleset/security).

## Response times

- **Acknowledgement** on the advisory within 7 days.
- **A fix, or a plan with its date,** within 30 days of the acknowledgement.
- **Disclosure:** a GitHub security advisory, with a CVE that GitHub assigns, once the fix is released.

## Supported versions

Until 1.0, only the latest release gets fixes.

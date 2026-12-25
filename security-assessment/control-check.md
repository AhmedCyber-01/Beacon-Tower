# 2. Control check

[Questionnaire](questionnaire.md) · [Report](README.md) · Next: [Risk register](risk-register.md)

I picked the controls that matter for a small web app like this one. It is not the full list from either standard. The ISO numbers are from ISO/IEC 27001:2022, Annex A. The NIST ones are from SP 800-53, Revision 5. The matching between the two is mine.

**Met** means I saw it working or saw it enforced in the settings. **Partly** means some of it is there. **Not met** means I found nothing.

| Control | ISO 27001 | NIST 800-53 | Result | What I found |
|---|---|---|---|---|
| Access control | A.5.15, A.8.3 | AC-3 | Met | No key and wrong keys are refused. A reader key was refused every change I tried. [Test output](evidence/access-test.txt) |
| Least privilege | A.5.18, A.8.2 | AC-6 | Met | Containers run without extra rights. Source passwords only go to the worker |
| Individual accounts | A.5.16 | IA-2 | Not met | Two shared keys, so an action can't be tied to a person (F3) |
| Limit on sign-in attempts | A.8.5 | AC-7 | Not met | 100 wrong keys in a row, and none were slowed down or blocked (F2) |
| Passwords and keys | A.5.17 | IA-5 | Met | Missing keys mean no access. The Grafana password was a known value; I fixed it (F1) |
| Input checking | A.8.26, A.8.28 | SI-10 | Met | The public site refuses anything that isn't a CVE number. SSRF tests pass |
| Encryption while moving | A.8.24 | SC-8 | Partly | HTTPS to the outside. Database and Redis traffic is plain, on an internal network (F10) |
| Network separation | A.8.20, A.8.22 | SC-7 | Met | The database network has no internet access. Kubernetes rules start from "deny all" |
| Vulnerable packages | A.8.8 | RA-5, SI-2 | Partly | No known vulnerable packages, but the build only stops for critical image findings (F7) |
| Secure development | A.8.25, A.8.29 | SA-11 | Met | 436 tests pass, and they run on every push |
| Secrets in code | A.8.4, A.8.28 | IA-5(7) | Met | No secrets found in 84 commits |
| Secure settings | A.8.9 | CM-6 | Partly | Strict browser rules (CSP). API docs and metrics are open without a key (F8) |
| Logging | A.8.15 | AU-2, AU-3 | Partly | Every request is logged, but not which key was used (F3) |
| Monitoring and alerts | A.8.16 | SI-4 | Partly | An alert for a stopped worker. Nothing watches for refused sign-ins |
| Backup | A.8.13 | CP-9 | Not met | No backup and no restore test (F5) |
| Deleting old data | A.8.10 | SI-12 | Not met | Reports are kept forever (F4) |
| Privacy | A.5.34 | PT-5 | Partly | Little personal data, but no privacy note on the public site (F6) |
| Outside companies | A.5.19, A.5.23 | SA-9 | Partly | I know who they are, but I haven't reviewed their security reports |
| Incident plan | A.5.24 | IR-8 | Not met | Nothing written down (F9) |
| AI safeguards | A.8.26 | SI-10 | Met | Reports are treated as untrusted, the model gets no tools, and every reply is checked. The tests pass |

**Total: 20: 8 met, 7 partly, 5 not met**

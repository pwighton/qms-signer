# Validation Report: qms-signer

| | |
|---|---|
| System | qms-signer `[version]`, source commit `[commit]` |
| GAMP category | 5 (custom software) |
| GxP classification | `[GxP-critical]` |
| Validation Plan | `[number, revision]` |
| Document | Validation Report `[number]`, revision `[n]` |

## 1. Activities performed

`[Summary of each activity in the plan, with dates and who did it.]`

## 2. Specifications and test records

| Document | Reference | Approved |
|---|---|---|
| User Requirements Specification | urs.md `[revision]` | `[date]` |
| Functional Specification | fs.md `[revision]` | `[date]` |
| Design Specification | ds.md `[revision]` | `[date]` |
| Installation Qualification | iq.md, completed `[date]` | |
| Operational Qualification | oq.md, completed `[date]` | |
| Performance Qualification | pq.md, completed `[date]` | |
| Traceability Matrix | traceability.md, completed `[date]` | |

## 3. Results

`[Summary of results; each deviation, its investigation, resolution and
retest.]`

## 4. Acceptance criteria

`[Confirmation that each criterion in the plan was met.]`

## 5. Known issues and limitations

- With some identity providers, the login time in their reply is the time
  of the reply, not of the login (Keycloak's SAML is one); that the
  password was asked for then rests on the login-system test (PQ-03),
  not on the stored reply.
- With the Forgejo password method there is no evidence from a third
  party, and a Forgejo site admin could reset a password and sign.
- `[Others found during validation.]`

## 6. Conclusion

`[Whether qms-signer is fit for its intended use.]`

## Approval to release for operational use

| Role | Name | Signature | Date |
|---|---|---|---|
| System Owner | | | |
| QA Representative | | | |

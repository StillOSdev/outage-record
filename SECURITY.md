# Security Policy

## Reporting a vulnerability

Use GitHub's **private vulnerability reporting** on this repository
(Security -> Report a vulnerability), or email
`info@stillosdigitalholdings.com`.

Please include a reproduction. A report I cannot reproduce is a report I
cannot act on honestly.

## What you can expect

| | |
|---|---|
| Acknowledgement | within 3 business days |
| Triage decision | within 10 business days |
| Disclosure deadline | 90 days from acknowledgement, or when a fix ships |

I apply the same deadline to findings I report in other people's code,
and the condition is recorded in advance rather than improvised. If the
90 days pass without a fix, details are published.

## How findings here are written

**Observation, never accusation.** A published finding records what was
observed on a date. A permanent record is permanent, so the sensor gets
fixed before anything is sealed from it.

**An unreadable input is never a zero.** A failed data load exits
`NO_INPUT` and refuses to serve rather than publishing an empty record
about a named third party.

**The negative control is the deliverable.** A test that was already
green proves nothing, so a report should include the case that is
supposed to fail.

# JIT access runbook

## Request (operator)

```bash
igate login                                                    # browser sign-in with MFA
igate request soc-admins 60 "CHG-1042 rotate Wazuh indexer certificates"
```

Rules: the reason must include a ticket or change ID. The duration is capped per group (soc-admins 120 min,
it-ops-admins 240 min, set as Keycloak group attributes). The requester must have MFA enrolled, and can
have only one open request per group.

## Approve or deny (a different person, in jit-approvers)

```bash
igate login
igate list --status pending
igate approve 3f9a2c1d --note "matches CHG-1042, scheduled window"
igate deny 3f9a2c1d --note "do this through the runbook automation instead"
```

Check before approving: the ticket exists and is approved, the window is now, and the duration is the minimum needed.

## During and after

- The grant shows in Wazuh as **IG-021**. The portal's `/admin/` area works within about 5 minutes.
- Finished early? `igate revoke <id>`.
- At expiry, the reaper removes the membership and ends all of the user's sessions (**IG-027**).
  If removal fails, **IG-024** (level 12) fires and the reaper retries every minute.

## Break-glass (Keycloak or JIT unavailable)

1. Two people retrieve the sealed `breakglass-admin` credential (password + hardware key).
2. Use it only for the outage. Every login by this account is an event to review.
3. Afterwards: rotate the password, re-seal it, and write the incident up with the timeline from Wazuh.

## Alerts to act on

| Alert | Meaning | First action |
|---|---|---|
| IG-023 drift | Someone is in an admin group without a grant | Check who added them (IG-007 admin event). `igate drift --remediate`. Treat as a possible compromise if unexplained |
| IG-022 self-approval | Someone tried to approve their own request | Talk to the person. Check for account sharing |
| IG-006 credential removed | An admin removed or reset a user's credential | Confirm there's a matching helpdesk ticket. Make sure the user re-enrols MFA |
| IG-025 no MFA | An enabled account has no second factor | Add CONFIGURE_TOTP as a required action, or disable the account |
| IG-003/IG-004 | Password spraying, or attempts on a locked account | Check the source IP in pfSense and Suricata. Block it if it's from an unexpected segment |

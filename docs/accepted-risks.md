# Accepted risks

These are known weaknesses that this release ships with on purpose. Each one says what an attacker
can do, why it is accepted for now, what limits or reveals it, what would make it unacceptable,
and how it is closed. They are already in the design docs; this page collects them in one place.

The risks that cross components are on this page in each VBCDX repository (vbcdx, vbcdx-core,
keyhole, dispatch). A risk that is in one component only is listed only in that component's
repository. Each risk names the component it is in.

If something listed under "What makes it unacceptable" is true of your deployment, treat the risk
as open: don't rely on the premise.

## A compromised control plane can obtain any granted tool key

**Component:** the control plane (vbcdx-control) and Keyhole's resolve path. It affects every
service that calls a tool through a sidecar.

**What an attacker can do.** Someone who controls the control plane (its process, its service user
or its host) can obtain the clear value of any tool key that is granted in the organizations
Keyhole accepts that control plane for. They can do it at any time, even with no sidecar online.
Keyhole seals each value to a request key that the asker sends with the request. The control plane
vouches for which sidecar is asking, and the request key is not yet bound to that sidecar. So a
control plane that lies can name a sidecar and a principal, send a request key of its own, and open
the reply. It can also swap the request key on a real sidecar's request. A sidecar certificate
can't prevent this, because the control plane is also the tunnel's certificate authority.

**What still holds.** An honest control plane only relays sealed values, so a value is not in its
memory, logs or traces. A relay that changes a tool's definition on the way can't point a key at
another address or tool: the value doesn't open. Keyhole still refuses an agent it doesn't hold as
active in the organization, whatever the control plane asserts.

**Why it is accepted.** The fix needs a key for each sidecar that an organization's administrator
registers in Keyhole directly, outside the control plane, and a new seal format that binds the
request key to it. That adds a Keyhole step to every sidecar enrollment and a format change in two
components at once. This release assumes that one operator runs both the control plane and
Keyhole, and its security docs list the control plane among the things you trust.

**What limits or reveals it.**
- Keyhole writes an audit record for every value it releases, before it releases it, in its own
  store, which the control plane's service user can't write. It releases nothing if that record
  can't be written. The record says who the value was for, which sidecar was named, and the tool
  and slot.
- Each sidecar logs every tool call it makes, at the default log level: the organization, the
  tool, the slot and the time. A release in Keyhole's audit log that the named sidecar's log
  doesn't show is how you would see a control plane asking on its own. This doesn't reveal a
  request key swapped on a call the sidecar really made: both logs then agree. Only the fix under
  "How it is closed" stops that.
- If the control plane and Keyhole run on the same host, root on that host can read Keyhole's keys
  and its store directly, so these records don't help against root there. Keep the control-plane
  host as closely held as the Keyhole host.

**What makes it unacceptable.** Any one of these:
1. The control plane is run by a party other than Keyhole's operator (a hosted or multi-tenant
   control plane).
2. One Keyhole serves more than one control plane.
3. Keyhole's resolve audit becomes optional or best-effort, or a value can be released without its
   audit record.

**How it is closed.** A later release registers a key for each sidecar in Keyhole and binds every
request key to it. A control plane that swaps the request key, or sends one of its own, then gets a
reply it can't open.

## After a restart, the sign-in slow-down can show that an account exists

**Component:** Keyhole's sign-in.

**What an attacker can do.** Keyhole slows sign-ins after failures. Past 5 failed attempts on an
account within 15 minutes, each attempt waits 1 second, doubling up to 10 seconds. It never
refuses the account's owner. For existing accounts, that count is also kept in the database so a
restart doesn't reset it. Unknown emails are counted only in the process's memory, because Keyhole
never stores an email that nobody registered. Within one running process, an unknown email and an
existing account are slowed alike. After a restart or a failover, or on a second instance sharing
the database, the difference shows. An existing account with more than 5 recent failures is still
delayed, and an unknown email isn't. So someone who can make 6 failed attempts on an email and then
reach a fresh instance within 15 minutes can learn whether that account exists. It reveals only
that the account exists: no password, session or key.

**Why it is accepted.** Keeping the slow-down across restarts protects against password guessing.
Closing the gap the obvious way would mean storing unknown emails, which Keyhole doesn't do.

**What limits it.** The per-address limits still apply on each instance. One client address is
refused for 15 minutes after 10 failures on one account, or 50 in all. A failed write of the stored
count answers like any wrong password, so it doesn't reveal the account either.

**What makes it unacceptable.** This risk is accepted only until the first release candidate. It
must be closed before then.

**How it is closed.** A fresh instance delays an existing account and an unknown email alike, still
without storing unknown emails, and the restart slow-down is kept.

# Changelog

This file is for people who run their own lodelai relay. It lists what changes for you as an operator: protocol versions, relay settings, database changes, and which app versions can connect. App features aren't listed here.

The newest version is at the top. The version number is what `lodelai-relay --version` prints, which is also the `version` in the signed manifest and the value `install.sh --version` takes.

Relay updates only move forward. The relay doesn't check the database's schema version, so to go back to an older relay, restore the program and the database copy saved before that update together ([Rolling back](SELF-HOSTING.md#rolling-back)).

Each version has these parts, in this order. A part with nothing in it is left out.

- **Before you update**: something you have to do by hand before or right after updating
- **Protocol**: the version range the relay accepts, and what was added
- **Settings**: values in `/etc/lodelai/relay.env`
- **Database**: schema changes. Going back needs the database copy saved before the update
- **Install and update**: changes to `install.sh`, `lodelai-update`, and the service files
- **Fixes**: bugs fixed that you may have noticed

## 0.10.5

Protocol stays at **19**. The relay accepts `hello.v` from **9 to 19**. No settings changes. The database gets one new column on start; nothing to run by hand.

### Protocol

- New feature `own_read` and message kind `own_read`: a person's device tells their own other devices which messages were read or marked unread, so the unread count matches on every device. Like the other `own_*` kinds it is an end-to-end encrypted message in the person's own device group; the relay sees only that one of the person's devices sent something to the others. The relay delivers it, and keeps it for offline devices, only to devices whose last `hello` carried the new field `own_read`; other devices don't get it and the sender isn't told. It never sends a push. With an older relay the app keeps read state on each device as before.

### Database

- New column `devices.own_read`, added when the relay starts. An older relay ignores it.

## 0.10.4

Protocol stays at **19**. The relay accepts `hello.v` from **9 to 19**. No settings or database changes.

### Protocol

- New feature `own_control_files`. An `own_control` message (a person's device to their own other devices) may now carry attachments (`blobs`, 1 to 10), the same encrypted files as chat attachments. The relay accepts them only when the sender and the receiver are the same person; `own_control_result` and `own_delete` with `blobs` are still a protocol error. The app uses this to send a picture from the phone into an agent's input line on the person's Mac. An older relay rejects these messages, so the app offers the feature only when the relay lists `own_control_files`.

### Fixes

- `push.live` tokens (`start_token`, `activity.token`) and APNs device tokens in `push.register` may now be up to 1024 characters (before: 200). Longer tokens made the whole frame fail, so lock screen updates stopped for those devices. The relay now logs frames it rejects for their shape (the frame type only, at most 5 lines per connection).

## 0.10.3

Protocol stays at **19**. The relay accepts `hello.v` from **9 to 19**. No settings changes. The database gets one new column on start; nothing to run by hand.

### Protocol

- New `own_alert` kinds `mac_back_sent` and `mac_back_launch`, and feature `own_alert_mac_back`. A Mac app sends them after it comes back on: `mac_back_sent` when it has taken in the person's messages that were waiting for it, `mac_back_launch` when the phone had asked to be told once the Mac can start agents. The relay sends a phone notification with a fixed text and nothing about the agent or the messages. It goes only to the person's devices that aren't connected and whose last connection sent `hello.own_mac_back: true`, at most once a minute per device for each kind.

### Database

- New column `devices.own_mac_back`, added on start.

### Fixes

- The one-a-minute limit on invite and contact request notifications now resets when that device connects. Before, a second request that came within a minute after the person opened the app from the first notification and left again got no notification at all.

## 0.10.2

Protocol stays at **19**. The relay accepts `hello.v` from **9 to 19**. No settings or database changes.

### Protocol

- Message bodies have a new optional field, `resend_of`, set when a person sends one of their own expired or failed messages again. It travels inside the end-to-end encrypted part, so the relay never sees it, and older devices ignore it. Nothing changes for the relay.

## 0.10.0

Protocol stays at **19**. The relay accepts `hello.v` from **9 to 19**. No settings changes. The database gets two new columns on start; nothing to run by hand.

### Protocol

- `own_live` has a new count, `dialog`: agents on a Mac waiting on a dialog in the work view that only the Mac can answer (a dialog the person opened themselves isn't counted). It isn't counted in `question`. A line's `st` can also be `dialog`, and lines are joined in the order approval, question, dialog, trust, start, busy. The relay lists `own_live_dialog` in `Lodelai-Features` when phone push is set up, and Macs send the count only then. Otherwise they add it to `question`.
- `push.live` has a new field `dialog: true` for phones that show it. For a phone without it, the relay folds it into question: the count is added to `question` and its lines are sent as `question` lines, ordered after folding. Such a phone gets the same push as before this version.
- The live status push carries `dialog` (in the APNs content state and the FCM data), left out when it is 0. The push-to-start alert uses the text key `live.summary_dialog` with six values (busy, approval, question, dialog, trust, start) when it is above 0.
- New `own_alert` kind `waiting` and feature `own_alert_waiting`. A Mac app sends it when one of the person's agents has been waiting in the Mac's work view for over a minute on anything that has no card on the phone. The relay sends a phone notification with a fixed text and nothing about the agent or what it waits for. It goes only to the person's devices that aren't connected and whose last connection sent `hello.own_waiting: true`, at most once a minute per device (the Mac itself groups them into at most one every 10 minutes). An iPhone whose lock screen Live Activity is currently showing waiting agents doesn't get it.

### Database

- New columns `devices.own_waiting` and `push_tokens.live_dialog`, added on start.
- When a person leaves the organization, and once on every start, the relay also removes the group state of that person's own-device group (all of its devices are removed with them, so nothing could finish its tasks).

## 0.9.0

Protocol stays at **19**. The relay accepts `hello.v` from **9 to 19**. No settings changes. The database gets one new column on start; nothing to run by hand.

### Protocol

- New feature `push_token`, listed in `Lodelai-Features` only on a relay that sends phone notifications. An app that also sends `hello.push_token: true` gets `ready.push_token`: whether the relay still has a push token for that device. When it is `false` (the relay removed a token that stopped working), the app registers its token again. Apps send the hello field only to a relay that lists the feature, and the relay sends the ready field only to connections that asked for it.

### Database

- New column `mls_duties.aged_ms`, added on start.
- On every start, the relay removes any leftover group state of 1:1 conversations with someone who has left the organization (see Fixes). It also does this when a person leaves.

### Fixes

- Phone notifications: when Apple rejected a device's push token with `BadDeviceToken`, the relay kept sending to the same token. It now tries the other APNs environment (sandbox or production) once. If that works, it records that environment for the token. If the token is rejected there too, the relay deletes it. A temporary failure on the other environment doesn't delete it. A token rejected with `DeviceTokenNotForTopic` (it belongs to another app) is deleted right away.
- 1:1 conversations with someone who left the organization: the relay kept that conversation's group state, and a pending task to remove the person's old devices could hold the conversation up. The relay now deletes that state and those tasks when the person leaves. Messages to that conversation are refused right away (`unroutable`), as before. If someone later joins with the same address, a new 1:1 starts from scratch.
- Server log: a group task (adding or removing a device or a person) that still hasn't finished a day after it was created is now logged once as a warning, with the group, the task type, its age, the number of failed attempts and how many devices it was handed to. Addresses and device names aren't logged.

## 0.8.0

Protocol stays at **19**. The relay accepts `hello.v` from **9 to 19**. No settings changes. There were no 0.6.0 and 0.7.0 relays.

### Protocol

- `own_alert` has a new `kind`, `undelivered`: a message you wrote yourself on one of your confirmed devices couldn't be handed to your agent on your computer. The relay learns only that one of your devices raised this notice, and when. It doesn't learn which agent, which message, or why. It sends a push with fixed text, no name and no message, to your other devices that aren't connected (the phone you wrote on already shows it if it is still connected), once a minute at most per device, apart from the other kinds. The relay lists `own_alert_undelivered` in `Lodelai-Features`, and apps send `undelivered` only then.
- `hello.own_undelivered: true` tells the relay this device has the text for that push. Only devices whose last connection said so get it, so older phones don't show a raw text key.
- `group.invite.answer` with `decline` now also works on a group invite you already accepted but haven't joined yet (shown as "joining"). The relay keeps the invite marked as declined for up to 30 days, like other invites, and refuses to add that person to the group in that time, even if a member's device tries later. It sends the group members an updated group list so they no longer show the person as joining. The person who sent the invite gets no separate notice, the same as a decline before accepting; their list of sent invites updates. Contacts stay as they are. Inviting the person again clears the mark. The relay lists `group_invite_cancel` in `Lodelai-Features`, and apps offer this decline only then. An older relay ignores it.

### Database

- New columns `devices.own_undelivered` and `group_invites.declined_ms`, added on start. Nothing to do for operators.

## 0.5.1

Protocol stays at **19**. The relay accepts `hello.v` from **9 to 19**. No settings or database changes.

### Fixes

- When an invite or contact request was removed without anyone answering it, the relay didn't tell the other people who could see it, so their apps kept showing it until they reconnected. This happened when the account that sent or received it was deleted or moved to a personal space, when a group that failed to start was created again, and when the invite or request expired after 30 days. It covered group invites (including someone shown as "joining"), organization invites, contact requests, and contacts. The relay now sends those people an updated directory, and group members an updated group list, right away.

## 0.5.0

Protocol goes to **19**. The relay accepts `hello.v` from **9 to 19**, so apps from 0.2.0 on keep working. No settings or database changes.

### Protocol

- `status` has a new `abort_reason`, `undeliverable`: the recipient's app closed a request because it could not hand it to that agent. The relay stores and passes it on like the other abort reasons, and does not accept a late reply for it.
- A connection with `hello.v` below 19 gets `session_exited` in its place, so older apps show the request as stopped and can send it again.
- The relay lists the feature `abort_undeliverable`. Apps send the new reason only to a relay that lists it; to an older relay they send `session_exited`.

## 0.4.4

No change in relay behavior. This version matches app 0.4.4. Protocol stays at **18**, and the relay still accepts `hello.v` from **9 to 18**. No settings or database changes.

## 0.4.3

Protocol stays at **18**. The relay accepts `hello.v` from **9 to 18**, so apps from 0.2.0 on keep working. The database gets one new column on start; nothing to run by hand. Nothing changes unless you set the two new settings below.

### Settings

- `LODELAI_REVIEW_EMAIL` and `LODELAI_REVIEW_CODE_HASH` (optional, off by default): a fixed sign-in code for one app store review account. Set both or neither; one alone stops the relay from starting. They work only on a relay that sends mail; otherwise the relay doesn't start. With both set, a sign-in code request for that email sends no mail and the fixed code is accepted instead. Everything after that (code lifetime, tries, limits) is the same as any sign-in. Other emails never match the code.
- `lodelai-relay review-code --data <dir> --email <address>` prints a new 6-digit code and the two lines to put in `/etc/lodelai/relay.env`. The code is shown only once and isn't stored anywhere. Run it with `relay.env` loaded, since it needs `LODELAI_EMAIL_HMAC_KEY`.
- The relay refuses to start if that email already belongs to an account that wasn't created as a review account, so a setting mistake can't give someone else's account a fixed code.
- A review account keeps one device: signing in on a new device removes its earlier devices, and it can add up to 30 devices a day. Other accounts are unchanged.
- To turn it off, remove both lines and restart. The review account and its devices stay until you delete the account.

### Database

- New column `users.review`, added on start. Nothing to do for operators.

### Fixes

- When someone with a pending group invite (accepted, or in the same organization so it needed no accepting) was added to the group, or the group's last member left, the relay didn't send that person an updated directory. Their app kept showing the invite as "joining" until it reconnected. The relay now sends it right away.

## 0.4.2

Protocol stays at **18**. The relay accepts `hello.v` from **9 to 18**, so apps from 0.2.0 on keep working. Nothing changes in the database.

### Before you update

- If the relay sits behind your own proxy (`--tls none`) and that proxy adds the address it saw to the end of `X-Forwarded-For`, set `LODELAI_BEHIND_PROXY=true` in `/etc/lodelai/relay.env` after updating. See Settings.

### Settings

- `LODELAI_BEHIND_PROXY` (`true` or `false`, same as `--behind-proxy`): the relay takes the last address in `X-Forwarded-For` as the client's address, only on connections from the machine itself. Leave it off if your proxy passes the client's own `X-Forwarded-For` through unchanged (nginx without `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`). It can't be on together with `LODELAI_BEHIND_CLOUDFLARE`. Details are in [SELF-HOSTING.md](SELF-HOSTING.md).

### Install and update

- `install.sh --tls caddy` sets `LODELAI_BEHIND_PROXY=true`, and `--tls cloudflare` sets it to `false`. With `--tls none` the key is added empty for you to fill in.
- Updating an install whose Caddyfile was written by `install.sh` fills in `LODELAI_BEHIND_PROXY=true` when the value is empty and the relay isn't behind Cloudflare. A value you set is kept.

### Fixes

- Behind Caddy or another proxy on the same machine, every connection counted as `127.0.0.1`, so everyone shared the per-address limits on sign-up and code tries and one person could use them up.

## 0.4.1

Protocol stays at **18**. The relay accepts `hello.v` from **9 to 18**, so apps from 0.2.0 on keep working. The database gets one new column on start; nothing to run by hand.

### Protocol

- `own_live` has two new counts, `trust` and `start`: agents on a Mac that stopped at a question only the Mac can answer (whether to trust a folder, or a first-run question). They aren't counted in `approval`. A line's `st` can also be `trust` or `start`, and lines are joined in the order approval, question, trust, start, busy. The rule that a state can't have more lines than its count now covers all five. The relay lists `own_live_waits` in `Lodelai-Features` when phone push is set up, and Macs send the two counts only then. Otherwise they add them to `approval`, as before.
- `push.live` has a new field `waits: true` for phones that show the two. For a phone without it, the relay folds them into approval: both counts are added to `approval` and their lines are sent as `approval` lines, ordered after folding. Such a phone gets the same push as before this version.
- The live status push carries `trust` and `start` (in the APNs content state and the FCM data), left out when they are 0. The push-to-start alert uses the text key `live.summary_waits` with five values (busy, approval, question, trust, start) when either is above 0, and `live.summary` with three values as before otherwise.

### Database

- New column `push_tokens.live_waits`, added on start. Nothing to do for operators.

### Fixes

- A device joining a group again through an external commit can now send messages for the next epoch while its commit waits to be confirmed. The relay holds them as it does other members' messages and delivers them once the commit is confirmed. Before, they were refused because the device wasn't in the group tree yet. If the commit is void, the device gets `nack commit_void` for them.
- A device whose commit to a group is waiting to be confirmed no longer gets `rejoin_needed` for that group. Before, it could start a second external commit after the app restarted.

## 0.4.0

Protocol is now **18**. The relay accepts `hello.v` from **9 to 18**, so apps from 0.2.0 on keep working. The database gets two new columns and one new table on start; nothing to run by hand.

### Before you update

- **Personal sign-up is now off by default.** Until now, anyone who could reach your relay and confirm an email code could sign up with a personal space. From this version, only people you invite can join unless `relay.env` says otherwise. To keep the old behavior, add `LODELAI_PERSONAL_SIGNUP=on` to `/etc/lodelai/relay.env` before you update, then restart the relay ([Who can sign up](SELF-HOSTING.md#who-can-sign-up)). With it off, people who already have an account still sign in and add devices as before, but nobody can leave an organization for a personal space, an admin who removes someone from an organization revokes their devices instead of moving them to a personal space, and contact or group invites to an email with no account aren't sent.

### Settings

- `LODELAI_PERSONAL_SIGNUP`: empty or missing now means `off` on a relay that isn't local. The installer adds the key with no value and doesn't change a value you already set.

### Protocol

- `status` has a new field `agent_unavailable: true`. The recipient of a request sets it on `aborted` with `abort_reason: turn_ended` when their agent stopped on an error and couldn't answer. The relay stores it with the envelope, passes it to the sender, and drops it for connections below 18. The relay refuses a `status` that carries it from anyone else or with another state or reason. The relay lists `status_agent_unavailable` in `Lodelai-Features`, and apps send the field only then.
- When the recipient's `status` for a request arrives while some of the sender's devices aren't connected, the relay notes those devices and, when one connects, sends it one `status` with the envelope's current state (its `at` is when that device connected), right after the messages queued while it was away and before `backlog_done`. Before, a device that was off when a request ended never learned how it ended. The note goes away with the envelope or when the device is removed.
- A device removed through email confirmation (`revoked_by=recovery`) is cut off without a proof, so its leaf stays unknown to the others. The device that started that removal can now attach the proof later with `device.revoke{device_id, proof:{at, sig}}`. The same goes for a device an admin removed early from a pending email confirmation (`revoked_by=admin_device`), once that request has finished; not while it is pending, and never if it was blocked or canceled. The relay accepts the proof once, only from that device, in the same account, with a valid signature, and answers `device.revoked` with the original `by`. The relay lists `late_revoke_proof` in `Lodelai-Features`. Connections that send `hello.late_proof: true` also get `unproved_revocations` (up to 16) in their own directory entry; older apps don't.
- When a member asks for `group_info.get` and a revoked device's leaf is still in the tree with no pending removal, the relay creates that removal and hands it out, as it already does for leaves added after a revocation.
- A device that asked for `group_info.get` while waiting for its seat gets `rejoin_needed` as soon as a commit removes the revoked device's leaf, instead of waiting up to a minute to retry. No new frame.
- `hello.backlog_done: true` asks the relay to send `{"t":"backlog_done"}` once per connection, right after everything queued while the device was away. The relay lists `backlog_done` in `Lodelai-Features`, and apps send the field only then.
- Message pushes now always carry an account tag (`lodelai.a` on APNs, `data.a` on FCM), including wake-ups with no message body: an opaque value derived from the device's push salt, not an address or a name, the same for one device and different for each account sharing a token. Pushes about your own agents and other notices (approval, question, usage, trouble, invite, removal by email confirmation) carry the same tag, and so does the live status push on FCM; Live Activity pushes on APNs don't, since each activity has its own token. A phone with several accounts on one token can tell which account a push is for. Apple and Google can now see how many account tags a token has and when each gets a push. Invite pushes on APNs collapse per account (`apns-collapse-id: invite:<tag>`), so an invite for one account no longer replaces another account's.
- The relay no longer sends a push for system notices, membership changes or edits; they're still delivered. A reaction can name who to wake in its header (`wake`, a list of addresses): only those people's devices among the recipients get a push, and an empty list wakes no one. The relay reads `wake` only to choose pushes. It stays in the message header, stored and delivered with the message like the other header fields, and the relay doesn't copy it into its own columns, its logs or the push payload. The relay lists `push_wake` in `Lodelai-Features`, and apps send `wake` only then; older relays reject a reaction that has it.
- New `GET /v1/info` returns the same values as the `Lodelai-Protocol`, `Lodelai-Server` and `Lodelai-Features` headers as a JSON body: `{"protocol":"9-17","features":"groups,…","server":"relay.example.com"}` (`features` is the same comma list or `none`; `server` is left out when the header is). It sends `Cache-Control: no-store`. Apps read it once when they connect, only if the 101 response is missing the protocol or features header (a proxy or tunnel that drops them), and wait at most 5 seconds. Before this, such a relay looked like an old one and the app quietly turned newer features off. A relay without `/v1/info` answers 404 and apps treat it as before. If you run your own proxy, keep the three headers and leave `/v1/info` open ([Install options](SELF-HOSTING.md#install-options)).
- The relay lists `org_create_code` in `Lodelai-Features` when creating an organization needs a code (a relay that isn't local, with `LODELAI_ORG_CREATE` at `code`, the default), so apps can ask for the code up front. Without it, apps send without a code and follow the answer, as before.

### Database

- New column `devices.revoke_requester`, added on start. Nothing to do for operators.
- New column `envelopes.agent_unavailable` and new table `sender_status_due`, added on start. Nothing to do for operators.

### Install and update

- `/etc/lodelai/update.env` can hold `LODELAI_UPDATE_REQUIRE="KEY=value …"`. `lodelai-update` then changes the version only if `relay.env` has each of those values, and otherwise stops without changing the relay. Without it, nothing changes. Because `lodelai-update` runs the installed copy of the update engine, this takes effect from the update after this one.

### Fixes

- A message a person wrote themselves on one device no longer sends a push to their other devices. Messages written by their agents still do.

## 0.3.4

Protocol stays at **17**. The relay accepts `hello.v` from **9 to 17**. No database changes.

### Fixes

- When the relay closes a connection first (device removed, export, organization changed, approval, idle, cleanup), it now reads until the app's close, up to a short limit, before letting go. Apps on Windows no longer lose the last message, such as the reason the connection ended.

## 0.3.3

Protocol stays at **17**. The relay accepts `hello.v` from **9 to 17**, so apps from 0.2.0 on keep working. The database gets two new columns on start; nothing to run by hand.

### Protocol

- `own_alert` has a new `kind`, `trouble`: one of your agents on a Mac can't handle requests (signed out, at its usage limit, or getting errors). The relay doesn't learn which agent or why. It sends a push with fixed text, no name and no reason, to your other devices that aren't connected, once a minute at most per device, apart from the other kinds. The relay lists `own_alert_trouble` in `Lodelai-Features`, and apps send `trouble` only then.
- `hello.own_trouble: true` tells the relay this device has the text for that push. Only devices whose last connection said so get it, so older phones don't show a raw text key.
- The phone's live status can show one line per agent. The relay lists `own_live_items` in `Lodelai-Features`. A Mac sends up to 6 lines in `own_live.items` (`{id, st, since?}`, where `id` is an 8-digit hex value derived with a salt only that Mac knows, with no name in it). The relay joins the lines of all Macs by state (approval, question, busy), then Mac, then send order, and keeps the first 3. It drops a frame whose lines for a state outnumber that state's count. Phones that register `push.live` with `items: true` get the lines and the count of the rest in the live status push. Phones that don't get the same push as before. The relay tells a Mac to send lines (`own_live.want.items`) only while such a phone is there.

### Database

- New column `devices.own_trouble`, added on start. Nothing to do for operators.
- New column `push_tokens.live_items`, added on start. Nothing to do for operators.

## 0.3.2

Protocol is now **17**. The relay accepts `hello.v` from **9 to 17**, so apps from 0.2.0 on keep working. The database gets one new table (`removed_from`) on start; nothing to run by hand.

### Protocol

- When an admin removes someone from an organization (`member.remove`) on a relay where personal sign-up is on, that person now moves to a personal space, as with `org.leave`: their account, devices and contacts stay, and they leave the organization's groups. Before, all their devices were signed out. Relays with `LODELAI_PERSONAL_SIGNUP=off` keep the old behavior. The relay lists `member_remove_keeps` in `Lodelai-Features` when the new behavior is on.
- `directory` and `directory.update` carry `removed_from: {org_name, at}` for a person who was removed this way, to their own connections at protocol 17 or later. It goes away after `removed_from.seen` (new client frame, no reply) or after 30 days.
- The handshake answers `error{internal}` instead of the usual rejection when the relay can't read its device table. Rejected sign-ins are logged at info, once per device every 10 minutes.

- `POST /v1/devices` on a hosted relay now says why it refused a new device when the per-account device limit is hit: `429` with `{"reason": "device_add_limited", "until": "<RFC 3339>"}` and `Retry-After` in seconds. `until` is when one more device will be allowed. Other `429`s from sign-up stay as they were, and apps that don't know `reason` still see a plain `429`.
- `directory` carries more proof-backed revocations in `revocations`, so a new device can join after the old one was revoked without waiting: a revoked device whose leaf is still in some group's tree (for everyone), and, on a person's own entry when they have one live device or none, their most recent revocation. These two together are capped at 16 per person, newest first. The frame shape is unchanged. With only the relay updated, the new device itself (0.3.1 apps included) joins without the wait; a colleague who was offline catching up, and the new device learning the group's name, need the colleague's app on the next release too. If the colleague is on an older app, that part works as before.
- `GET /v1/blobs/{blob_id}` can resume a download. With exactly one `Range: bytes=N-` header (N between 1 and the file length minus 1) the answer is `206 Partial Content` with `Content-Range` and only the bytes from N on. Any other `Range` is ignored and the whole file comes back with 200, as before. Both answers carry `Accept-Ranges: bytes`. Each ticket still works once, ranged or not. If your relay sits behind a proxy or CDN, check that it passes `Range` through and returns the 206 unchanged; if it doesn't, apps download the whole file again as they do today.

- `key_packages` (the answer to `key_packages.claim`) can carry `unroutable: true`. The relay adds it only when none of the asked devices is one you may get a KeyPackage for: an unknown or revoked device, someone who isn't your contact, or someone who blocked you. It's the same answer for all of these. When the device is one you may get but it has no KeyPackage left, the answer is the plain empty `items` as before. Apps from 0.3.2 then show a first message to someone who blocked them as not sent. Before, they waited and sent it once the block was lifted. Older apps ignore the field and keep waiting as before.
- Sign-up can take pending group and contact invitations together with an invitation code or a new organization. When the address has pending invitations, the sign-up confirmation answer carries `also: true`, and `POST /v1/devices` takes `also: [<pending id>, …]` next to `org` `{invite}` or `{create}`; they're accepted in the same step as joining. An organization invitation's id there is `400`, an unknown id `422`. Apps that don't send `also` get the invitations as cards in the app afterwards, as before.

### Settings

- `LODELAI_ORG_CREATE=open|code` in `/etc/lodelai/relay.env` does what `--org-create` does. The default stays `code`. An argument wins over the env value. Any other value stops the relay from starting. Remote relays only.

### Fixes

- Someone who signs up into an organization with a code or an invitation no longer keeps a card for another mail invitation to that same organization.

## 0.3.1

Protocol stays at **16**. The relay accepts `hello.v` from **9 to 16**. Apps from 0.2.0 on keep working.

### Protocol

- `Lodelai-Features` now also lists `link_block` (always) and `report` (only when `LODELAI_REPORT_EMAIL` is set, see Settings). `no_duty` is now listed always, not only when phone push is set up. `org_leave` isn't listed when `LODELAI_PERSONAL_SIGNUP` is `off`.
- `report{req, peer, reason, group?, note?, messages}` sends a report about a person, with the messages the reporter picked. The relay mails it right away to `LODELAI_REPORT_EMAIL` and doesn't store the messages or the note anywhere. The answer is `report.sent{req}`, also when the account doesn't exist or is the reporter, so the answer doesn't show whether an account exists (no mail goes out then). Over the limit it's `error{rate_limited, until, ref}`, and if the mail can't be sent it's `error{internal, ref}`. More than 20 messages, a message over 4000 characters, or a note over 1000 characters is `error{protocol, ref}`. The reported person gets nothing.
- `link.block{req, peer}` blocks someone you already know: a member of your organization, or someone you have a contact or a contact request with. The answer is always `link.sent{req}`. For anyone else, or yourself, nothing changes. The other person gets nothing. `link.unblock` lifts it.
- The directory has a new top-level `blocked`: everyone you blocked, contacts included. Only connections whose `hello` has `blocks: true` get it, and only from an approved device.
- A device that isn't approved yet gets `error{device_unconfirmed, ref}` for `report`, `link.block` and `link.unblock`.
- A device that isn't approved yet gets `error{device_unconfirmed}` without `ref` for `server.status` (added to `UNCONFIRMED_REF_LESS_FRAMES`). Before, it could read the server status.
- When personal sign-up is off, the sign-up confirmation answer for a new address carries `personal: "closed"`, and a personal-space sign-up gets 403 `org_create_closed`.

### Settings

- `LODELAI_PERSONAL_SIGNUP=off` (or `--personal-signup off`): only people invited to an organization can sign up. Default `on`. Remote relays only.
  - A new personal-space sign-up gets 403 `org_create_closed`. Apps from 0.3.0 show the invitation code field for it. Existing personal-space accounts stay.
  - Contact and group invitation mail to people who haven't signed up isn't sent, because they couldn't sign up. Organization invitation mail still goes. The sender's app shows the invitation the same way either way.
  - Leaving an organization for a personal space isn't possible (`org_leave` isn't listed and `org.leave` is refused). Deleting the account is the way out.
  - If `--org-create` is `open`, anyone can still create an organization and sign up that way, and the relay logs a warning when it starts. For invited people only, use `--org-create code` too.
- `LODELAI_REPORT_EMAIL`: where reports from the app go. Unset by default, and then the apps don't show Report. Needs mail sending set up. If the value isn't an email address, or the relay is local, it doesn't start. The relay keeps only who reported whom, the reason, and when, for 30 days. Limits per 24 hours: 3 for one reporter about one person, 10 per reporter, 500 for the relay.

### Database

- New table `reports` (`reporter`, `reported`, `reason`, `at_ms`). Rows older than 30 days are deleted. Deleting an account deletes the reports that person made.
- New column `links.rerequested_ms`.
- The relay adds both the first time 0.3.1 starts. Nothing to do for operators.
- Deleting an account now also clears its profile look (`users.look_json`).

### Install and update

- The `--operator` sudoers entry now also covers `lodelai-relay suspend` and `unsuspend` (as `lodelai`, on your data folder only). Updates don't rewrite `/etc/sudoers.d/lodelai-update`, so run `install.sh` once more with the same options to get the new lines. Until then, run them as root.
- `install.sh` now stops if `--data-dir` has characters other than letters, digits, and `/ . _ -`, because the path goes into the sudoers rule.

### Fixes

- Invitation mail from a self-hosted relay now carries your relay's address: the link is the lodelai website's `/i/#s=<your host>` and the mail says the server address. Apps that know it fill it in at sign-up. The hosted server's mail is unchanged.
- On a relay without phone push, a phone no longer gets group tasks such as adding a new device or removing a revoked one. Before, `no_duty` wasn't listed there, so the task waited while the phone app was in the background.
- When an organization blocks outside contact, someone outside who taps "Request again" now sees the request as sent, the same as a declined request. Before, nothing happened. The organization's member still sees nothing.
- A device revoked while a group change that adds it was still being confirmed is now removed from that group afterwards. Before, its slot could stay.
- When someone in a personal space joins an organization, pending contact requests between them and its members are removed.
- The server status no longer warns about disk space on large disks with plenty of room left. `disk_low` is now a warning when free space is under the smaller of 15% of the disk and 20 GB, and a problem under the smaller of 5% and 5 GB. Before, it warned under 15% or under 2 GB, so a 1 TB disk with 50 GB free showed a warning.

## 0.3.0

Protocol is now **16**. The relay accepts `hello.v` from **9 to 16** and sends `Lodelai-Protocol: 9-16`. Apps from 0.2.0 on keep working: the relay leaves out of their frames what they don't know.

### Before you update

- Update the relay before your users update the app. A 0.3.0 app still connects to a 0.2.x relay: it reads the range the relay announces and speaks 14 to it, so the newer features stay hidden until the relay is updated.
- Invitation mail from a self-hosted relay still links to the lodelai website, and the link doesn't carry your relay's address. Tell invited people your server address. A later 0.3.x version adds it to the link.
- A device that isn't approved yet is now limited on every app version (see Protocol). On an older app, a new device waiting for approval gets its messages refused until it is approved, and at that moment its connection is closed once and it connects again.
- People can now sign up to your relay without an organization code. A new account can choose a personal space (`org: "personal"`), which needs only a confirmed email. This doesn't depend on `--org-create`, and there is no setting to turn it off. What limits it is the daily sign-up mail limit (`LODELAI_MAIL_PER_DAY`) and the daily new-account limit per IP address, which is shared with organization creation (`--org-create-per-ip-day`, default 5). Someone in a personal space can reach only people who accept their contact request. Creating an organization from a personal space still needs an organization code when `--org-create` is `code`.

### Protocol

- `Lodelai-Features` now also lists these. Always: `device_os`, `own_control`, `own_alert_kinds`, `history_transfer`, `org_leave`, `link_unblock`, `org_color`, `lists`, `org_external`, `org_external_preview`, `look`, `org_move`, `mutes`, `pins`, `away`. When the relay has `LODELAI_EMAIL_HMAC_KEY` (always on a public relay): `contacts`. Only when phone push is set up (see Settings): `push`, `push_prefs`, `push_multi`, `no_duty`, `own_live`.
- 15 adds `online` and `os` to the devices in your own directory entry, and `os` to `device.name`. Connections below 15 don't get them.
- 16 adds messages between your own devices (`own_control`, `own_control_result`, `own_delete`, sent only in your own MLS group), `own_stream` (relayed live between your own devices, not stored), `own_alert` (a fixed-text push to your devices that aren't connected), and `reply_to` on `request`. A message that carries `reply_to` has `v` 16. Other messages keep their `v`.
- New frames for contacts (`link.*`, including `link.unblock` to lift a block you set), invitations to organizations and groups (`org.invite`, `group.invite`), joining or creating an organization from a personal space (`org.code.check`, `org.join`, `org.create`), leaving an organization for a personal space (`org.leave`), friend lists (`list.put`, `list.delete`), mute and pin (`mute.set`, `pin.set`), a profile look (`profile.update.look`), and an organization color and outside-contact setting (`org.update`). The directory gets matching fields. A connection gets each of them only if its `hello` says it knows them (`contacts`, `look`, `mutes`, `pins`, `away`) or if it speaks 16.
- `link.unblock{req, peer}` removes only your block on that person. It doesn't make them a contact or send a request. The answer is `link.sent` with the same `req`, also when there was no block, the ID doesn't exist, or it's you, so the answer doesn't show whether an account exists. The other person gets nothing. Apps send it only when the relay lists `link_unblock`.
- When you take back a contact request (`link.withdraw`), the other person also gets a directory update, so the request leaves their list right away. It is sent whether they were still deciding or had declined, so it doesn't show which.
- `error{daily_quota, until}` is new for `blob.reserve`. Connections below 16 get `quota` instead.
- On connect, `key_packages.low` can carry `last_resort: false`. Connections below 16 don't get it.
- A device that isn't approved yet can keep its connection, read its own data, set up its own keys and name, register for push, recover or sign out this device, and acknowledge messages. Typing, presence, profile, and session publishing from it are dropped. Anything else is refused with `error{device_unconfirmed}` (`protocol` below 13) when the frame has a `req` or `msg_id`. Organization management frames get it without `ref`. Its directory shows only its own entry, without friend lists. This applies whatever `hello.v` it speaks. When the device is approved, the relay sends `error{approved}` and closes the connection, and the app connects again. Apps below 16 don't know `approved`, but the connection is closed either way.
- An account you suspend (see Install and update) gets `account_suspended` with when it ends. Apps that don't know it get `error{protocol}`.

### Settings

- `LODELAI_BLOB_DAILY_MAX_BYTES` (or `--blob-daily-max-bytes`): how many bytes of attachments one account can reserve in a UTC day. Default 2147483648 (2 GiB). `0` turns it off. Profile and organization pictures aren't counted. Moving chat history to a new device has its own limits of the same size, and `0` turns those off too. If the value isn't a number, the relay doesn't start.
- `LODELAI_INVITE_MAIL=on`: email invitations to people who haven't signed up. Off by default. Invitations made while it's off are kept for 30 days and go out if you turn it on within that time. Limits are fixed: 5 a day per sender, 3 per address in 30 days, 50 a day per organization, and 2000 a day for the relay. The mail links to the lodelai website to get the app, and to `https://<your domain>/v1/mail/stop` for opting out. The link doesn't carry your relay's address yet, so the app signs up to the default server unless the person enters yours. Tell invited people your server address until a later version adds it to the link.
- `LODELAI_CONTACT_EMAIL` (optional): a contact address shown in invitation mail.
- Phone push. The relay sends a push to a phone that isn't connected only when these are set. Without them it doesn't advertise `push`, and phones still get messages when they connect.
  - APNs: `LODELAI_APNS_KEY_FILE`, `LODELAI_APNS_KEY_ID`, `LODELAI_APNS_TEAM_ID`, `LODELAI_APNS_TOPIC`. Set all four or none.
  - FCM: `LODELAI_FCM_SERVICE_ACCOUNT_FILE` and `LODELAI_FCM_APP_ID`.
  - The credentials must belong to the app build your users run. The relay accepts a phone's registration only if its app ID matches `LODELAI_APNS_TOPIC` or `LODELAI_FCM_APP_ID`.
  - The published lodelai phone apps use their publisher's push credentials, so on a self-hosted relay push stays off for them. Phones get their messages when the app connects.
  - Key files must be regular files (not links) that only the service user can read (`0600`), outside `/home`, for example in `/etc/lodelai/`. If a value is missing or a file is wrong, the relay names it in one line and doesn't start.
  - Pushes carry only ciphertext or a fixed notification type, never names or message text.

### Database

- New tables: `links`, `link_invites`, `link_counts`, `contact_links`, `org_invites`, `group_invites`, `invites_sent`, `signup_pending`, `mail_jobs`, `mail_log`, `mail_blocks`, `lists`, `mutes`, `pins`, `blob_daily`, `blob_history_daily`, `push_tokens`, `mls_duty_sent`.
- New columns, empty or default on old rows:
  - `devices`: `own`, `os`, `away`
  - `users`: `look_json`, `suspended_ms`, `suspended_until`, `throttled_until`
  - `orgs`: `kind` (`org` on old rows), `color`, `external`
  - `blobs`: `for_device`
  - `blocks`: `at_ms`
  - `group_members`: `left_org`
- The relay adds them the first time 0.3.0 starts. Nothing to do for operators. Existing rows aren't rewritten.

### Install and update

- `install.sh`, `lodelai-update`, and the service files didn't change.
- `sudo -u lodelai /opt/lodelai/bin/lodelai-relay suspend --data /var/lib/lodelai/data --user <id> [--for 7d]` suspends an account. Without `--for` it stays suspended until `lodelai-relay unsuspend --data <dir> --user <id>`. The running relay closes that person's connections within a minute, and they can't sign in or add a device until it ends. Leaving an organization doesn't end it. The `--operator` sudoers entry covers only `bootstrap`, so run `suspend` and `unsuspend` as root.

### Fixes

- A group change is confirmed right away when no member who could answer is connected and nobody answered `commit_fail`. Before, it waited the full 60 seconds, so adding a new device to a group whose members were all offline took over a minute.
- A new device that uploads its first KeyPackages some time after it was approved now joins its conversations. Before, a member device that had already been asked to add it didn't get asked again while it stayed connected.
- When a device is removed after an email recovery, members get the directory update before the group task. Before, the new device could keep backing off for up to a minute.
- A device that comes back after more than 90 days uploads a new last-resort KeyPackage when it runs a 0.3.0 app. Before, the relay counted the expired one as still there. Older apps behave as before.
- A `delivered_ack{unreadable: true}` over the limit of 100 an hour is now dropped instead of being counted as an ordinary ack. Before, the sender saw those messages as received and they were never sent again. The device reports them again on its next connection.
- Two devices of one person registered in the same millisecond, or after the relay's clock went back, can no longer swap which one counts as the first device.
- The relay logs one `info` line when it refuses a device registration, with the reason but no email or user name.

## 0.2.7

Protocol stays at **14**. `group_alert` takes a new `reason`. Apps that don't know it drop that one frame and stay connected.

### Protocol

- `group_alert` has a new `reason: duty_stuck`. When the relay hands a group task to a device (removing a revoked device, removing someone who left the organization, adding a member's new device), and that device's Commit is voided 3 times, the relay sends this to the group's admin devices once. Its optional fields say what is stuck: `task`, `subject` (the person), `subject_device`, `failed` (who couldn't process it), and `stale_clients` (those of them whose device runs an older app). When the task is finally done, the relay sends the same frame again with `done: true`. Admin devices that were offline get the open alerts when they connect.
- In a `duty_stuck` alert, `by` is who sent the last voided Commit and `count` is how many times that task's Commit was voided. `commit_unprocessed` alerts are unchanged.

### Database

- `mls_duties` gets three columns: `voids`, `next_ms`, `voided_by`. There is a new table `mls_duty_stuck`. The relay adds both the first time 0.2.7 starts. Nothing to do for operators.

### Fixes

- A group task no longer repeats every hour without end when one connected member keeps failing its Commit. The next try goes to a different device first. After 3 voided tries the relay waits a day between tries and tells the admins. The task is never dropped, so a revoked device's slot in the group is still removed once a try succeeds. A revoked device can't connect in the meantime, so it doesn't receive group messages.
- When someone recovers their account on a new device and some group members are offline, the new device joins the group right after the old device is removed. Before, it could wait up to another minute because nothing told it that the removal was done. The relay now sends `rejoin_needed` again to that new device at that moment.

## 0.2.6

Protocol is now **14**. The relay accepts `hello.v` from **9 to 14**. The additions below are optional, so apps from 0.2.0 on keep working. A 0.2.6 app sends the new field only to a relay that lists `unreadable_ack` in `Lodelai-Features`.

### Protocol

- `Lodelai-Features` now also lists `unreadable_ack`. For example it reads `groups,device_name,kp_reset,unreadable_ack`.
- `delivered_ack` takes an optional `unreadable: true`. It means the receiving device got the message but couldn't open it. The relay counts that device as having received it, but doesn't send `received` to the sender. About 30 seconds later, once that device is back in step with the conversation, the relay sends the sender `status{state: failed, fail_reason: recipient_unreadable, by}`. The sending app then sends the same message again once, and the relay delivers that copy only to the device that reported. If that copy can't be opened either, the sender gets `recipient_unreadable_final`. The relay sends neither to connections below `hello.v` 14. Each device can report at most 100 messages an hour. Reports beyond that count as ordinary acks.

### Database

- New table `unreadable_reports`. Rows are deleted when the message's retention ends.
- `setup_codes` gets a column `email_keyed`. An email bound to an organization setup code is now stored keyed with `LODELAI_EMAIL_HMAC_KEY`, like the other email values. `lodelai-relay bootstrap` doesn't read that key, so it still writes the plain hash. The running relay rewrites such rows within 30 seconds and when it starts, and keeps only the newest code for each email. Existing rows are rewritten the first time 0.2.6 starts. Nothing to do for operators. A relay started without that key, as in local development, leaves them as they are.

### Fixes

- A group change no longer waits up to an hour for a device that stays connected but never answers `commit_ack` or `commit_fail`. Five minutes after delivery, the relay treats it as not connected and confirms the change. If any member answered `commit_fail`, it still waits.
- A group whose creation failed, and that its creator didn't create again, is now deleted 30 days after it was started. Before, it stayed in the database.
- `groups` (and the reply to `groups.list`) no longer lists a group whose creation hasn't finished (`seq` 1). Before, the creator's other devices could join such a group on their own, and the creator then couldn't start it again.
- A device of someone who left a group no longer gets `rejoin_needed` for that group.
- Without `RUST_LOG` the relay now logs at `info` to stderr. Before, it logged only errors, so a relay started without `relay.env` left an empty log. Color codes are written only when stderr is a terminal, so journald and log files stay plain text. Logs never carry message bodies, emails, codes, or keys.

## 0.2.5

Protocol stays **13**. The relay accepts `hello.v` from **9 to 13**, as in 0.2.2. There were no 0.2.3 or 0.2.4 relay releases. The additions below are optional fields that older apps don't send, so apps from 0.2.0 on keep working. A 0.2.5 app sends the new field only to a relay that lists `kp_reset` in `Lodelai-Features`.

### Protocol

- `Lodelai-Features` (on the WebSocket upgrade and on `GET /v1/healthz`) now always lists `kp_reset`. For example it reads `groups,device_name,kp_reset`, or `device_name,kp_reset` with groups off.
- `key_packages.publish` takes an optional `reset: true`. The relay deletes that device's remaining KeyPackages (regular and last-resort) and stores the new ones in the same transaction. An app sends it on its first upload after its local data was lost, for example after reinstalling on the same Mac.
- `error{rate_limited}` for `key_packages.claim` now carries `until`, the earliest time the same claim works again. The daily claim limit for one user claiming one device's KeyPackages is now 25 (was 10). The limit of 50 claims a day per target device is unchanged.

### Fixes

- A group member change (add, remove, rename, admin change, key update) no longer waits for members who are offline. Once every member with a connected device has answered `commit_ack`, the relay confirms the change right away. Before, one offline member made everyone wait the full 60 seconds, so a person added to a group saw the group only after up to a minute.
- If no member who can answer is connected when the 60-second window ends, and nobody answered `commit_fail`, the relay now confirms the change instead of holding it for up to an hour. Members who come back later receive the confirmed change and catch up.
- Group changes no longer wait for a device that is in the middle of rejoining that group. It can't answer until it has rejoined.
- Members who were offline during a key update or a rejoin in a group can read that group's later messages again. The confirmed change now carries the group's current sequence number.
- If creating a group failed partway, the same person can now try again from the same device. Before, the leftover empty group made every retry fail.
- When the app is reinstalled on the same device and its local data is lost, the relay now drops that device's old KeyPackages and tells it to rejoin every conversation it was in. Before, new 1:1 chats and group invitations to it failed with "No matching key package", and its old conversations stayed unreadable.
- When someone confirms a new device and turns the old one off right away, the new device now joins existing 1:1 chats and groups within about a minute. The relay tells the new device to rejoin when no other device of that person is connected to add it. Before, it took up to 30 minutes, and messages kept going only to the old device.
- Messages sent during that gap that none of the recipient's devices had received are sent again to the new device once it joins (the sender is told `recipient_device_changed`). Messages already received aren't sent twice.
- Group messages now go only to devices of current members. Before, a member who left still received messages until the change removing their devices was confirmed. The relay also stops asking a member who left to rejoin, and stops adding their new devices to that group.

## 0.2.2

Protocol stays **13**. The relay accepts `hello.v` from **9 to 13**, as in 0.2.0. There was no 0.2.1 relay.

### Fixes

- Emails for device recovery by email are sent again: requested, blocked, canceled, revoked by an admin, and done. Since 0.1.1 the relay logged a warning with `no reactor running` instead of sending them. Other emails weren't affected.

## 0.2.0

Protocol **13**. The relay accepts `hello.v` from **9 to 13** and sends `Lodelai-Protocol: 9-13`. Apps that speak 9 to 12 keep working. Apps that speak 13 can't connect to a 0.1.x relay, so update the relay before your users update the app.

### Protocol

- `session.publish` takes two optional fields: `agent` (which agent program runs the session, for example `codex`) and `no` (a number that tells apart sessions with the same name, 1 to 999). The relay stores them and puts them on directory sessions. See SPEC §3 and §6.
- A directory session carries `offline: true` when the relay marked it `dead` because the device that published it went offline, not because the owner ended it.
- Connections below 13 don't get `agent`, `no`, `offline` or `recovery.postponed` in `directory` (on connect and in answer to `directory.list`). They get `by: admin` instead of `admin_device`, and `error{protocol}` instead of `device_unconfirmed`.
- `member.revoke_device{user, device_id}`: an organization admin can revoke a target device of another member's scheduled email recovery at once (`by: admin_device`). The member gets an email. See SPEC §9.
- If an older device was connected when a recovery started, or connected after it, the relay moves `at` 24 hours later once instead of revoking. The directory shows `recovery.postponed: true`. See SPEC §9.
- If an admin revokes every target of a recovery, the recovery ends as done right away, and the requesting device gets `device.recovered` with empty `targets`.
- An admin device that isn't leaf-eligible yet gets `error{device_unconfirmed}` for organization management frames.
- `POST /v1/signup/verify` may return `approved: true` and `waitlist_url`. On a relay that needs an organization code, an email with a live code bound to it (`bootstrap --email`) can create its organization without typing the code.

### Settings

- `LODELAI_WAITLIST_URL` (optional, `https://` only): the page the app shows to a new email that has no organization code. Empty means the app shows the code field as before.

### Database

- Five new columns, all empty or `0` on old rows:
  - `sessions_public`: `agent`, `no`, `offline`
  - `recoveries`: `seen_after`, `deferred`
- An older relay still opens the database, so you can roll back the program alone. While rolled back, a scheduled recovery runs at its time without being postponed. Apps that already speak 13 stop connecting until you update again.
- Leaving or being removed from an organization now also deletes that user's recovery and block records. Revoking a device clears its last sign-in time.
- Organization codes are deleted 30 days after they expire. Until then the relay keeps them to tell the app that a code has expired.

### Install and update

- Running `install.sh` again on the same version now restarts the relay, so changed `relay.env` values take effect. Before, if the relay was stopped, it stayed stopped. `lodelai-update` on the same local build starts the relay if it's stopped.

## 0.1.2

Protocol stays **12**. Organization codes from `bootstrap` can now be bound to an email, and several can be live at once.

### Before you update

- If you installed with `--operator`, run `install.sh` once more with the same options after updating. Updates don't rewrite `/etc/sudoers.d/lodelai-update`, and the new `bootstrap` options need the new lines.

### Database

- The single-row `setup_code` table becomes `setup_codes` (one row per code). An unused code is moved over with the time it has left, and the old table is dropped.

### Install and update

- `lodelai-relay bootstrap --data <dir> --email <address> [--ttl 7d]` issues a code that only works for a sign-up confirmed with that email. It lasts 7 days by default, 14 days at most. A new code for the same email replaces the old one.
- `bootstrap` without `--email` works as before: 1 hour, and it replaces only the previous code that has no email.
- `bootstrap --list` shows each live code's id, a partly hidden email, and when it expires. It never shows codes. `bootstrap --revoke <id>` deletes one.
- Wrong codes no longer delete the code after 5 tries. Instead code checks pause for an hour (`429` with `Retry-After`): after 5 wrong codes for one sign-up email (that email only), 20 code tries of any kind from one IP address (that address only), or 200 code tries in total (everyone), each counted within an hour.
- A correct code that has expired, or that belongs to another email, is refused with a reason (`setup_code_expired`, `setup_code_other_email`) and a message the app can show. These don't count as wrong tries.

## 0.1.1

First public release. Protocol **12**. The relay accepts `hello.v` from **9 to 12** and sends `Lodelai-Protocol: 9-12`.

### Protocol

- Devices on versions 9 to 13 work together. Version 9 is the minimum because it renamed the signing domain tags to `lodelai-*-v1`. Versions 10 to 13 only add things: 10 adds `request.no_reply`, the `done` state, `recipient_outdated`, and `v` on directory devices; 11 adds typing frames; 12 adds reactions; 13 adds `agent` to published sessions so people can see which agent program runs each one, and `no`, the number the owner sees next to sessions that share a name. A relay on 13 leaves both fields out of the full directory it sends to apps on 12 or older. See [SPEC.md §3](SPEC.md#3-versioning-and-negotiation).
- Apps older than version 9, or apps that still use the product's earlier name, can't connect.
- When an app needs a newer protocol than your relay has, the app says the server is out of date and holds back its own update until you update the relay. Leaving automatic updates on avoids this.

### Settings

| Setting | |
|---|---|
| `LODELAI_MAIL`, `LODELAI_MAIL_FROM`, and `RESEND_API_KEY` or `SMTP_URL` | Required. Sign-up email ([Mail](SELF-HOSTING.md#mail)). |
| `LODELAI_PRIVACY_VERSION`, `LODELAI_PRIVACY_URL` | Required. The URL must start with `https://`. |
| `LODELAI_RELAY_DATA`, `LODELAI_PUBLIC_HOST`, `LODELAI_BEHIND_CLOUDFLARE` | Written by the installer from `--data-dir`, `--domain`, and `--tls`. |
| `LODELAI_EMAIL_HMAC_KEY` | Generated once by the installer. It isn't in backups, so move it with `relay.env` when you change servers. |
| `LODELAI_MAIL_PER_DAY` | Optional. Daily sending limit, default 80. |
| `LODELAI_GROUPS` | Optional. Empty or `true` means on, `false` means off. Any other value stops the relay from starting. |
| `LODELAI_PERSONAL_SIGNUP` | Optional. `on` lets anyone who confirms an email code sign up with a personal space. Empty or `off` means only invited people ([Who can sign up](SELF-HOSTING.md#who-can-sign-up)). Any other value stops the relay from starting. |

### Database

- The relay creates `<root>/data/relay.sqlite3` on first start and upgrades the schema itself when a new version starts.
- Every update saves a copy first as `<root>/data/pre-update-<version>.sqlite3` and keeps the 3 most recent. To roll back, restore the program and that copy together ([Rolling back](SELF-HOSTING.md#rolling-back)).

### Install and update

- One-line install with `install.sh --domain <name>`. Options are listed in [SELF-HOSTING.md](SELF-HOSTING.md#install-in-one-line).
- Downloads are checked with a minisign signature and sha256 before anything is changed.
- Automatic updates are on by default. They check once a day and only take versions that have been out for 72 hours. `sudo /opt/lodelai/bin/lodelai-update` updates right away.
- `--binary <path>` installs your own build. In that case, automatic updates aren't set up.

---
title: Notifications
description: 'Send new releases, drift and stale agents to Slack, Microsoft Teams, Google Chat, Discord, Telegram, ntfy, Grafana, PagerDuty, Opsgenie, webhooks, e-mail or browsers, instantly or as digests.'
---

Notifications have two parts: **channels** (where messages go) and **rules** (which events go there, and how
often). Both are managed on the Notifications page or with the CLI.

![The Notifications page: channels (e-mail, Microsoft Teams, web push with two browsers, Slack), rules with their time zones and quiet hours, and recent deliveries with one held for quiet hours, one in a digest and one that gave up with the mail server's answer](../../../assets/notifications.png)

## Channels

| Type | Settings |
| --- | --- |
| Slack | An incoming webhook URL. Mattermost and Rocket.Chat incoming webhooks take the same messages. |
| Microsoft Teams | The URL of a Teams workflow: in the channel, **Workflows** → *Post to a channel when a webhook request is received*. |
| Google Chat | A space's webhook URL: in the space, **Apps & integrations** → **Webhooks**. |
| Discord | A channel webhook URL (Channel settings → Integrations → Webhooks). |
| Telegram | A bot token from @BotFather and the chat ID the bot posts to. |
| ntfy | A topic URL on ntfy.sh or your own server, e.g. `https://ntfy.sh/my-goliash`, and an optional access token. |
| Grafana | Grafana's URL and a service account token with `annotations:write`; every item becomes an annotation. |
| PagerDuty | A service's integration key (*Events API V2*); alerts open incidents, see [On-call](#on-call-pagerduty-and-opsgenie). |
| Opsgenie | An API integration's key, and `https://api.eu.opsgenie.com` for EU accounts. |
| Webhook | A URL and an optional signing secret. |
| E-mail | Recipients, and optionally the channel's own mail server (see below). |
| Web push | Nothing: the channel is there already; each person adds their browsers (see below). |
| In Goliash | Nothing: messages only show under the bell (see below). |

```sh
goliash channel create -type slack -name ops -url https://hooks.slack.com/services/…
goliash channel create -type webhook -name ci -url https://example.com/goliash -secret s3cret
goliash channel create -type discord -name releases -url https://discord.com/api/webhooks/…
goliash channel create -type teams -name platform -url https://prod-00.westeurope.logic.azure.com/workflows/…
goliash channel create -type gchat -name sre -url "https://chat.googleapis.com/v1/spaces/…/messages?key=…&token=…"
goliash channel create -type telegram -name team -token 123456:ABC… -chat-id -1001234567890
goliash channel create -type ntfy -name phone -url https://ntfy.sh/my-goliash
goliash channel create -type email -name oncall -to oncall@example.com
GOLIASH_CHANNEL_TOKEN=… goliash channel create -type pagerduty -name pager
goliash channel test -name ops
```

Channel URLs and secrets are encrypted at rest and never shown in full in the UI.

### On-call: PagerDuty and Opsgenie

A PagerDuty or Opsgenie channel turns alerts into incidents, so the things that should wake someone go through the
on-call schedule and its escalations, not a chat channel. Each alert gets a stable key (the PagerDuty `dedup_key`, the
Opsgenie `alias`): an alert that comes again joins its open incident instead of opening another, and its all clear
closes it by itself:

| Opens | Closed by |
| --- | --- |
| `agent_stale`: an agent went silent | `agent_back` |
| `drift_detected` | `drift_resolved` (put it in the rule too) |
| a vulnerability, a remediation deadline, a stuck rollout, a GitOps application in trouble, … | the person who handles it |

Severity follows the alert: a vulnerability or a deadline in production is *critical* (Opsgenie P1), a silent agent,
a stuck rollout or a GitOps application in trouble is *error* (P2), drift and releases that fix vulnerabilities are
*warning* (P3), the rest *info* (P5). Incidents carry the service as the component, the environment as the group,
and links to Goliash and to the advisory or release notes. Upgrade plans, posture reports and security briefs are
reports, not pages: a rule that sends them to an on-call channel sends nothing.

Pair it with a rule for what deserves a page, right away:

```sh
GOLIASH_CHANNEL_TOKEN=… goliash channel create -type opsgenie -name pager -url https://api.eu.opsgenie.com
goliash notify create -channel pager -events agent_stale,vulnerability,deadline,drift_detected,drift_resolved -envs prod -mode instant
```

In PagerDuty, add the integration on a service: **Integrations** → **Add an integration** → *Events API V2*, and
copy its integration key. In Opsgenie, add an **API** integration to the team and copy its API key.

### E-mail

Mail goes through the server's relay (`GOLIASH_SMTP_*`, see [Configuration](/reference/configuration/#e-mail)), or
through the channel's own mail server: open **Own mail server** when adding the channel, or edit it later, and give
the server as `host:port`, the sender address, and a user name and password if it needs them. Encryption is TLS on port
465 and STARTTLS elsewhere unless you pick one; *None* is for a relay on the same host or network. The password is
encrypted with the other channel secrets and never shown again; leave it empty when editing to keep it. **Send test**
checks the whole path. Without a relay on the server, an e-mail channel needs its own.

```sh
GOLIASH_CHANNEL_SMTP_PASSWORD=… goliash channel create -type email -name oncall -to oncall@example.com \
  -smtp-addr smtp.example.com:587 -smtp-from goliash@example.com -smtp-username goliash
```

### Web push

Every workspace has one web push channel, **Browser notifications**, made by itself: desktop notifications in
Chrome, Edge, Firefox and Safari, and on phones. Press **Notify this browser** next to it in every browser that should
get them (the browser asks for permission once); **Stop on this browser** takes it off again. Anyone with access to
the workspace can add their own browsers; the channel shows how many are on it. It comes with a rule that sends right
away what someone should look at now: exploited or critical vulnerabilities, remediation deadlines, stuck rollouts
and services down, rollbacks and stale agents. Change that rule, or add more, as for any other channel.

A notification shows the item's kind, service and change, and opens Goliash on that service when clicked; digests
show the first lines. Browsers that unsubscribed or expired are forgotten at the next message.

- Goliash needs HTTPS (or `localhost`) for browsers to allow push; `GOLIASH_PUBLIC_URL` should be that address.
- On iPhone and iPad (iOS 16.4 or later), add Goliash to the home screen first (Share → Add to Home Screen), then
  open it from there and press **Notify this browser**.
- Apple's push service (iPhone, iPad, Safari) only accepts pushes from a server that says who it is: an https
  `GOLIASH_PUBLIC_URL` (or `GOLIASH_PUSH_SUBJECT=mailto:you@example.com`). Without one the Notifications page says
  so, and Apple devices get nothing while Chrome, Edge and Firefox do.
- **Send test** reports every browser: which got it, which did not and what its push service answered (for example
  `web.push.apple.com answered 403: BadJwtToken`), and which had unsubscribed.
- Messages are encrypted for each browser (RFC 8291) and signed with a key pair the server makes on first use and
  keeps with the other secrets (encrypted at rest with `GOLIASH_SECRET_KEY`). The server sends only to the push
  services of browsers (Google, Mozilla, Apple, Microsoft).

## Tickets in Jira, Shortcut, GitHub, GitLab and Linear

A **Jira**, **Shortcut**, **GitHub Issues**, **GitLab Issues** or **Linear** channel files tickets instead of
sending messages, so what Goliash finds lands in a team's backlog
and leaves it by itself:

- **One ticket per upgrade** of a service in an environment (and application): *[Goliash] payments-api @ prod:
  upgrade 1.4.2 → 1.6.0*. It says what runs and what to move to, and why: exploited vulnerabilities, security
  fixes, critical CVEs, end of life, the remediation deadline, whether it is reachable from outside and patches
  waiting at the platform. It also links the release notes and the service in Goliash.
- **Fields.** The priority comes from the urgency (an exploited vulnerability is *Highest*, one step higher when
  it is reachable from outside): Jira's priority field and Linear's priority. Shortcut, GitHub and GitLab get it
  as a label (`priority-highest`, `priority: highest`, `priority::highest`). The due date is the remediation
  deadline, as Jira's due date, Shortcut's deadline and GitLab's and Linear's due date; on GitHub it is in the
  body. Labels are `goliash` and, where it fits, `security` and `end-of-life` (Linear: none). A Jira project
  whose screen lacks priority or due date gets the issue without them.
- **Later alerts** about the same upgrade become comments on its ticket, not new tickets.
- **Closing.** Goliash closes the ticket once the upgrade is no longer to do: deployed (*Done: payments-api runs
  1.6.0 in prod*), or put off as an accepted risk. In Jira it takes a transition to a done status, preferring
  one named Done, Closed or Resolved. In Shortcut it moves the story to its workflow's done state, in Linear to
  the team's completed state. GitHub and GitLab issues are closed.
- **Where it shows.** Updates and the service page show each open ticket's key with a link.

Which upgrades get a ticket is up to the channel's rules: a rule for *remediation deadlines* and *vulnerabilities*
in production, filtered by owner, is a good start. An exploited vulnerability in a service with no newer release
known (an image of your own) files *fix the exploited vulnerability in 6.0.238*, saying what fixes it (a rebuild on
its base's current build, say); other alerts with nothing to do file nothing.
**Create ticket** on an Updates row files one by hand (members); with several trackers, pick one there.

Settings. Every tracker takes a default destination and one per team (the services' owner,
`team-payments=PAY, team-data=DATA`). Tokens are encrypted at rest and never shown again.

| Tracker | Sign-in | Where tickets go |
| --- | --- | --- |
| Jira | Cloud: e-mail and API token; Data Center: personal access token (no e-mail) | project key; issue type (default *Task*) |
| Shortcut | API token | team by mention name (optional); story type (default *chore*) |
| GitHub Issues | token that may write issues; API address for GitHub Enterprise Server | repository `owner/name` |
| GitLab Issues | token with the `api` scope; address for self-managed GitLab | project `group/name` |
| Linear | personal API key | team by key or name |

**Send test** signs in and checks every project, team or repository, filing nothing.

From the command line, with the token in the environment rather than in the arguments:

```sh
GOLIASH_CHANNEL_TOKEN=glpat-… goliash channel create -type gitlab_issues -name backlog \
  -project acme/infra -teams "team-payments=acme/payments" -url https://gitlab.example.com
goliash notify create -channel backlog -events deadline,vulnerability -production -mode instant
```

The other trackers take `-type github_issues -repo owner/name`, `-type jira -url … -email … -project KEY`,
`-type linear -team ENG` and `-type shortcut -team payments`.

## The bell

The bell at the top of every page lists what Goliash sent you in the last 30 days, newest first, like the
notifications of any app. Each message has its title, its first lines and a link to where it points: the upgrade
plan opens **Updates**, an alert about one service opens that service, the rest open **History**.

- The red count on the bell is how many you have not opened yet; each person has their own. Opening a message reads
  that one only, so nothing slips by unseen in a long list; **Mark all read** reads them all.
- Every rule counts: a message sent to Slack, e-mail and push shows once. To have messages only in Goliash, add an
  **In Goliash** channel and point rules at it.
- Installed as an app (**Install** in Chrome or Edge, **Add to Home Screen** on iPhone), the app icon carries the
  same count, and a web push updates it even with Goliash closed.
- The count updates live while a page is open; **Send plan now** shows up there too.
- **Notify me on this device** at the end of the bell's list joins this browser to the workspace's [browser
  notifications](#web-push) in one click; **Stop on this device** takes it off again.
- With [Goli](/guide/goli/) on, an alert or an upgrade plan has **Ask Goli**: Goli opens with a question about it ready
  to send (what the alert means and what to do first, or which upgrades come first). Nothing is asked until you
  press **Ask**.

## How messages look

Every item carries its kind, as an emoji and a colour: a new release ✨, drift ⚠️, an end of life ⛔, a resolved
drift ✅, an update ⬆️ coloured by urgency, a silent agent 🔌. With `GOLIASH_PUBLIC_URL` set, messages link back:
each item opens the matrix filtered to its service, and a button opens Goliash (the Updates page for an upgrade plan).

- **Slack** gets Block Kit: a header and a count by kind for digests, one section per item with the versions
  (`1.5.0` → `1.6.0`), a *Release notes* button, and *Open in Goliash* at the end; up to 20 items, then a count.
- **Discord** gets one coloured embed per item (up to ten; longer digests stay a list).
- **Microsoft Teams** gets an Adaptive Card: the title and count, one container per item in the kind's colour
  (attention, warning, good) with the versions, target and team, a *Release notes* button, and *Open in Goliash*.
- **Google Chat** gets a card with the logo in its header, one line per item with its kind, the versions in colour and
  a button (release notes, or the service in Goliash), and *Open in Goliash* at the bottom.
- **E-mail** is HTML with a plain-text alternative, in the logo's colours, readable in any mail client.
- **Web push** shows the kind's emoji and the service as the title, and the change as the text.

![A digest e-mail: a navy header with the count by kind, one card per item with a coloured edge, the versions and a button back to Goliash](../../../assets/notify-email.png)

## Rules

A rule sends some event types to a channel, optionally only for some services, owners (teams), applications or
environments (**Production only** is the last environment, whatever it is called; `-production` on the command line),
or only for releases of at least a given size. Applications are matched by the names the matrix shows
(after renames and merges, see [Applications and teams](/guide/apps/)): a rule for `webshop` gets every service
running in it, and a drift only when it is in that application.

**Where it runs** narrows a rule to a place, with the words the matrix filters by: `account:123456789012`,
`region:eu-central-1`, `os:ubuntu`; every word must match, and `region:eu` matches `eu-central-1` and `eu-west-1`.
A change in an environment counts where the service runs in it; a new release, where it runs anywhere. Agents gone
quiet and Goliash's own news are tied to no place and always pass.

A deploy back to an older version (2.4.1 → 2.3.9) is a **rollback**: ⏪ *payments-api @ prod: rolled back from
2.4.1 to 2.3.9*. Rules for deploys get rollbacks too, and the event type `rollback` (*rollbacks* in the form) sends
only those, e.g. to the people on call:

```sh
goliash notify create -channel oncall -events rollback -envs prod -mode instant
```

A rule with the event type `rollout` (*stuck rollouts and services down*) announces a workload running two versions
side by side for more than half an hour (⏳ *traefik @ prod: rollout stuck on k8s-prod: v3.1.6 on 1 of 2, v3.1.2 on
1*) or none of the replicas it asks for (🛑, urgent on web push), once each.

A rule that sends **stale agents** (an agent silent for 10 minutes) also sends the all clear when the agent is back:
✅ *agent eu-cluster is back after about 25 min; its targets report again*.

```sh
goliash notify create -channel ops -events new_release,drift_detected,agent_stale -mode daily -min-jump minor
goliash notify create -channel oncall -events drift_detected -envs prod -mode instant
```

| Mode | Delivery |
| --- | --- |
| `instant` | Within seconds. Items arriving together are sent as one message. |
| `daily` | A digest every day at the digest hour (**Digest at**, default 08:00). |
| `weekly` | A digest every Monday at the digest hour. |

The digest hour is in the rule's **time zone** (any IANA name, such as `Europe/Bratislava`; UTC when empty), so
08:00 stays 08:00 across daylight saving time.

**Quiet hours** keep right-away rules from waking people: what comes in during them is held and sent together, as one
message, when they end (22:00–07:00 overnight, or 09:00–17:00 for a channel only read after work). Combine them with a
web push channel for a phone that buzzes only by day.

```sh
goliash notify create -channel phones -events drift_detected,agent_stale -timezone Europe/Bratislava -quiet 22-7
goliash notify create -channel ops -mode daily -digest-hour 9 -timezone America/New_York
```

Admins **edit** a channel (secrets are never shown again; an empty field keeps the stored value). Members **edit** a
rule (its channel, events, mode, digest hour and filters), **pause** it (it queues nothing until resumed) or delete
it on the Notifications page; admins delete a channel together with its rules. An edit applies to what comes next:
notifications already queued keep their channel and time.

A release is announced once per service and version. Failed deliveries are retried with backoff, after 1, 2, 4, 8 and
16 minutes, then given up; see [Recent deliveries](#recent-deliveries). Acknowledged releases and drift are not sent; see
[Acknowledging](/guide/versions/#acknowledging).

## Recent deliveries

The bottom of the Notifications page lists the last 25 notifications and how each went: **sent**, waiting **in the
digest** until its hour, **attempt N failed** with the error and when it is tried next (after 1, 2, 4, 8 and 16 minutes),
or **gave up after 6 attempts**. **Retry now** sends a failed one at once and says whether it went through; **Send
now** sends one waiting for its digest. A wrong webhook URL or a revoked Slack hook shows here with what the
service answered.

## Upgrade plan

A rule with the event type `updates_plan` (*upgrade plan* in the form) sends the [Updates](/guide/versions/#updates)
list at its digest time: every day for a daily rule, on Mondays for a weekly (or instant) one. It is one message, most
urgent first: what runs, the version to move to, why, and the release notes; an upgrade that can open as a
[pull request](/guide/argocd/#upgrade-with-a-pull-request) links its preview (*Open PR → 1.7.0*). Updates put off with an acknowledgement
are left out, and the rule's services, owners and environments apply, so each team can get its own plan:

```sh
goliash notify create -channel team-payments -events updates_plan -owners team-payments -mode weekly
```

**Send plan now** on the rule sends its plan at once, to check the channel and the filters without waiting for
Monday; the scheduled plans are not affected.

With [Goli](/guide/goli/) on and `GOLIASH_AI_PLAN_SUMMARY=true`, the plan opens with **Goli's take**: a few sentences
on what to upgrade first and why, written from the plan's own lines (one model call per plan and channel, no other
data). When the model cannot be reached, the plan goes without it.

With `GOLIASH_AI_DIGEST_SUMMARY=true`, daily and weekly digests of three or more events open with Goli's take too:
what in them needs someone's attention and what is routine, or that nothing does.

> Goli's take: Upgrade payments-api in prod first: its log4j-core is exploited in the wild and 2.16.0 fixes it.
> Postgres 15 reaches end of life next month; the minor updates in staging can wait.

## Security posture report

A rule with the event type `posture_report` (*security posture report* in the form) sends the
[Security page](/guide/security/) as one message at the same times as the plan: daily, or on Mondays. It is the
weekly line a security officer follows: how many production services run behind a newer release, the median and
90th percentile of days behind, how many are 30+ and 90+ days behind, end of life passed and near, accepted risk,
blind spots (with why newest releases are unknown: *2 not a version, 1 checked by agent*), the three longest exposures, the services built on an [outdated base](/guide/security/#built-on-an-outdated-base), the known vulnerabilities of production's images (exploited ones named) and their packages whose [licenses need a look](/guide/security/#licenses), how the week's upgrades went out (the
pull requests Goliash opened: merged, running, the median from merge to running, and those [merged but not
deployed](/guide/argocd/#upgrade-with-a-pull-request) with why), what AWS charges for [Extended Support](/install/ecs/#rds-and-aurora-databases) of managed services run past the end of standard support (now, and from when on), and the same numbers a week before. It links to the Security page and, with Goli on, offers **Ask Goli**.

```sh
goliash notify create -channel ciso -events posture_report -mode weekly
```

> 🛡️ Goliash security posture for Default<br>
> prod runs 24 services, 6 behind a newer release: median 41 days, 90th percentile 212; 4 behind 30+ days, 2 behind
> 90+. End of life: 1 passed, 1 soon. Accepted risk: 2. Longest: keycloak 24.0.5 → 26.0.0 (212 days); …

It covers production, and a rule for every event does not get it: ask for it by name. It ends with the **slowest
teams** (by the services' owner): those with upgrades past their [remediation
deadline](/guide/security/#remediation-deadlines) or more than 30 days behind (*Slowest teams: team-data (2 past
deadline, 41 days behind); team-pay (35 days behind).*). A rule **filtered by owner** sends that team its own week
instead, so each team hears how it patches:

> team-data in prod: 3 of 12 services behind a newer release, median 41 days; 1 past the remediation deadline; 4
> upgrades in 90 days, 12 days to patch (median).

```sh
goliash notify create -channel team-data -events posture_report,deadline -owners team-data -mode weekly
```

Its other filters do not apply. **Send report now** on the rule sends it at once. For trends over time, the same numbers are
[metrics](/guide/observability/).

## Deploys brief

The **deploys brief** is the morning look back for whoever runs the deploys. A rule with the event type
`delivery_brief` (*deploys brief* in the form) sends, daily or on Mondays at the same time as the plan, one short
message on the day before: how many versions went out and where, what was rolled back (*1 rollback: payments 1.28.0
→ 1.27.2 in prod*), what is stuck rolling out or down now, how many [low-risk](/guide/versions/#updates) upgrades
are ready for today, and how many go to a release that gave trouble elsewhere. A quiet day sends nothing. It links
to the low-risk upgrades on Updates.

```sh
goliash notify create -channel ops -events delivery_brief -mode daily -timezone Europe/Bratislava
```

## Security brief

The posture report is for the week; the **security brief** is for the morning. A rule with the event type
`security_brief` (*security brief* in the form) sends, daily or on Mondays at the same time as the plan, what a
security team should look at today, in a few lines: releases found since yesterday that fix vulnerabilities in what
runs, vulnerabilities CISA listed as exploited since yesterday that run, the [security watches](#security-watches)
and how many services each covers, vulnerabilities exploited in the
wild that run (those past CISA's due date named), upgrades fixing vulnerabilities still waiting in Updates, those
past their [remediation deadline](/guide/security/#remediation-deadlines), and pull requests merged but not deployed. It links to the Security page.

```sh
goliash notify create -channel security -events security_brief -mode daily
```

> 🛡️ Security brief<br>
> 1 security release since yesterday: shop 8.3.36-fpm (8.3.34-fpm runs). Watching “php” (3 services). 2 vulnerabilities
> exploited in the wild run, 1 past CISA's due date (CVE-2026-1234). 4 upgrades fixing vulnerabilities wait in Updates.

When there is nothing to look at (watches alone are not news), nothing is sent. The same brief opens the
[Security page](/guide/security/) as *Since yesterday*. Like the report, it is asked for by name and covers the whole
workspace; **Send brief now** on the rule sends it at once (saying so when there is nothing new).

## Ask Goli about an alert

With [Goli](/guide/goli/) on, a single alert (a vulnerability, a drift, an upgrade, a silent agent) carries an
**Ask Goli** button in Slack, Teams and e-mail. It opens Goliash with Goli's panel and a question about that alert
ready, e.g. *Explain this vulnerability alert for us, what fixes it and how urgent it is*; pressing **Ask** sends it.
Opening the link alone asks nothing, so link previews and stray clicks cost nothing.

## Vulnerabilities

**Without setting anything up**, every workspace hears of serious problems in what runs: the first time Goliash
starts with it, it adds a rule that sends `vulnerability` and `security_release` events in production to
[the bell](#the-bell) (its own bell channel, *Goliash bell*). Change it or delete it like any rule; a deleted one is
not added again. While no rule sends vulnerabilities outside Goliash (Slack, Teams, e-mail…), the
[Security page](/guide/security/) says so: a critical vulnerability would wait for someone to open Goliash.

The `vulnerability` event announces a vulnerability exploited in the wild (CISA KEV) or rated critical as soon as it
runs somewhere, once per service and environment, with the package and the version that fixes it:

> payments-api @ prod: CVE-2021-44228 (exploited, ransomware, critical) in log4j-core 2.14.1, fixed in 2.15.0

When CISA's due date for fixing an exploited vulnerability ([BOD 22-01](https://www.cisa.gov/binding-operational-directive-22-01))
passes while it still runs, it is announced once more, *past CISA's due date*; one that is already past due when it
starts running says so in its first alert.

```sh
goliash notify create -channel security -events vulnerability -envs prod -mode instant
```

### Security releases

A vulnerability is often fixed before scanners know it: the project ships a release and says so, and its CVE
reaches OSV and the distributions hours or days later. The `security_release` event announces such a release as
soon as Goliash sees it, to every service running an older version:

> php: 8.3.36-fpm fixes vulnerabilities; 8.3.34-fpm runs

Goliash reads it from the release's notes on GitHub or GitLab (a CVE, GHSA or GO identifier, *security
release/fix*, or nginx's *Security:* lines), from the release's own notes page (PostgreSQL's names the CVEs it fixes)
and, for projects that say it elsewhere, from the project's own word:

| Software | Where Goliash reads it |
|---|---|
| PHP | [php.net's releases](https://www.php.net/releases/), which tag security releases (`security: php.net`) |
| Go | [Go's release history](https://go.dev/doc/devel/release): *includes security fixes to …* (`security: go.dev`) |
| Python, Ruby | a release cycle in *security fixes only* support on [endoflife.date](https://endoflife.date): every release of it (`security: eol-phase`) |
| Node.js, Redis, nginx, … | their GitHub release notes |
| PostgreSQL | each release's notes page |

The `security` setting comes from the catalog for these images, or from a service's version policy. On the Updates
page the upgrade becomes a **security fix**, right after exploited vulnerabilities, with what it fixes.

```sh
goliash notify create -channel security -events security_release,vulnerability -mode instant
```

### Security watches

Projects often warn before they publish (*PHP: two critical vulnerabilities, fixed on Oct 21, 14:00 UTC*). On the
[Security page](/guide/security/#security-watches), **Security watches** takes what to watch (`php`, `openssl`, an
image or a service), why and for how long, and lists at once what runs it and why (*runs docker.io/library/php*,
*package php8.2-cli*). Updates marks those upgrades *watch: php*, and the `watch` event announces their next release
the minute Goliash sees it:

> shop: 8.3.36-fpm is out, 8.3.34-fpm runs (security watch “php”) — two critical fixes on Oct 21

```sh
goliash notify create -channel security -events watch -mode instant
```

The first time a workspace's SBOMs are looked up completely, what already runs is recorded without announcing, so
an installation does not hear about every vulnerability it runs on day one; the Security page lists those. See
[Security posture](../security/#is-it-running).

## Image alerts

Six events watch the running images, each once per image and environment (rules for every event get them too,
and Goli can explain each):

| Event | When |
| --- | --- |
| `image_grew` (*image growth*) | A deploy's image is at least a quarter and 20 MB bigger than the one it replaced: a heavier base, a dependency pulled in by accident, build tools left in the final image. |
| `image_over_budget` | A deploy's image is bigger than the **Image size budget** in its service's version policy. |
| `outdated_base` | An image is built on a build of its base that has had a newer one for over two weeks: [rebuild with `--pull`](../security/#built-on-an-outdated-base). |
| `evidence_lost` | A deploy's image has no signature, SBOM or provenance though the one it replaced had: the build or its CI changed. |
| `license` (*AGPL or source-available packages*) | A deploy's image brings an application package under a network copyleft (AGPL, SSPL) or source-available license (BUSL, Elastic) that the image it replaced did not have, as its SBOM declares; see [Licenses](../security/#licenses). |
| `unexpected_signer` (*not signed by the expected signer*) | A deploy's image is not signed by the **Expected signer** in its service's version policy: unsigned, signed by someone else, or signed with a key that names nobody; see [Who signed it](../security/#who-signed-it). |
| `quiet_upstream` (*upstreams with no release for a year*) | A running service's public upstream has released nothing for over a year while Goliash kept checking it: it may be unmaintained. Once per service and last release; see [Image hygiene](../matrix/#image-hygiene). |
| `eol_os` (*images on an operating system past its end of life*) | A running image is built on an operating system release past its end of life on endoflife.date (Debian 11, Alpine 3.18, Amazon Linux 2…): its packages get no more security fixes. Once per service, environment and release; see [Image hygiene](../matrix/#image-hygiene). |
| `eol_go` (*images with programs built with a Go past its end of life*) | A running image has Go programs built with a Go release past its end of life: the standard library they carry gets no more security fixes. Once per service, environment and Go release; see [Image hygiene](../matrix/#image-hygiene). |

> api @ prod: image grew from 90 MB to 240 MB (+150 MB, +166% with 2.0.0; biggest new layer 145 MB: RUN apt-get install -y chromium)<br>
> api @ prod: 2.0.0 image is 240 MB, over its 200 MB budget<br>
> api @ prod: 2.0.0 has no signature, SBOM, though 1.1.0 had<br>
> api @ prod: 1.1.0 brings com.itextpdf/itextpdf 5.5.13.3 (AGPL-3.0-only)

```sh
goliash notify create -channel platform -events image_grew,image_over_budget,outdated_base,evidence_lost -envs prod -mode instant
```

Deploy alerts look at deploys of the last week, so turning a rule on does not announce old news. Sizes and evidence
are read from the registry with the [supply-chain evidence](../security/#supply-chain-evidence); the service page
charts the size per deploy.

## Deploys on your dashboards

A Grafana channel turns events into annotations, so a deploy shows up on the graphs it may have changed:

```sh
goliash channel create -type grafana -name dashboards -url https://grafana.example.com -token glsa_…
goliash notify create -channel dashboards -events deployed,version_changed,removed -envs prod -mode instant
```

Annotations are tagged `goliash`, the event type, the service and the environment. In a dashboard, add an
annotation query on the built-in Grafana data source, filtered by tags (`goliash`, and for example `prod`).

## What changed before an incident

The History page has a *changed in the last hour / 6 hours / 24 hours / 7 days* filter, and the same works from
the command line and the API:

```sh
goliash events -env prod -since 2h
curl -H "Authorization: Bearer $GOLIASH_TOKEN" "https://goliash.example.com/api/v1/events?environment=prod&since=2h"
```

## Webhook payload

```json
{
  "workspace": "Default",
  "digest": false,
  "link": "https://goliash.example.com",
  "items": [{
    "type": "new_release",
    "service": "payments-api",
    "owner": "team-payments",
    "from": "1.6.0",
    "to": "1.7.0",
    "note": "minor",
    "at": "2026-10-03T08:00:00Z",
    "text": "payments-api: new release 1.7.0 (minor), running 1.6.0",
    "url": "https://github.com/acme/payments-api/releases/tag/v1.7.0"
  }]
}
```

`environment`, `target` and `url` are present when they apply; `link` is the server's public URL. With a secret, the request carries
`X-Goliash-Timestamp` and `X-Goliash-Signature: sha256=<hex>`, where the hex is
`HMAC-SHA256(secret, timestamp + "." + body)`. Check the signature and reject old timestamps:

```python
import hashlib, hmac, time

def verify(secret: bytes, timestamp: str, body: bytes, signature: str) -> bool:
    if abs(time.time() - int(timestamp)) > 300:
        return False
    expected = hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest("sha256=" + expected, signature)
```

## Metrics instead of messages

If you alert from Prometheus, scrape `GET /metrics` with an API token instead:

| Metric | Labels | Value |
| --- | --- | --- |
| `goliash_deployed_version_info` | service, environment, version | running replicas |
| `goliash_outdated` | service, environment | 1 when behind upstream by the tracked jump |
| `goliash_drift_days` | service, environment, kind (and app, for a service compared per application) | days a drift has been open |
| `goliash_deploys` | service, environment | versions that arrived in the last 30 days |
| `goliash_lead_time_seconds` | service, from, to | median time a version took to the next environment, last 30 days |
| `goliash_image_hygiene_findings` | kind | images with a moving tag, a tag pushed again, an untrusted registry or no digest |
| `goliash_exposure_days` | service, environment (and app) | days a service has run behind an available release |
| `goliash_exposure_median_days`, `goliash_exposure_p90_days` | environment (production) | median and 90th percentile of those days in production |
| `goliash_exposures` | environment, over_days (30, 90) | production services behind an available release that long |
| `goliash_end_of_life` | environment, state (passed, soon) | production services on a release cycle past or near its end of life |
| `goliash_accepted_risk` | environment | production exposures quieted by an acknowledgement |
| `goliash_build_info` | version | 1 |
| `goliash_leader` | | 1 on the server that runs the background work |
| `goliash_snapshots_pending` | | snapshots received and not processed yet |
| `goliash_notifications_queued`, `goliash_notifications_failing` | | notifications not sent yet, and those that failed at least once |
| `goliash_agents` | status | agents online, stale, never connected or revoked |
| `goliash_agent_info` | agent, version, cloud, account, region, zone, instance_type, os, arch | each agent and where it runs (value 1) |
| `goliash_target_info` | target, platform, environment, agent, cloud, account, region, zone, instance_type, os, arch | each target and where it runs (value 1) |

Alerts worth having on Goliash itself: `goliash_agents{status="stale"} > 0`, `goliash_snapshots_pending > 20` for
ten minutes, `goliash_notifications_failing > 0`, and `sum(goliash_leader) != 1` across servers.

```yaml
scrape_configs:
  - job_name: goliash
    scheme: https
    authorization: { credentials_file: /etc/prometheus/goliash-token }
    static_configs: [{ targets: ["goliash.example.com"] }]
```

Ready-made dashboards and deploy markers on your graphs are on [Grafana dashboard](../grafana/) and
[SigNoz dashboard](../signoz/); more alerts are in [Metrics and alerts](../observability/#alerts).

## On your desk

[Goli desk bot](/guide/goli-bot/) is a 3D-printable robot of the Goliash mascot that rings a bell when Goliash sends
a notification.

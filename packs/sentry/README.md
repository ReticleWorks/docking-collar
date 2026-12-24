# Sentry

Projects, issues and events, with resolve and assign.

| | Operations |
| --- | --- |
| Read, on from the start | `sentry_list_organizations`, `sentry_list_projects`, `sentry_list_issues`, `sentry_get_issue`, `sentry_list_issue_events`, `sentry_get_issue_event` |
| Write, needs a grant | `sentry/resolve_issue`, `sentry/assign_issue` |
| Destructive, needs a grant by name | `sentry/delete_issue` |

## Set up

```sh
packs/install.sh sentry my-collar
cat > my-collar/keys/sentry.key    # paste the token, press Enter, then Ctrl-D
collar call --config my-collar/collar.json sentry_list_organizations
```

Create an internal integration in Sentry under *Settings → Developer settings*, with read
access to organization, project and *Issue & Event*. Writes need *Issue & Event: Write*, and
deleting needs *Admin*.

## Allow writes

The starter policy reads and changes nothing. In `my-collar/policy.json`, add one line
to the agent:

```json
"service_writes": ["sentry"]
```

`"sentry"` allows every write above. To allow less, name single operations:
`"sentry/resolve_issue"`. A destructive operation always needs its own name, such as `"sentry/delete_issue"`.
The change works at once, and every write leaves a receipt.

## Good to know

- For data stored in the EU, set `origin` to `https://de.sentry.io`. For your own server, use its address.
- An event can contain what your users typed. Check your Sentry data scrubbing before you let an agent read events.
- `sentry_get_issue_event` with `"event":"latest"` is the quickest way to a stack trace.

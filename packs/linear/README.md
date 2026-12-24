# Linear

Issues, comments, teams and workflow states, through the GraphQL API.

| | Operations |
| --- | --- |
| Read, on from the start | `linear_get_me`, `linear_list_teams`, `linear_list_team_states`, `linear_list_users`, `linear_list_issues`, `linear_search_issues`, `linear_get_issue` |
| Write, needs a grant | `linear/create_issue`, `linear/update_issue`, `linear/create_comment`, `linear/update_comment` |
| Destructive, needs a grant by name | `linear/delete_issue` |

## Set up

```sh
packs/install.sh linear my-collar
cat > my-collar/keys/linear.key    # paste the token, press Enter, then Ctrl-D
collar call --config my-collar/collar.json linear_get_me
```

Create a personal API key in Linear under *Settings → Security & access*. A key can be
limited to reading and to single teams.

## Allow writes

The starter policy reads and changes nothing. In `my-collar/policy.json`, add one line
to the agent:

```json
"service_writes": ["linear"]
```

`"linear"` allows every write above. To allow less, name single operations:
`"linear/create_comment"`. A destructive operation always needs its own name, such as `"linear/delete_issue"`.
The change works at once, and every write leaves a receipt.

## Good to know

- `linear_create_issue` takes a `team_id` from `linear_list_teams` and a `state_id` from `linear_list_team_states`.
- Every GraphQL document is fixed in the catalog. An agent fills variables and cannot send its own query.
- A key goes into the `Authorization` header as it is. For an OAuth token, set `"credential_prefix": "Bearer "`.
- GraphQL reports many errors with status 200. For a write, `collar` then answers `OUTCOME_UNKNOWN`: check the issue before you try again.

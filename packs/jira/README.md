# Jira

Search, issues, comments and status changes in Jira Cloud.

| | Operations |
| --- | --- |
| Read, on from the start | `jira_get_me`, `jira_list_projects`, `jira_list_issue_types`, `jira_find_users`, `jira_search`, `jira_get_issue`, `jira_list_comments`, `jira_list_transitions` |
| Write, needs a grant | `jira/create_issue`, `jira/update_issue`, `jira/assign_issue`, `jira/add_comment`, `jira/transition_issue` |
| Destructive, needs a grant by name | `jira/delete_issue` |

## Set up

```sh
packs/install.sh jira my-collar
cat > my-collar/keys/jira.key    # paste the token, press Enter, then Ctrl-D
collar call --config my-collar/collar.json jira_get_me
```

Jira wants your email address and an [API token](https://id.atlassian.com/manage-profile/security/api-tokens) together, encoded. Instead of the
`cat` line above, run this and answer both questions:

```sh
printf 'Email: '; read -r email; printf 'API token: '; stty -echo; read -r token; stty echo
printf 'Basic %s' "$(printf '%s:%s' "$email" "$token" | openssl base64 -A)" > my-collar/keys/jira.key; unset token
```

Then set `origin` in `my-collar/jira.catalog.json` to your site, such as
`https://acme.atlassian.net`.

## Allow writes

The starter policy reads and changes nothing. In `my-collar/policy.json`, add one line
to the agent:

```json
"service_writes": ["jira"]
```

`"jira"` allows every write above. To allow less, name single operations:
`"jira/add_comment"`. A destructive operation always needs its own name, such as `"jira/delete_issue"`.
The change works at once, and every write leaves a receipt.

## Good to know

- Descriptions and comments are plain text with Jira wiki markup. The pack uses version 2 of the API for them, because version 3 wants a document tree.
- To change a status, read `jira_list_transitions` and pass its ID to `jira_transition_issue`.
- Tokens with scopes and service accounts use `https://api.atlassian.com/ex/jira/CLOUD_ID` and a bearer. This pack does not cover them.
- Jira Data Center has other paths for some reads and is not covered.

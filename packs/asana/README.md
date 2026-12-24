# Asana

Projects, sections, tasks and comments.

| | Operations |
| --- | --- |
| Read, on from the start | `asana_get_me`, `asana_find`, `asana_list_projects`, `asana_get_project`, `asana_list_sections`, `asana_list_tasks`, `asana_list_section_tasks`, `asana_list_my_tasks`, `asana_get_task`, `asana_list_subtasks`, `asana_list_comments` |
| Write, needs a grant | `asana/create_task`, `asana/create_subtask`, `asana/update_task`, `asana/complete_task`, `asana/add_comment`, `asana/move_task`, `asana/create_section`, `asana/create_project` |
| Destructive, needs a grant by name | `asana/delete_task` |

## Set up

```sh
packs/install.sh asana my-collar
cat > my-collar/keys/asana.key    # paste the token, press Enter, then Ctrl-D
collar call --config my-collar/collar.json asana_get_me
```

The token is a personal access token from the [Asana developer console](https://app.asana.com/0/my-apps).
It has the rights of its account, so a service account is a good choice for a team.

## Allow writes

The starter policy reads and changes nothing. In `my-collar/policy.json`, add one line
to the agent:

```json
"service_writes": ["asana"]
```

`"asana"` allows every write above. To allow less, name single operations:
`"asana/add_comment"`. A destructive operation always needs its own name, such as `"asana/delete_task"`.
The change works at once, and every write leaves a receipt.

## Good to know

- Start with `asana_get_me`, which gives the workspace IDs, then `asana_find` or `asana_list_projects`.
- Lists return 50 entries. Pass `next_page.offset` as `offset` for more.
- Custom fields, attachments and portfolios are not in this pack.

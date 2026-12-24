# GitLab

Projects, issues, merge requests and pipelines.

| | Operations |
| --- | --- |
| Read, on from the start | `gitlab_get_me`, `gitlab_list_projects`, `gitlab_get_project`, `gitlab_list_my_issues`, `gitlab_list_issues`, `gitlab_get_issue`, `gitlab_list_issue_notes`, `gitlab_list_my_merge_requests`, `gitlab_list_merge_requests`, `gitlab_get_merge_request`, `gitlab_list_merge_request_diffs`, `gitlab_list_merge_request_notes`, `gitlab_list_pipelines`, `gitlab_list_pipeline_jobs` |
| Write, needs a grant | `gitlab/create_issue`, `gitlab/update_issue`, `gitlab/create_issue_note`, `gitlab/create_merge_request`, `gitlab/retry_pipeline` |
| Destructive, needs a grant by name | `gitlab/create_merge_request_note`, `gitlab/merge_merge_request`, `gitlab/delete_issue` |

## Set up

```sh
packs/install.sh gitlab my-collar
cat > my-collar/keys/gitlab.key    # paste the token, press Enter, then Ctrl-D
collar call --config my-collar/collar.json gitlab_get_me
```

The token is a personal, group or project access token. The scope `read_api` covers the
reads, and writes need `api`.

## Allow writes

The starter policy reads and changes nothing. In `my-collar/policy.json`, add one line
to the agent:

```json
"service_writes": ["gitlab"]
```

`"gitlab"` allows every write above. To allow less, name single operations:
`"gitlab/create_issue_note"`. A destructive operation always needs its own name, such as `"gitlab/merge_merge_request"`.
The change works at once, and every write leaves a receipt.

## Good to know

- Projects are named by their numeric ID, which `gitlab_list_projects` gives.
- For your own server, change `origin` in the catalog. On a private network, also add `"allow_private": true`.
- `gitlab/merge_merge_request` needs the head commit that was reviewed.
- A comment on a merge request can approve it, because GitLab runs [quick actions](https://docs.gitlab.com/user/project/quick_actions/) such as `/approve` in the text. So `gitlab/create_merge_request_note` needs its own name.

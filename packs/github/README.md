# GitHub

Repositories, issues, pull requests, reviews and Actions runs.

| | Operations |
| --- | --- |
| Read, on from the start | `github_get_me`, `github_list_my_repositories`, `github_get_repository`, `github_get_latest_release`, `github_list_commits`, `github_list_issues`, `github_get_issue`, `github_list_comments`, `github_list_pull_requests`, `github_get_pull_request`, `github_list_pull_request_files`, `github_list_reviews`, `github_list_review_comments`, `github_list_workflow_runs`, `github_get_workflow_run`, `github_list_workflow_jobs`, `github_search_issues`, `github_search_repositories` |
| Write, needs a grant | `github/create_issue`, `github/update_issue`, `github/create_comment`, `github/create_pull_request`, `github/create_review`, `github/rerun_failed_jobs` |
| Destructive, needs a grant by name | `github/merge_pull_request`, `github/delete_comment` |

## Set up

```sh
packs/install.sh github my-collar
cat > my-collar/keys/github.key    # paste the token, press Enter, then Ctrl-D
collar call --config my-collar/collar.json github_get_repository '{"owner":"golang","repo":"go"}'
```

Use a [fine-grained token](https://github.com/settings/personal-access-tokens) limited to the repositories you need. Reading
takes *Contents*, *Issues*, *Pull requests* and *Actions* read access. Give write access
only for what you will allow below.

**No account?** In `my-collar/github.catalog.json`, delete the lines `credential`,
`credential_header` and `credential_prefix`, and add `"public": true`. Public repositories can
then be read without a token, 60 requests an hour. [catalog.example.json](../../catalog.example.json)
is a small catalog of this kind.

## Allow writes

The starter policy reads and changes nothing. In `my-collar/policy.json`, add one line
to the agent:

```json
"service_writes": ["github"]
```

`"github"` allows every write above. To allow less, name single operations:
`"github/create_comment"`. A destructive operation always needs its own name, such as `"github/merge_pull_request"`.
The change works at once, and every write leaves a receipt.

## Good to know

- For GitHub Enterprise Server, change `origin` in the catalog and put `/api/v3` in front of each `path`.
- `github/merge_pull_request` needs the head commit that was reviewed, so a later push is not merged by accident.
- File contents are not in this pack: a path with folders does not fit one URL segment. Share a clone as a folder instead.
- `github/create_review` comments or asks for changes. It cannot approve, because an approval can satisfy branch protection and start an automatic merge.

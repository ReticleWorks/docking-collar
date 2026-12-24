# X (Twitter)

Search, posts and accounts, and posting, through the X API v2. The API is paid.

| | Operations |
| --- | --- |
| Read, on from the start | `x_get_me`, `x_search_recent`, `x_count_recent`, `x_get_post`, `x_get_user`, `x_list_user_posts` |
| Public or final, needs a grant by name | `x/create_post`, `x/reply`, `x/delete_post` |

## Set up

```sh
packs/install.sh x my-collar
cat > my-collar/keys/x.key    # paste the token, press Enter, then Ctrl-D
collar call --config my-collar/collar.json x_get_user '{"username":"golang"}'
```

Create an app in the [X developer portal](https://developer.x.com/). There are two kinds of token:

- The **app-only bearer** token reads public posts. It cannot post, and `x_get_me` fails with it.
- An **OAuth 2.0 user token** with `tweet.read`, `users.read` and `tweet.write` can also post. It
  expires after about two hours, and `collar` does not renew it. Something else has to
  write a new one to `keys/x.key`, which is read again for each call.

## Allow posting

The starter policy reads and changes nothing. In `my-collar/policy.json`, add one line
to the agent:

```json
"service_writes": ["x/create_post"]
```

A post is public at once and cannot be taken back once people have seen it. So the catalog marks
posting, replying and deleting as `destructive`: each needs its own name, and `"x"` alone
allows none of them. The change works at once, and every call leaves a receipt.

## Good to know

- **Not tried with a real account.** We checked every request against the OpenAPI file that X publishes.
- X bills for each post that a read returns, so the page sizes are small and the pack allows 10 requests a minute.

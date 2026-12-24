# Research workspace

Sources that nobody can change, next to notes and drafts that the agent writes. No service
and no account.

| Folder | `writer` | `reader` |
| --- | --- | --- |
| `sources` | read | – |
| `notes` | read and write, except `notes/archive` | read |
| `drafts` | read and write | read |

```sh
packs/install.sh research-workspace my-collar
cp paper.md my-collar/sources/
collar call --config my-collar/collar.json sources_list '{}'
```

To use folders that you already have, change each `root` in `my-collar/collar.json`.

> Read everything in sources. Save the main claims to notes/claims.md, each with the file it
> comes from. Then write a one-page summary in drafts.

- The folder `sources` is `read_only` in the configuration, so no policy entry can open it for writing.
- Files moved into `notes/archive` can be read and no longer changed. Moving them is up to you.
- Agents read text. Convert a PDF to text or Markdown first.
- For finding sources, add [openalex](../openalex), [scholarly](../scholarly) or [zotero](../zotero).

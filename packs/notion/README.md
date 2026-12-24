# Notion

Search, pages, data sources, blocks and comments.

| | Operations |
| --- | --- |
| Read, on from the start | `notion_get_me`, `notion_list_users`, `notion_get_page`, `notion_read_page`, `notion_list_blocks`, `notion_get_database`, `notion_get_data_source`, `notion_list_comments` |
| Write, needs a grant | `notion/search`, `notion/query_data_source`, `notion/create_page`, `notion/update_page`, `notion/append_blocks`, `notion/create_comment` |
| Destructive, needs a grant by name | `notion/trash_page`, `notion/delete_block` |

## Set up

```sh
packs/install.sh notion my-collar
cat > my-collar/keys/notion.key    # paste the token, press Enter, then Ctrl-D
collar call --config my-collar/collar.json notion_get_me
```

Create an internal connection in the [Notion developer portal](https://www.notion.so/profile/integrations), and share
each page or database with it. The connection sees nothing else.

## Allow writes

The starter policy reads and changes nothing. In `my-collar/policy.json`, change
the `service_writes` line of the agent:

```json
"service_writes": ["notion"]
```

`"notion"` allows every write above. To allow less, name single operations:
`"notion/append_blocks"`. A destructive operation always needs its own name, such as `"notion/trash_page"`.
The change works at once, and every write leaves a receipt.

## Good to know

- **Why the starter policy has two entries in `service_writes`:** `notion/search` and `notion/query_data_source` only read, but Notion takes them as `POST` requests, and `collar` treats every `POST` as a write. `"notion"` covers them too. Keep both when you name single operations.
- `notion_create_page` accepts Markdown. A page under a page takes the title as `{"title":[{"text":{"content":"My page"}}]}` in `properties`.
- The pack pins `Notion-Version: 2026-12-01`. In this version a database holds one or more data sources, and rows are in the data source.
- Both destructive operations move content to the Notion trash.

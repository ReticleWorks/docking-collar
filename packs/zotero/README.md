# Zotero

Items, collections and notes of a personal or group library.

| | Operations |
| --- | --- |
| Read, on from the start | `zotero_list_items`, `zotero_get_item`, `zotero_list_item_children`, `zotero_list_collections`, `zotero_list_collection_items` |
| Write, needs a grant | `zotero/update_item`, `zotero/update_note` |
| Destructive, needs a grant by name | `zotero/trash_item` |

## Set up

```sh
packs/install.sh zotero my-collar
cat > my-collar/keys/zotero.key    # paste the token, press Enter, then Ctrl-D
collar call --config my-collar/collar.json zotero_list_collections '{"library":"users","library_id":"YOUR_ID"}'
```

Create a key at [zotero.org/settings/keys](https://www.zotero.org/settings/keys). The page also shows your user ID.
Give the key write access only if you will allow writes. For a group, use `"library":"groups"`.

## Allow writes

The starter policy reads and changes nothing. In `my-collar/policy.json`, add one line
to the agent:

```json
"service_writes": ["zotero"]
```

`"zotero"` allows every write above. To allow less, name single operations:
`"zotero/update_note"`. A destructive operation always needs its own name, such as `"zotero/trash_item"`.
The change works at once, and every write leaves a receipt.

## Good to know

- Every change needs the `version` from `zotero_get_item`. Zotero refuses the change if someone edited the item since.
- The pack cannot add items. The Zotero request that creates an item can also change or trash one, which a grant for writing should not allow. Add items in Zotero or with its browser button.
- An item goes to the trash, where you can restore it. Deleting for good needs a header that `collar` does not send.
- PDF text and attachment files are not in this pack.

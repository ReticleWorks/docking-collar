# Obsidian

Let an agent read your Obsidian vault and write only into the folders you choose. The pack
shares the vault as a folder. It needs no plugin and no account, and Obsidian does not have
to run.

| Folder | The agent can |
| --- | --- |
| The whole vault | read, list and find notes by name |
| `Daily` and `Drafts` | also create and change notes |
| `.obsidian` and `.trash` | see nothing. Plugin settings can hold keys. |

## Set up

```sh
packs/install.sh obsidian my-collar
```

In `my-collar/collar.json`, set the `root` of the folder `vault` to your vault:

```json
{"name": "vault", "root": "/path/to/your/vault", "protected_prefixes": [".obsidian", ".trash"]}
```

Once `root` is your real vault, add further agents in `policy.json` yourself: `install.sh` gives
no new agent access to a folder that you changed.

```sh
collar call --config my-collar/collar.json vault_search '{"pattern":"*.md","limit":5}'
```

Keep `my-collar` outside the vault. `collar` refuses to share a folder that contains its
own keys. To make the vault read-only, delete the `writes` line in `policy.json`. To allow
another folder, add it there, for example `"vault/Projects"`. There is no delete tool.

## Everyday work

**Daily note.** Adding to the end cannot lose what you typed. It creates the note if it is
missing:

```sh
collar call --config my-collar/collar.json vault_append_file \
  '{"path":"Daily/2027-01-15.md","content":"\n- Reviewed the budget draft\n"}'
```

**Change a draft safely.** `vault_edit_file` replaces one exact passage and is refused if
that passage is gone. `vault_write_file` replaces the whole note. Each write returns a
`sha256`. Pass it as `expected_sha256` in the next write, and the write is refused if you
or a sync changed the note in between:

```json
{"path": "Drafts/budget.md", "content": "…", "expected_sha256": "…from the last write…"}
```

**Frontmatter.** It is the block between the `---` lines at the top of a note.
`vault_read_files` with `"length": 1000` reads the start of up to 50 notes in one call.

**Backlinks.** `vault_search` finds notes by name, not by content. To find what links to a
note, an agent lists the notes with `vault_search`, reads them with `vault_read_files`, and
looks for `[[Note name`. That works well for a folder and slowly for thousands of notes.

A prompt to start with:

> Read the notes in Projects from the vault. Write a summary with links in the form
> [[Note name]] to Drafts/projects.md, and add one line about it to today's note in Daily.

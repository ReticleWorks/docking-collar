# Shared memory

Notes that every agent can read, kept as plain files. An agent that starts tomorrow, in
another client, knows what this one learned today.

```sh
packs/install.sh shared-memory my-collar
cd my-collar
collar call memory_write_file '{"path":"decisions/database.md","content":"# Database\n\nWe use PostgreSQL 17. Decided 2027-01-15, because of JSON support.\n"}'
collar call --token-file keys/reader.token memory_read '{"path":"decisions/database.md"}'
```

`writer` reads and writes, and `reader` only reads. A file in `memory/archive` can be read
and no longer changed.

Put this in the instructions of each agent, such as `CLAUDE.md` or `AGENTS.md`:

> Before you start, list the shared memory with memory_list and read what fits the task.
> When you learn something that the next agent needs, save it: one topic for each file, with
> the date and the reason. Update a file rather than adding a second one on the same topic.
> Never store passwords or keys.

- Search finds file names, not contents, so good names matter: `decisions/database.md`, not `notes3.md`.
- When two agents write, pass the `sha256` of the last write as `expected_sha256`. A write that would overwrite newer work is then refused.
- Memory is what agents wrote, so it can be wrong. Read it now and then.

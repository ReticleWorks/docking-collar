# Docs to output

An agent reads your documents and writes its results into one folder. It cannot touch the
originals, and it does not see `docs/private`.

```sh
packs/install.sh docs-output my-collar
```

In `my-collar/collar.json`, set the `root` of `docs` to your documents. Then try both sides
of the boundary:

```sh
cd my-collar
collar call docs_list '{}'
collar call output_write_file '{"path":"agent/summary.md","content":"Draft\n"}'
collar call output_write_file '{"path":"final.md","content":"Draft\n"}'    # refused
```

- The agent writes only below `output/agent`. What you accept, you move out of there yourself.
- To hide more, add paths to `exclude_paths` in `my-collar/policy.json`.
- To give the agent one part of the documents only, use `"path_prefixes": {"docs": "team/plans"}`.

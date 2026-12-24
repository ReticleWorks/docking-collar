# Docs over MCP

Ask about a public GitHub repository with DeepWiki, and search the Microsoft documentation. Both are public MCP servers.

Tools: `svc_deepwiki_read_wiki_structure`, `svc_deepwiki_ask_wiki_question`, `svc_mslearn_microsoft_docs_search`, `svc_mslearn_microsoft_docs_fetch`, `svc_mslearn_microsoft_code_sample_search`.

## Set up

```sh
packs/install.sh docs-mcp my-collar
collar call --config my-collar/collar.json svc_mslearn_microsoft_docs_search '{"query":"Azure CLI install"}'
```

No account and no key.

## Good to know

- DeepWiki answers are generated. Check them against the code.
- The config declares five tools that only read. A tool that a server adds later is not offered until you declare it.
- Your questions go to DeepWiki and Microsoft. Do not put private code or names in them.
- For another public MCP server, copy one entry in `config.json`. [Catalogs](../../docs/catalogs.md#mcp-services) explains the fields.

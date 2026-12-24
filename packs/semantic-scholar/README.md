# Semantic Scholar

Papers with short summaries, and who cites whom, with the citing sentences.

Tools: `semanticscholar_search`, `semanticscholar_match_title`, `semanticscholar_get_paper`, `semanticscholar_list_citations`, `semanticscholar_list_references`.

## Set up

```sh
packs/install.sh semantic-scholar my-collar
cat > my-collar/keys/semanticscholar.key    # paste the key, press Enter, then Ctrl-D
collar call --config my-collar/collar.json semanticscholar_match_title '{"title":"Attention Is All You Need"}'
```

Ask for a free key at [semanticscholar.org](https://www.semanticscholar.org/product/api#api-key-form). Requests without a key share one pool
and are often refused, so the pack expects a key.

## Good to know

- A new key allows about one request a second.
- arXiv papers work as `ARXIV:1706.03762`. For a DOI, search for the title: a DOI contains a slash, which does not fit one URL segment.

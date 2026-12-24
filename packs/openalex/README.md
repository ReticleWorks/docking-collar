# OpenAlex

Search scholarly works across publishers, with authors, institutions, citations and open access links.

Tools: `openalex_search`, `openalex_get_doi`, `openalex_get_work`, `openalex_count_works`.

## Set up

```sh
packs/install.sh openalex my-collar
collar call --config my-collar/collar.json openalex_search '{"query":"solar cells"}'
```

No account and no key.

## Good to know

- OpenAlex gives requests without a key a small free budget each day, shared by everyone on your IP address. Its own key goes into the URL, which `collar` does not support.
- `openalex_count_works` answers "how many, by year or country" without reading the works.
- Abstracts come as a word index, which is how OpenAlex stores them.

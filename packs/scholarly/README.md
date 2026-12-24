# Scholarly (Crossref)

Search publications and check the citation details of a DOI against Crossref.

Tools: `crossref_search`, `crossref_get_doi`.

## Set up

```sh
packs/install.sh scholarly my-collar
collar call --config my-collar/collar.json crossref_get_doi '{"doi":"doi:10.1038/nature14539"}'
```

No account and no key.

## Good to know

- Use `crossref_get_doi` to check that a citation exists and says what an agent claims.
- Results hold citation fields only. For abstracts and open access links, add the [openalex](../openalex) pack.
- DataCite DOIs, such as those of Zenodo and arXiv, are not in Crossref.

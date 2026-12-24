# Wikipedia

Search English Wikipedia and read articles as plain text.

Tools: `wikipedia_search`, `wikipedia_get_summary`, `wikipedia_get_article`.

## Set up

```sh
packs/install.sh wikipedia my-collar
collar call --config my-collar/collar.json wikipedia_get_summary '{"title":"Go (programming language)"}'
```

No account and no key.

## Good to know

- For another language, change `origin` in the catalog, for example to `https://de.wikipedia.org`.
- Wikimedia asks every client to say who it is. The catalog sends a fixed `User-Agent` that names this project. If you make many requests, put your own contact address there.
- Tables and infoboxes are not part of the plain text.
